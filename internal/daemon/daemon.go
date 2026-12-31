package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sync/singleflight"

	"pvpnex/internal/api"
	"pvpnex/internal/config"
	"pvpnex/internal/ipc"
	"pvpnex/internal/network"
	"pvpnex/internal/vpn"
)

// Daemon is the privileged VPN service.
type Daemon struct {
	runtimeOff atomic.Bool // successful non-strict disconnect only
	mu         sync.RWMutex

	// controlMu orders user commands across cancellation and replacement.
	// Workers never take it. They retain connectMu until rollback is complete.
	controlMu sync.Mutex
	// Guarded by controlMu. Restored sessions legitimately start at epoch zero.
	manualEpoch     uint64
	hasManualIntent bool

	// connectMu serializes doConnect so two overlapping connect requests
	// cannot race each other into an inconsistent state (F-11 regression
	// guard). Without this, a second connect arriving while the first is
	// still setting up the tunnel can stomp the first attempt's partial
	// state and leave the daemon believing it's connected while the kill
	// switch table is missing (verified reproducible pre-v0.2.1). d.mu
	// (the data RWMutex) is deliberately NOT held for the full connect
	// because cmdStatus acquires d.mu.RLock and must stay responsive.
	connectMu       sync.Mutex
	attemptCancel   context.CancelFunc // guarded by mu, installed before acknowledging connect
	attemptServer   *api.LogicalServer
	attemptProtocol string
	attemptID       uint64     // only the newest worker can publish a result
	cfgIO           sync.Mutex // serialize disk transactions separately from status snapshots
	attemptError    string
	cfgMu           sync.RWMutex

	// loginMu serializes login/2FA/logout transitions so concurrent IPC
	// clients cannot interleave pending login state or overwrite a newer
	// active session.
	loginMu sync.Mutex
	pending *pendingFactor // guarded by loginMu

	// initSessionMu gates retries of initSession from the wake / network
	// change handlers. If the boot-time initSession failed (e.g. WiFi
	// not yet up, DNS not ready) the daemon would otherwise stay without
	// a server list until restart. TryLock ensures back-to-back wake +
	// netmon events don't pile up multiple in-flight retries.
	initSessionMu sync.Mutex
	lastCheck     time.Time // guarded by initSessionMu

	// sessionCheckQueued bounds status-triggered session verification to one
	// pending background check so repeated status requests cannot spawn a
	// burst of goroutines while a check is starting.
	sessionCheckQueued atomic.Bool

	cfg    *config.Config
	client *api.Client
	store  *api.SessionStore
	conn   *vpn.Connection

	// killSwitchErr is the last failed kill-switch enforcement operation. It
	// stays visible in status until a later reconcile or apply succeeds.
	statusChecks  singleflight.Group
	ksHealthMu    sync.Mutex
	killSwitchErr string
	prebootWarn   string

	vpnInfo    *api.VPNInfoResponse
	serverList []api.LogicalServer

	// Connected IPC clients for push events
	clients   map[*ipc.Conn]chan *ipc.Event
	clientsMu sync.RWMutex

	retryExplicitLogout bool // connectMu: only an explicit logout may release filtering on retry
	sessionNotice       string
	sessionReady        chan struct{} // closed when initSession completes

	// initBackoff / initNextAttempt pace retryInitSessionIfStuck. Without
	// them, every netlink event (WiFi roam, DHCP renew, IPv6 RA, carrier
	// flap, veth churn) re-ran a full session init for as long as the
	// server list stayed empty — and a rate-limited GetServers guarantees
	// it stays empty, so the failure fed itself. Measured at ~0.7 req/s
	// sustained, which keeps a Proton rate-limit window open forever.
	// Guarded by mu.
	initBackoff     time.Duration
	initNextAttempt time.Time

	// serverCache persists the logical server list across restarts. Set
	// in Run; nil in tests, which keeps them independent of on-disk
	// state.
	serverCache *api.ServerCache

	listener net.Listener
	sleepMon *sleepMonitor
	netMon   *networkMonitor
	ctx      context.Context
	cancel   context.CancelFunc

	// connSlots bounds the number of simultaneous IPC client connections.
	connSlots chan struct{}
}

const (
	maxIPCConnections = 64
	ipcIdleTimeout    = 30 * time.Minute
)

// New creates a new daemon instance.
func New(cfg *config.Config, client *api.Client, store *api.SessionStore) *Daemon {
	ctx, cancel := context.WithCancel(context.Background())
	d := &Daemon{
		cfg:          cfg,
		client:       client,
		store:        store,
		clients:      make(map[*ipc.Conn]chan *ipc.Event),
		sessionReady: make(chan struct{}),
		ctx:          ctx,
		cancel:       cancel,
		connSlots:    make(chan struct{}, maxIPCConnections),
	}
	if client != nil {
		client.OnSessionRejected = func(epoch uint64) { go d.expireSession(epoch) }
	}
	return d
}

// Publish immutable configuration snapshots to status and network handlers.
func (d *Daemon) configSnapshot() *config.Config {
	d.cfgMu.RLock()
	defer d.cfgMu.RUnlock()
	return d.cfg
}

// Run starts the daemon: IPC listener + optional auto-connect.
func (d *Daemon) Run(ctx context.Context, socketPath string) error {
	// Ensure socket directory exists with restrictive ownership/mode.
	if !filepath.IsAbs(socketPath) || socketPath != filepath.Clean(socketPath) {
		return fmt.Errorf("socket path must be absolute and clean")
	}
	dirGID, useGroup, err := prepareSocketDir(filepath.Dir(socketPath))
	if err != nil {
		return fmt.Errorf("prepare socket dir: %w", err)
	}
	if !useGroup {
		log.Printf("Socket group %q unavailable — IPC socket restricted to root only", config.SocketGroup)
	}

	// Remove a stale socket, but refuse to replace a non-socket path
	// (protects against symlink/file tricks in a writable directory).
	if fi, statErr := os.Lstat(socketPath); statErr == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("refusing to replace non-socket path %s", socketPath)
		}
		if err := os.Remove(socketPath); err != nil {
			return fmt.Errorf("remove stale socket %s: %w", socketPath, err)
		}
	} else if !os.IsNotExist(statErr) {
		return fmt.Errorf("stat socket path %s: %w", socketPath, statErr)
	}

	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		return fmt.Errorf("listen %s: %w", socketPath, err)
	}
	if err := secureSocketPermissions(socketPath, dirGID, useGroup); err != nil {
		ln.Close()
		os.Remove(socketPath)
		return fmt.Errorf("secure socket %s: %w", socketPath, err)
	}
	d.listener = ln

	log.Printf("Daemon listening on %s", socketPath)

	// If the persistent preference is explicitly off, remove the nftables
	// table and boot marker explicitly. Otherwise ForceCleanup leaves the
	// table alone and reconcileStartupKillSwitch replaces it atomically.
	if !d.cfg.Connection.KillSwitch {
		if err := vpn.DisableKillSwitch(); err != nil {
			d.recordKillSwitchResult(fmt.Errorf("explicit disable during startup: %w", err))
			if cerr := vpn.ClearPrebootKillSwitch(); cerr != nil {
				log.Printf("Kill switch: failed to clear boot preference marker: %v", cerr)
			}
		}
	}

	// Clean up any stale VPN tunnel state from a previous daemon instance
	vpn.ForceCleanup()

	// Read back the persisted policy and the live nftables table, then
	// atomically reconcile them. A missing table with a marker present, or
	// stale rules with a marker missing, are both repaired here before the
	// daemon starts accepting work.
	if err := d.reconcileStartupKillSwitch(); err != nil {
		return err
	}

	// Monitor system suspend/resume to trigger VPN reconnection on wake
	d.sleepMon = newSleepMonitor(d.onSystemWake)

	// Monitor network link and address changes so a pulled cable /
	// WiFi switch / DHCP renew triggers a reconnect check within
	// ~500ms instead of waiting for the next WireGuard handshake
	// poll (F-12 fix).
	d.netMon = newNetworkMonitor(d.onNetworkChange)
	go d.watchLAN()
	d.refreshPrebootWarning()
	go d.watchKillSwitch()

	// Seed the server list from disk before anything else. /vpn/v1/logicals
	// is the heaviest and most rate-limited call the client makes, and a
	// daemon that starts with an empty list is the exact condition that
	// used to drive retryInitSessionIfStuck on every netlink event. With
	// a cache we start usable — and stay usable if the API is unreachable.
	d.serverCache = api.NewServerCache(config.ServerCacheFile())
	if servers, age, err := d.serverCache.Load(); err != nil {
		log.Printf("Server cache unusable (will refetch): %v", err)
	} else if len(servers) > 0 {
		d.mu.Lock()
		d.serverList = servers
		d.mu.Unlock()
		log.Printf("Loaded %d servers from cache (age %s)", len(servers), age.Round(time.Minute))
	}

	// Try to restore session and load servers in background. This holds
	// initSessionMu so a netlink event arriving mid-fetch cannot start a
	// second, concurrent full init (which used to fetch the whole 18k
	// server list twice within the same second).
	go func() {
		d.initSessionMu.Lock()
		defer d.initSessionMu.Unlock()
		d.noteInitResult(d.initSession())
	}()

	// Auto-connect if configured
	go d.autoConnect()
	go d.watchSessions()

	// Install the shutdown hook after initialization so Stop cannot race
	// the listener and monitor setup. Wait for teardown before main exits.
	stop := context.AfterFunc(ctx, func() {
		d.cancel()
		ln.Close()
	})
	defer stop()
	defer d.Stop()

	// Accept IPC clients
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-d.ctx.Done():
				return nil
			default:
				log.Printf("Accept error: %v", err)
				continue
			}
		}
		select {
		case d.connSlots <- struct{}{}:
			go func(c net.Conn) {
				defer func() { <-d.connSlots }()
				d.handleClient(ipc.NewConn(c))
			}(conn)
		default:
			// Too many simultaneous clients; drop the excess connection.
			conn.Close()
		}
	}
}

// Stop shuts down the daemon.
func (d *Daemon) Stop() {
	d.cancel()
	d.sleepMon.Stop()
	d.netMon.Stop()
	d.connectMu.Lock()
	defer d.connectMu.Unlock()
	if d.listener != nil {
		d.listener.Close()
	}
	d.mu.RLock()
	conn := d.conn
	d.mu.RUnlock()
	if conn != nil {
		// A service restart (including a dependency upgrade) sends the
		// same signal as a stop. Only an explicit disconnect may opt out.
		if err := conn.DisconnectForSwitch(); err != nil {
			log.Printf("Shutdown: tunnel cleanup failed: %v", err)
		}
	}
	vpn.ForceCleanup()
}

// prepareSocketDir creates/validates the IPC socket directory. When the pvpnex
// group exists it is root:pvpnex 0750; otherwise root:root 0700.
func prepareSocketDir(dir string) (int, bool, error) {
	gid := 0
	useGroup := false
	if grp, err := user.LookupGroup(config.SocketGroup); err == nil {
		g, convErr := strconv.Atoi(grp.Gid)
		if convErr == nil {
			gid, useGroup = g, true
		} else {
			log.Printf("warning: parse pvpnex gid %q: %v — using root-only socket", grp.Gid, convErr)
		}
	}
	mode := os.FileMode(0o700)
	if useGroup {
		mode = 0o750
	}
	// Refuse symlink traversal and parents that allow other users to
	// substitute the socket directory. Only manage the dedicated runtime
	// directory and newly created leaf directories.
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return 0, false, fmt.Errorf("invalid socket directory")
	}
	for parent := filepath.Dir(dir); parent != "/"; parent = filepath.Dir(parent) {
		fi, err := os.Lstat(parent)
		if err != nil || !fi.IsDir() || fi.Sys().(*syscall.Stat_t).Uid != 0 || (fi.Mode().Perm()&0022 != 0 && fi.Mode()&os.ModeSticky == 0) {
			return 0, false, fmt.Errorf("unsafe socket ancestor %s", parent)
		}
	}
	err := os.Mkdir(dir, 0700)
	created := err == nil
	if err != nil && !os.IsExist(err) {
		return 0, false, err
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Sys().(*syscall.Stat_t).Uid != 0 {
		return 0, false, fmt.Errorf("unsafe socket directory %s", dir)
	}
	if created || dir == filepath.Dir(ipc.SocketPath) {
		if err := os.Chown(dir, 0, gid); err != nil {
			return 0, false, err
		}
		if err := os.Chmod(dir, mode); err != nil {
			return 0, false, err
		}
		info, err = os.Lstat(dir)
	}
	if err != nil || info.Mode() != os.ModeDir|mode || int(info.Sys().(*syscall.Stat_t).Gid) != gid {
		return 0, false, fmt.Errorf("use a dedicated socket directory owned by root with gid %d and mode %o", gid, mode)
	}
	return gid, useGroup, nil
}

// secureSocketPermissions applies and verifies the socket mode. Failure to
// establish the intended group socket falls back to verified root-only 0600;
// if that also fails the daemon refuses to start rather than serving a
// world-accessible control socket.
func secureSocketPermissions(path string, gid int, useGroup bool) error {
	target := os.FileMode(0o600)
	if useGroup {
		if err := os.Chown(path, 0, gid); err != nil {
			log.Printf("warning: chown socket to root:%s: %v — falling back to root-only", config.SocketGroup, err)
		} else if err := os.Chmod(path, 0o660); err != nil {
			log.Printf("warning: chmod socket 0660: %v — falling back to root-only", err)
		} else {
			target = 0o660
		}
	}
	if target == 0o600 {
		if os.Geteuid() == 0 {
			if err := os.Chown(path, 0, 0); err != nil {
				return fmt.Errorf("chown socket root:root: %w", err)
			}
		}
		if err := os.Chmod(path, 0o600); err != nil {
			return fmt.Errorf("chmod socket 0600: %w", err)
		}
	}
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("stat socket: %w", err)
	}
	if info.Mode().Perm() != target {
		return fmt.Errorf("socket mode is %o, want %o", info.Mode().Perm(), target)
	}
	return nil
}

func (d *Daemon) signalSessionReady() {
	select {
	case <-d.sessionReady:
		// already closed
	default:
		close(d.sessionReady)
	}
}

// initSession validates the saved session and loads the server list.
// Returns the error that left the daemon without a server list, or nil
// on full success. Callers must pass the result to noteInitResult so the
// retry pacing stays correct.
func (d *Daemon) initSession() error {
	defer d.signalSessionReady()

	if !d.client.IsAuthenticated() {
		return nil
	}
	ctx, cancel := context.WithTimeout(d.ctx, 30*time.Second)
	defer cancel()

	info, err := d.client.GetVPNInfo(ctx)
	if err != nil {
		// Only clear the session for permanent auth errors (revoked token,
		// disabled account, etc.). Transient errors (network timeout, DNS
		// not ready at boot, API hiccup) should NOT destroy the session —
		// the tokens may still be perfectly valid.
		if api.IsAuthError(err) {
			d.clearRejectedSession()
		} else {
			log.Printf("Session validation failed (transient, keeping session): %v", err)
		}
		return err
	}
	// Publish the account only after the list refresh can no longer reject it.
	d.lastCheck = time.Now()
	defer func() {
		if d.client.IsAuthenticated() {
			d.mu.Lock()
			d.vpnInfo = info
			d.sessionNotice = ""
			d.mu.Unlock()
		}
	}()
	log.Printf("Session restored: %s (tier %d)", info.VPN.PlanTitle, info.VPN.MaxTier)

	// Load server list. A cache entry that is still fresh spares us the
	// multi-megabyte fetch entirely.
	if d.serverCache != nil {
		if cached, age, cacheErr := d.serverCache.Load(); cacheErr == nil && api.Fresh(age) {
			d.mu.Lock()
			d.serverList = cached
			d.mu.Unlock()
			log.Printf("Server list still fresh (age %s), skipping fetch", age.Round(time.Minute))
			return nil
		}
	}

	servers, err := d.client.GetServers(ctx)
	if err != nil {
		if api.IsAuthError(err) {
			d.clearRejectedSession()
			return err
		}
		// A stale cache beats no list at all: it keeps the daemon
		// connectable and, critically, stops retryInitSessionIfStuck
		// from firing on every netlink event for the rest of the session.
		d.mu.RLock()
		haveList := len(d.serverList) > 0
		d.mu.RUnlock()
		if haveList {
			log.Printf("Server refresh failed, keeping cached list: %v", err)
			return nil
		}
		log.Printf("Failed to load servers: %v", err)
		return err
	}
	d.mu.Lock()
	d.serverList = servers.LogicalServers
	d.mu.Unlock()
	log.Printf("Loaded %d servers", len(servers.LogicalServers))

	if d.serverCache != nil {
		if err := d.serverCache.Save(servers.LogicalServers); err != nil {
			log.Printf("Warning: could not cache server list: %v", err)
		}
	}
	return nil
}

// Retry pacing for a session init that left us without a server list.
const (
	initRetryFloor = 30 * time.Second
	initRetryMax   = 30 * time.Minute
)

// noteInitResult records the outcome of an initSession attempt and sets
// the earliest time the next one may run. On success the pacing resets.
// On a rate-limit error we wait out whatever the API asked for rather
// than applying our own (usually shorter) backoff.
func (d *Daemon) noteInitResult(err error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if err == nil {
		d.initBackoff = 0
		d.initNextAttempt = time.Time{}
		return
	}

	wait := d.initBackoff * 2
	if wait < initRetryFloor {
		wait = initRetryFloor
	}
	if wait > initRetryMax {
		wait = initRetryMax
	}

	// Honor the server's own cooldown when it is longer than ours.
	if api.IsRateLimit(err) {
		if ra := api.RetryAfter(err); ra > wait {
			wait = ra
		}
		log.Printf("Session init rate-limited; next attempt in %s", wait.Round(time.Second))
	}

	d.initBackoff = wait
	d.initNextAttempt = time.Now().Add(wait)
}

func (d *Daemon) autoConnect() {
	if !d.configSnapshot().Connection.AutoConnect {
		return
	}
	// Wait for session init to finish (no fixed timeout — just wait for the signal)
	select {
	case <-d.sessionReady:
	case <-d.ctx.Done():
		return
	}
	d.doAutoConnect()
}

func savedServerFilter(cfg *config.Config) api.ServerFilter {
	return api.ServerFilter{
		OnlineOnly: true,
		Country:    cfg.Server.LastCountry,
		Tor:        cfg.Server.FilterTor,
		Streaming:  cfg.Server.FilterStreaming,
		SecureCore: cfg.Server.FilterSecureCore,
		P2P:        cfg.Server.FilterP2P || cfg.Features.PortForwarding,
	}
}

const lastUnavailable = "Last connected server unavailable. Select a server manually."

// Last Connected is an exact choice. Never silently change the exit
// location or bypass port forwarding requirements if it is unavailable.
func lastConnectedServer(servers []api.LogicalServer, cfg *config.Config, tier int) *api.LogicalServer {
	if cfg.Server.LastServer == "" {
		return nil
	}
	server := api.FindServerByName(servers, cfg.Server.LastServer)
	if server == nil || !server.IsOnline() || server.BestServer() == nil || server.EffectiveTier() > tier || (cfg.Features.PortForwarding && !server.IsP2P()) {
		return nil
	}
	return server
}

func selectStartupServer(servers []api.LogicalServer, cfg *config.Config, tier int) *api.LogicalServer {
	if cfg.Connection.AutoConnectLast {
		return lastConnectedServer(servers, cfg, tier)
	}
	filter := savedServerFilter(cfg)
	server := api.FindFastestServer(servers, filter, tier)

	// Fallback: try without filters, then without country
	if server == nil {
		filter.Tor = false
		filter.Streaming = false
		filter.SecureCore = false
		filter.P2P = cfg.Features.PortForwarding
		server = api.FindFastestServer(servers, filter, tier)
	}
	if server == nil {
		filter.Country = ""
		server = api.FindFastestServer(servers, filter, tier)
	}
	return server
}

// doAutoConnect runs the auto-connect logic assuming session init has
// already completed. Split from autoConnect so a successful late
// initSession recovery (see retryInitSessionIfStuck) can re-trigger
// it without waiting on sessionReady, which is already closed.
func (d *Daemon) doAutoConnect() {
	// Wait for a concurrent settings save, then recheck auth, preferences
	// and manual intent. A startup notification is not fired twice.
	d.controlMu.Lock()
	defer d.controlMu.Unlock()
	d.mu.RLock()

	authenticated := d.client.IsAuthenticated() && d.vpnInfo != nil
	servers := d.serverList
	busy := d.conn != nil || d.attemptServer != nil
	d.mu.RUnlock()

	if !authenticated || len(servers) == 0 || busy || (d.hasManualIntent && d.manualEpoch == d.client.SessionEpoch()) {
		return
	}

	// Smart auto-connect: use last country + saved filters to find best server
	cfg := d.configSnapshot()
	if !cfg.Connection.AutoConnect {
		return
	}
	server := selectStartupServer(servers, cfg, d.userTier())
	if server == nil {
		if cfg.Connection.AutoConnectLast {
			d.mu.Lock()
			d.attemptError = lastUnavailable
			d.mu.Unlock()
		}
		log.Printf("Auto-connect: no suitable server found")
		return
	}

	log.Printf("Auto-connecting to %s (%s)...", server.Name, server.ExitCountry)
	if err := d.startConnect(server, cfg.Connection.Protocol); err != nil {
		log.Printf("Auto-connect failed: %v", err)
	}
}

// ipcRole describes the local control role granted by kernel peer
// credentials. The pvpnex group is explicitly defined as the trusted VPN
// administrator role with full account, connection and settings control;
// separate per-user isolation is not claimed. Non-root/non-pvpnex peers get no
// role and cannot use the socket even if file permissions are loosened.
type ipcRole int

const (
	ipcRoleNone ipcRole = iota
	ipcRoleAdmin
)

var ipcCommandRoles = map[string]ipcRole{
	"status":          ipcRoleAdmin,
	"connect":         ipcRoleAdmin,
	"disconnect":      ipcRoleAdmin,
	"login":           ipcRoleAdmin,
	"servers":         ipcRoleAdmin,
	"favorites":       ipcRoleAdmin,
	"settings":        ipcRoleAdmin,
	"reload-settings": ipcRoleAdmin,
	"logout":          ipcRoleAdmin,
}

// ipcPeerRole maps kernel-provided peer credentials to an explicit role.
func ipcPeerRole(cred ipc.PeerCredentials) ipcRole {
	if cred.UID == 0 {
		return ipcRoleAdmin
	}
	grp, err := user.LookupGroup(config.SocketGroup)
	if err != nil {
		return ipcRoleNone
	}
	u, err := user.LookupId(strconv.FormatUint(uint64(cred.UID), 10))
	if err != nil {
		return ipcRoleNone
	}
	gids, err := u.GroupIds()
	if err != nil {
		return ipcRoleNone
	}
	for _, gid := range gids {
		if gid == grp.Gid {
			return ipcRoleAdmin
		}
	}
	return ipcRoleNone
}

func ipcPeerAuthorized(cred ipc.PeerCredentials) bool {
	return ipcPeerRole(cred) != ipcRoleNone
}

func ipcCommandAuthorized(cred ipc.PeerCredentials, command string) bool {
	required, ok := ipcCommandRoles[command]
	if !ok || required == ipcRoleNone {
		return false
	}
	return ipcPeerRole(cred) >= required
}

func (d *Daemon) handleClient(c *ipc.Conn) {
	cred, err := ipc.PeerCredentialsFromConn(c.Raw)
	if err != nil {
		log.Printf("IPC: reject connection without peer credentials: %v", err)
		c.Close()
		return
	}
	if !ipcPeerAuthorized(cred) {
		log.Printf("IPC: rejected peer uid=%d gid=%d (not root or %s member)", cred.UID, cred.GID, config.SocketGroup)
		c.Close()
		return
	}

	// Register for push events
	d.clientsMu.Lock()
	events := make(chan *ipc.Event, 32)
	d.clients[c] = events
	go func() {
		for event := range events {
			if !ipcPeerAuthorized(cred) {
				c.Close()
				return
			}
			if err := c.SendEvent(event); err != nil {
				c.Close()
				return
			}
		}
	}()
	d.clientsMu.Unlock()

	defer func() {
		d.clientsMu.Lock()
		delete(d.clients, c)
		close(events)
		d.clientsMu.Unlock()
		c.Close()
		d.releaseFactor(c, nil)
	}()

	for {
		if c.Raw != nil {
			_ = c.Raw.SetReadDeadline(time.Now().Add(ipcIdleTimeout))
		}
		var req ipc.Request
		if err := ipc.ReadJSON(c.Reader, &req); err != nil {
			// Idle timeout, oversize message, malformed frame or EOF: drop
			// the connection. A partial slow-loris frame is bounded by the
			// same deadline.
			return
		}
		if c.Raw != nil {
			_ = c.Raw.SetReadDeadline(time.Time{})
		}

		if !ipcCommandAuthorized(cred, req.Command) {
			log.Printf("IPC: denied command %q for uid=%d gid=%d", req.Command, cred.UID, cred.GID)
			if err := c.SendResponse(&ipc.Response{OK: false, Error: "permission denied"}); err != nil {
				return
			}
			continue
		}

		resp := d.handleCommand(&req, c)
		if err := c.SendResponse(resp); err != nil {
			return
		}
	}
}

func (d *Daemon) handleCommand(req *ipc.Request, c *ipc.Conn) *ipc.Response {
	switch req.Command {
	case "status":
		var opts struct {
			Verify bool `json:"verify_session"`
		}
		if len(req.Params) > 0 && json.Unmarshal(req.Params, &opts) == nil && opts.Verify {
			d.requestSessionCheck()
		}
		return d.cmdStatus()
	case "connect":
		return d.cmdConnect(req.Params)
	case "disconnect":
		return d.cmdDisconnect()
	case "login":
		return d.cmdLogin(req.Params, c)
	case "servers":
		return d.cmdServers()
	case "favorites":
		prefs := d.configSnapshot().Server
		return &ipc.Response{OK: true, Data: ipc.MarshalData(ipc.FavoritesData{
			Favorites: prefs.Favorites, LastCountry: prefs.LastCountry,
		})}
	case "settings":
		if len(req.Params) == 0 || string(req.Params) == "null" {
			return &ipc.Response{OK: true, Data: ipc.MarshalData(d.configSnapshot())}
		}
		return d.cmdSettings(req.Params)
	case "reload-settings":
		return d.cmdSettings(nil)
	case "logout":
		return d.cmdLogout()
	default:
		return &ipc.Response{OK: false, Error: fmt.Sprintf("unknown command: %s", req.Command)}
	}
}

func (d *Daemon) cmdStatus() *ipc.Response {
	d.mu.RLock()
	conn := d.conn
	pending, pendingProtocol := d.attemptServer, d.attemptProtocol
	attemptError := d.attemptError
	d.mu.RUnlock()

	data := ipc.StatusData{State: vpn.StateDisconnected.String(), APIAddresses: d.client.PinnedAPIIPs()}
	cfg := d.configSnapshot()
	data.KillSwitchConfigured = cfg.Connection.KillSwitch
	data.KillSwitchStrict = cfg.Connection.StrictKillSwitch
	checkTable := data.KillSwitchConfigured || vpn.PrebootStateExists()
	if !checkTable {
		_, err, _ := d.statusChecks.Do("table", func() (any, error) { return nil, vpn.VerifyKillSwitch() })
		checkTable = err == nil
	}
	if checkTable {
		var expected vpn.FirewallPolicy
		if conn != nil && conn.State() == vpn.StateError {
			expected = d.startupFirewallPolicy()
		} else if conn != nil {
			expected = conn.FirewallPolicy()
		}
		if expected.Protocol == "" && expected.APIPort == 0 {
			if saved, err := vpn.LoadPersistedFirewallPolicy(); err == nil && vpn.PrebootStateExists() {
				expected = saved
			} else {
				expected = d.startupFirewallPolicy()
			}
		}
		key, _ := json.Marshal(expected)
		_, err, _ := d.statusChecks.Do(string(key), func() (any, error) { return nil, vpn.VerifyKillSwitchPolicy(expected) })
		if err != nil {
			data.KillSwitchError = err.Error()
			if d.runtimeOff.Load() && !data.KillSwitchStrict && conn == nil && pending == nil {
				absent, _, _ := d.statusChecks.Do("absent", func() (any, error) { return vpn.KillSwitchTableAbsent(), nil })
				if absent == true {
					data.KillSwitchError = ""
				}
			}
		} else {
			data.KillSwitchActive = true
		}
	}

	appendKillSwitchError := func(msg string) {
		if msg == "" {
			return
		}
		if data.KillSwitchError == "" {
			data.KillSwitchError = msg
		} else {
			data.KillSwitchError += "; " + msg
		}
	}
	if cfg.Connection.KillSwitch {
		appendKillSwitchError(d.prebootWarning())
		if !vpn.PrebootStateExists() {
			appendKillSwitchError("preboot marker missing")
		}
	}
	appendKillSwitchError(d.killSwitchFailure())
	if err := vpn.PersistenceError(); err != nil {
		appendKillSwitchError(fmt.Sprintf("boot policy persistence: %v", err))
	}
	d.mu.RLock()
	state, notice := d.sessionStateLocked(), d.sessionNotice
	if d.vpnInfo != nil && state == "" {
		data.Username = d.client.LoginEmail()
		data.PlanName = d.vpnInfo.VPN.PlanTitle
		data.MaxTier = d.vpnInfo.VPN.MaxTier
	}
	d.mu.RUnlock()
	if state != "" {
		data.SessionNotice = notice
		if notice == "cleanup_failed" && conn != nil {
			info := conn.Info()
			data.ConnectionError = "network cleanup pending (" + info.State.String() + ")"
			if info.LastError != nil {
				data.ConnectionError += ": " + info.LastError.Error()
			}
		}
		data.State = state
		return &ipc.Response{OK: true, Data: ipc.MarshalData(data)}
	}

	if attemptError != "" && pending == nil && conn == nil {
		data.State = vpn.StateError.String()
		data.ConnectionError = attemptError
	}
	if pending != nil && conn == nil {
		data.State = "Connecting"
		data.Protocol = pendingProtocol
		data.Server = pending.Name
		data.Country = pending.ExitCountry
	}
	if conn != nil {
		info := conn.Info()
		data.State = info.State.String()
		if info.State == vpn.StateError && info.LastError != nil {
			data.ConnectionError = info.LastError.Error()
		}
		data.Server = info.ServerName
		data.ServerIP = info.ServerIP
		data.Country = info.ServerCountry
		data.EntryCountry = info.EntryCountry
		if info.State == vpn.StateConnected {
			data.RouteWarning = info.RouteWarning
			data.Duration = int64(time.Since(info.ConnectedAt).Seconds())
			if stats, err := conn.Stats(); err == nil {
				data.RxBytes = stats.RxBytes
				data.TxBytes = stats.TxBytes
				data.Handshake = stats.LastHandshake.Unix()
			}
			// info was taken from conn.Info() above and already carries
			// both fields live; re-fetching would take the lock twice
			// more and could tear across a mapping lapsing.
			data.ForwardedPort = info.ForwardedPort
			data.ForwardedProto = info.ForwardedProto
		}
		data.Protocol = conn.Protocol()
	}

	return &ipc.Response{OK: true, Data: ipc.MarshalData(data)}
}

func (d *Daemon) cmdConnect(params json.RawMessage) *ipc.Response {
	d.controlMu.Lock()
	defer d.controlMu.Unlock()
	var p ipc.ConnectParams
	if err := json.Unmarshal(params, &p); err != nil {
		return &ipc.Response{OK: false, Error: fmt.Sprintf("invalid params: %v", err)}
	}

	if p.Protocol != "" && !config.ValidProtocol(p.Protocol) {
		return &ipc.Response{Error: "invalid protocol"}
	}
	d.mu.RLock()
	servers := d.serverList
	d.mu.RUnlock()

	if len(servers) == 0 {
		return &ipc.Response{OK: false, Error: "no servers loaded (not authenticated?)"}
	}

	cfg, tier := d.configSnapshot(), d.userTier()
	// Find the requested server
	var server *api.LogicalServer
	switch p.Server {
	case "best":
		d.mu.RLock()
		conn := d.conn
		d.mu.RUnlock()
		filter := savedServerFilter(cfg)
		if conn != nil && conn.State() == vpn.StateConnected {
			filter.ExcludeName = conn.Info().ServerName
		}
		server = api.FindQuickServer(servers, filter, tier)
	case "last", "last-connected":
		server = lastConnectedServer(servers, cfg, tier)
	case "fastest", "":
		server = api.FindFastestServer(servers, api.ServerFilter{OnlineOnly: true, P2P: cfg.Features.PortForwarding}, tier)
	default:
		server = api.FindServerByName(servers, p.Server)
		if server == nil {
			// Try as country code
			server = api.FindFastestServer(servers, api.ServerFilter{
				Country: p.Server, OnlineOnly: true, P2P: cfg.Features.PortForwarding,
			}, tier)
		}
	}

	if server == nil {
		switch p.Server {
		case "last", "last-connected":
			return &ipc.Response{Error: lastUnavailable}
		case "best":
			return &ipc.Response{Error: "No available server matches the current filters. Try changing the filters."}
		}
		return &ipc.Response{Error: fmt.Sprintf("server not found: %s", p.Server)}
	}

	if !server.IsOnline() || server.BestServer() == nil || server.EffectiveTier() > tier {
		return &ipc.Response{Error: "server unavailable for this account"}
	}
	if err := certificateFeatures(cfg.Features).Check(tier, server, api.FeatureFlags{}); err != nil {
		return &ipc.Response{Error: err.Error()}
	}
	protocol := p.Protocol
	if protocol == "" {
		protocol = cfg.Connection.Protocol
	}

	if err := d.startConnect(server, protocol); err != nil {
		return &ipc.Response{Error: err.Error()}
	}
	d.manualEpoch, d.hasManualIntent = d.client.SessionEpoch(), true
	return &ipc.Response{OK: true}
}

// Reserve synchronously so disconnect can cancel even before the worker runs.
func (d *Daemon) startConnect(server *api.LogicalServer, protocol string) error {
	if !config.ValidProtocol(protocol) {
		return fmt.Errorf("invalid protocol")
	}
	if !d.verified() {
		return fmt.Errorf("not authenticated")
	}
	d.cancelAttempt()
	d.launchConnectLocked(server, protocol)
	return nil
}

// Called under controlMu. Acknowledge scheduling immediately. A queued
// worker can be superseded or cancelled while the previous tunnel drains.
func (d *Daemon) launchConnectLocked(server *api.LogicalServer, protocol string) {
	ctx, cancel := context.WithTimeout(d.ctx, 2*time.Minute)
	d.mu.Lock()
	d.attemptID++
	id := d.attemptID
	epoch := d.client.SessionEpoch()
	d.attemptCancel = cancel
	d.attemptServer = server
	d.attemptProtocol = protocol
	d.attemptError = ""
	d.mu.Unlock()
	// Notify subscribers before route discovery or certificate issuance can block.
	d.broadcast(&ipc.Event{
		Type: "state-changed",
		Data: ipc.MarshalData(ipc.StateChangedData{
			State:        "Connecting",
			Server:       server.Name,
			Country:      server.ExitCountry,
			EntryCountry: server.EntryCountry,
		}),
	})
	go func() {
		defer cancel()
		d.connectMu.Lock()
		defer d.reconcileKillSwitch()
		defer d.connectMu.Unlock()
		d.mu.RLock()
		current, idleAtStart := id == d.attemptID, d.conn == nil
		d.mu.RUnlock()
		if !current {
			return
		}
		err := ctx.Err()
		if err == nil && (!d.verified() || epoch != d.client.SessionEpoch()) {
			err = fmt.Errorf("not authenticated")
		}
		if err == nil && (d.runtimeOff.Swap(false) || (idleAtStart && d.killSwitchFailure() != "")) && d.configSnapshot().Connection.KillSwitch {
			err = d.applyStandaloneKillSwitch(true)
			d.recordKillSwitchResult(err)
		}
		if err == nil {
			err = d.doConnect(ctx, server, protocol)
		}
		d.mu.Lock()
		if id != d.attemptID {
			d.mu.Unlock()
			return
		}
		d.attemptCancel = nil
		d.attemptServer = nil
		d.attemptProtocol = ""
		idle := d.conn == nil
		if idle && err != nil && ctx.Err() != context.Canceled {
			d.attemptError = err.Error()
		}
		d.mu.Unlock()
		// A failed switch is not an explicit disconnect. Keep even a
		// non-strict runtime policy until the user opts out.
		if err != nil {
			state := ipc.StateChangedData{State: "error", Error: err.Error()}
			if ctx.Err() == context.Canceled {
				state = ipc.StateChangedData{State: "Disconnected"}
			}
			d.broadcast(&ipc.Event{Type: "state-changed", Data: ipc.MarshalData(state)})
		}
	}()
}

// Invalidate even a worker still queued behind cleanup. It must never
// publish a state change after the next request has been accepted.
func (d *Daemon) cancelAttempt() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.attemptCancel == nil {
		return false
	}
	d.attemptCancel()
	d.attemptID++
	d.attemptCancel, d.attemptServer, d.attemptProtocol = nil, nil, ""
	return true
}

func certificateFeatures(f config.FeaturesConfig) api.CertificateFeatures {
	return api.CertificateFeatures{NetShieldLevel: f.NetShield, SplitTCP: f.VPNAccelerator, RandomNAT: !f.ModerateNAT, PortForwarding: f.PortForwarding}
}

func (d *Daemon) publishConfig(next *config.Config) {
	d.cfgMu.Lock()
	d.cfg = next
	d.cfgMu.Unlock()
}

// Serialize a reload with preferences saved during an attempt. Never
// hold cfgMu while waiting for the network or for connectMu.
func (d *Daemon) loadAttemptConfig(ctx context.Context, server *api.LogicalServer) (*config.Config, error) {
	d.cfgIO.Lock()
	defer d.cfgIO.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	next, err := config.Load()
	if err != nil {
		return nil, fmt.Errorf("reload config: %w", err)
	}
	if err := certificateFeatures(next.Features).Check(d.userTier(), server, api.FeatureFlags{}); err != nil {
		return nil, err
	}
	d.publishConfig(next)
	return next, nil
}

func (d *Daemon) doConnect(ctx context.Context, server *api.LogicalServer, protocol string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	next, err := d.loadAttemptConfig(ctx, server)
	if err != nil {
		return err
	}
	requested := certificateFeatures(next.Features)
	d.mu.Lock()
	old := d.conn
	d.conn = nil
	d.mu.Unlock()
	if old != nil {
		// The old connection's teardown is internal to the switch; publishing
		// Disconnecting/Disconnected would make clients treat the attempt as
		// failed and leave the Status view.
		old.SuppressDisconnectEvents(true)
		if err := old.DisconnectForSwitch(); err != nil {
			old.SuppressDisconnectEvents(false)
			d.mu.Lock()
			d.conn = old
			d.mu.Unlock()
			return fmt.Errorf("server switch teardown: %w", err)
		}
	}

	if err := ctx.Err(); err != nil {
		return err
	}
	dnsBackend, err := network.DetectBackend()
	if err != nil {
		return fmt.Errorf("detect network backend: %w", err)
	}

	kp, err := api.GenerateKeyPair()
	if err != nil {
		return fmt.Errorf("generate keys: %w", err)
	}

	if err := ctx.Err(); err != nil {
		return err
	}
	if !vpn.WaitForDefaultRoute(ctx, 90*time.Second) {
		if err := ctx.Err(); err != nil {
			return err
		}
		return fmt.Errorf("network not available: no default route after 90s (is WiFi connected?)")
	}

	certFeatures, err := d.client.ResolveFeatures(ctx, requested, d.userTier(), server)
	if err != nil {
		return err
	}
	cert, err := d.client.RequestCert(ctx, kp, certFeatures)
	if err != nil {
		return fmt.Errorf("request certificate: %w", err)
	}

	conn := vpn.NewConnection(d.client, dnsBackend)
	conn.EnableReconnect(next.Connection.Reconnect)
	conn.SetStrictKillSwitch(next.Connection.StrictKillSwitch)
	conn.ConfigureFirewall(next.Firewall.LANPrefixes(), next.Firewall.AllowDHCPv6)

	// Smart fallback and a cancelled handshake can tear down a partial
	// tunnel. Only the attempt owner publishes its final result.
	conn.SuppressDisconnectEvents(true)
	conn.OnStateChange(func(state vpn.State) {
		if state == vpn.StateConnecting {
			return // already announced by launchConnectLocked
		}
		var notice string
		if state == vpn.StateError {
			if err := conn.Info().LastError; err != nil {
				notice = err.Error()
			}
		}
		d.broadcast(&ipc.Event{
			Type: "state-changed",
			Data: ipc.MarshalData(ipc.StateChangedData{
				State: state.String(), Error: notice,
				Server:       server.Name,
				Country:      server.ExitCountry,
				EntryCountry: server.EntryCountry,
			}),
		})
	})
	conn.OnLog(func(msg string) {
		d.broadcast(&ipc.Event{
			Type: "log",
			Data: ipc.MarshalData(ipc.LogData{Message: msg}),
		})
	})

	if err := conn.Connect(ctx, server, kp, cert, certFeatures, next.Connection.KillSwitch, protocol, next.DNS.CustomDNS); err != nil {
		// Preserve the owner when reversal failed. A later disconnect can
		// retry network restoration before the idle policy is selected.
		if conn.State() == vpn.StateError {
			conn.SuppressDisconnectEvents(false)
			d.mu.Lock()
			d.conn = conn
			d.mu.Unlock()
		}
		return err
	}

	// doConnect verifies protection before publishing StateConnected,
	// including when a monitor reconnects without going through the daemon.
	conn.SuppressDisconnectEvents(false)
	d.cfgIO.Lock()
	defer d.cfgIO.Unlock()
	conn.EnableReconnect(d.configSnapshot().Connection.Reconnect)
	d.mu.Lock()
	d.conn = conn
	d.mu.Unlock()
	d.recordKillSwitchResult(nil)
	// A late cancellation leaves the verified tunnel with its owner for
	// serialized teardown. Never write a superseded target to history.
	if ctx.Err() == context.Canceled {
		return ctx.Err()
	}

	// Reload config from disk before saving so we don't clobber settings
	// changed by the TUI (e.g., kill switch, protocol) with stale values.
	if latest, err := config.Load(); err != nil {
		log.Printf("Connect: could not reload config before saving last server: %v", err)
	} else {
		latest.Server.LastServer = server.Name
		latest.Server.LastCountry = server.ExitCountry
		latest.AddHistory(server.Name)
		if err := latest.Save(); err != nil {
			log.Printf("Connect: could not save last server: %v", err)
		} else {
			// Publish only history. Other disk edits require explicit application.
			current := *d.configSnapshot()
			current.Server.LastServer = latest.Server.LastServer
			current.Server.LastCountry = latest.Server.LastCountry
			current.Server.History = latest.Server.History
			d.publishConfig(&current)
		}
	}

	// Start stats broadcast ticker
	go d.broadcastStats(conn)

	return nil
}

func (d *Daemon) cmdDisconnect() *ipc.Response {
	d.controlMu.Lock()
	defer d.controlMu.Unlock()
	if d.client != nil {
		d.manualEpoch, d.hasManualIntent = d.client.SessionEpoch(), true
	}
	pending := d.cancelAttempt()
	d.connectMu.Lock()
	defer d.connectMu.Unlock()
	d.mu.Lock()
	conn := d.conn
	d.attemptError = ""
	d.mu.Unlock()

	if conn == nil {
		// A failed connect can leave the non-strict runtime firewall loaded
		// with no Connection object attached. Explicit disconnect must still
		// remove those runtime rules (keeping the boot preference marker).
		if d.cfg.Connection.KillSwitch && !d.cfg.Connection.StrictKillSwitch {
			if err := vpn.DisableKillSwitchRuntime(); err != nil {
				return &ipc.Response{OK: false, Error: fmt.Sprintf("remove runtime kill switch: %v", err)}
			}
			d.runtimeOff.Store(true)
			d.recordKillSwitchResult(nil)
		}
		if pending {
			d.broadcast(&ipc.Event{Type: "state-changed", Data: ipc.MarshalData(ipc.StateChangedData{State: "Disconnected"})})
		}
		return &ipc.Response{OK: true}
	}

	if err := conn.Disconnect(); err != nil {
		return &ipc.Response{OK: false, Error: err.Error()}
	}
	d.mu.Lock()
	d.conn = nil
	d.runtimeOff.Store(d.cfg.Connection.KillSwitch && !d.cfg.Connection.StrictKillSwitch)
	d.mu.Unlock()
	if !d.cfg.Connection.KillSwitch || !d.cfg.Connection.StrictKillSwitch {
		d.recordKillSwitchResult(nil)
	}
	return &ipc.Response{OK: true}
}

func (d *Daemon) cmdLogin(params json.RawMessage, peer *ipc.Conn) *ipc.Response {
	d.loginMu.Lock()
	defer d.loginMu.Unlock()
	d.initSessionMu.Lock()
	defer d.initSessionMu.Unlock()

	d.mu.RLock()
	cleanupPending := d.sessionNotice == "cleanup_failed" && d.conn != nil
	d.mu.RUnlock()
	if cleanupPending {
		return &ipc.Response{Error: "network cleanup pending, retry disconnect first"}
	}
	if d.client.IsAuthenticated() {
		return &ipc.Response{Error: "session already exists, check status before signing in"}
	}
	var p ipc.LoginParams
	if err := json.Unmarshal(params, &p); err != nil {
		return &ipc.Response{OK: false, Error: fmt.Sprintf("invalid params: %v", err)}
	}

	ctx, cancel := context.WithTimeout(d.ctx, 30*time.Second)
	defer cancel()

	if p.TwoFA != "" && !api.Valid2FACode(p.TwoFA) {
		return &ipc.Response{Error: "invalid 2fa code: expected 6 digits"}
	}
	resume := d.pending != nil && d.pending.peer == peer && d.pending.username == p.Username && p.TwoFA != ""
	if !resume {
		if p.Username == "" || p.Password == "" {
			return &ipc.Response{Error: "login expired, sign in again"}
		}
		d.dropFactor()
		authResp, err := d.client.Login(ctx, p.Username, p.Password)
		if err != nil {
			return &ipc.Response{Error: err.Error()}
		}
		resume = api.Needs2FA(authResp)
	}
	if resume {
		if p.TwoFA == "" {
			d.bindFactor(peer, p.Username)
			return &ipc.Response{Error: "2fa_required"}
		}
		err := d.client.Submit2FA(ctx, p.TwoFA)
		d.dropFactor()
		if err != nil {
			return &ipc.Response{Error: err.Error()}
		}
	}
	// A new login is allowed only when there is no existing identity.
	session := d.client.GetSession()
	if d.store != nil {
		if err := d.store.Save(&session); err != nil {
			log.Printf("Login: failed to persist session: %v", err)
			revokeCtx, revokeCancel := context.WithTimeout(d.ctx, 15*time.Second)
			revokeErr := d.client.Logout(revokeCtx)
			revokeCancel()
			d.client.SetSession("", "", "")
			cleanupErr := d.store.Delete()
			if cleanupErr != nil {
				return &ipc.Response{Error: errors.Join(err, revokeErr, cleanupErr).Error()}
			}
			if revokeErr != nil {
				return &ipc.Response{OK: false, Error: fmt.Sprintf("session could not be saved: %v; remote session revocation also failed: %v", err, revokeErr)}
			}
			return &ipc.Response{OK: false, Error: fmt.Sprintf("session could not be saved: %v (remote session revoked)", err)}
		}
	}

	// Load VPN info and servers
	err := d.initSession()
	d.noteInitResult(err)
	if !d.client.IsAuthenticated() {
		return &ipc.Response{Error: "session rejected during login"}
	}
	return &ipc.Response{OK: true}
}

func (d *Daemon) cmdServers() *ipc.Response {
	if !d.verified() {
		return &ipc.Response{Error: "no verified session"}
	}
	d.mu.RLock()
	servers := d.serverList
	d.mu.RUnlock()

	filtered := api.FilterServers(servers, api.ServerFilter{OnlineOnly: true}, d.userTier())

	entries := make([]ipc.ServerEntry, 0, len(filtered))
	for _, s := range filtered {
		entries = append(entries, ipc.ServerEntry{
			Score:    s.Score,
			Name:     s.Name,
			Country:  s.ExitCountry,
			City:     s.City,
			Load:     s.Load,
			Tier:     s.Tier,
			Features: s.Features,
			Online:   true,
		})
	}

	return &ipc.Response{OK: true, Data: ipc.MarshalData(ipc.ServersData{Servers: entries})}
}

func (d *Daemon) cmdLogout() *ipc.Response {
	d.controlMu.Lock()
	defer d.controlMu.Unlock()
	if d.client != nil {
		d.manualEpoch, d.hasManualIntent = d.client.SessionEpoch(), true
	}
	d.cancelAttempt()
	d.connectMu.Lock()
	defer d.connectMu.Unlock()
	d.loginMu.Lock()
	defer d.loginMu.Unlock()
	d.initSessionMu.Lock()
	defer d.initSessionMu.Unlock()

	d.dropFactor()
	var cleanupErr error
	d.mu.RLock()
	conn := d.conn
	d.mu.RUnlock()
	if conn != nil {
		cleanupErr = conn.Disconnect()
		d.retryExplicitLogout = cleanupErr != nil
		if cleanupErr == nil {
			d.runtimeOff.Store(d.cfg.Connection.KillSwitch && !d.cfg.Connection.StrictKillSwitch)
			d.mu.Lock()
			d.conn = nil
			d.mu.Unlock()
		}
	}

	if conn == nil && d.configSnapshot().Connection.KillSwitch && !d.configSnapshot().Connection.StrictKillSwitch {
		cleanupErr = d.finishIdleDisconnect()
		d.recordKillSwitchResult(cleanupErr)
	}
	// Attempt remote revocation while the access token is still available.
	var remoteErr error
	if d.client != nil && d.client.IsAuthenticated() {
		ctx, cancel := context.WithTimeout(d.ctx, 15*time.Second)
		remoteErr = d.client.Logout(ctx)
		cancel()
	}

	// Always clear local state and delete credential files, regardless of
	// whether remote revocation succeeded.
	if d.client != nil {
		d.client.SetSession("", "", "")
	}
	d.mu.Lock()
	d.vpnInfo = nil
	d.attemptError = ""
	d.sessionNotice = ""
	if cleanupErr != nil {
		d.sessionNotice = "cleanup_failed"
	}
	d.serverList = nil
	d.mu.Unlock()

	var localErr error
	if d.store != nil {
		localErr = d.store.Delete()
	}

	state := ipc.StateChangedData{State: "Disconnected"}
	if localErr != nil {
		d.mu.Lock()
		d.sessionNotice = "cleanup_failed"
		d.mu.Unlock()
	}
	if cleanupErr != nil {
		state.State = "Error"
		state.Error = cleanupErr.Error()
	}
	d.broadcast(&ipc.Event{Type: "state-changed", Data: ipc.MarshalData(state)})
	var failures []error
	if cleanupErr != nil {
		failures = append(failures, fmt.Errorf("network cleanup failed: %w", cleanupErr))
	}
	if remoteErr != nil {
		failures = append(failures, fmt.Errorf("remote logout failed: %w", remoteErr))
	}
	if localErr != nil {
		failures = append(failures, fmt.Errorf("local session cleanup failed: %w", localErr))
	}
	if err := errors.Join(failures...); err != nil {
		return &ipc.Response{Error: err.Error()}
	}
	return &ipc.Response{OK: true}
}

// settingsSavedError reports a failure after the configuration file was
// already written. Saved lets clients keep their snapshot in sync instead of
// treating the attempted values as unsaved edits.
func settingsSavedError(format string, args ...any) *ipc.Response {
	return &ipc.Response{OK: false, Saved: true, Error: fmt.Sprintf(format, args...)}
}

func settingsSavedFailure(syncErr error, format string, args ...any) *ipc.Response {
	resp := settingsSavedError(format, args...)
	if syncErr != nil {
		resp.Error += "; " + syncErr.Error()
	}
	return resp
}

type settingsChange struct {
	before, next *config.Config
	patch        ipc.SettingsUpdate
	pending      *api.LogicalServer
	protocol     string
	syncErr      error
}

func firewallChanged(a, b *config.Config) bool {
	return a.Connection.KillSwitch != b.Connection.KillSwitch ||
		a.Connection.StrictKillSwitch != b.Connection.StrictKillSwitch ||
		a.Firewall.AllowDHCPv6 != b.Firewall.AllowDHCPv6 ||
		!slices.Equal(a.Firewall.LANPrefixes(), b.Firewall.LANPrefixes())
}

// Save before interrupting an attempt. Serialize the read/merge/write with
// the worker's initial reload and its final last-server history update.
func (d *Daemon) saveSettings(params json.RawMessage) (*settingsChange, *ipc.Response) {
	d.cfgIO.Lock()
	defer d.cfgIO.Unlock()
	before := d.configSnapshot()
	previous := before.Features
	d.mu.RLock()
	live, pending, protocol := d.conn, d.attemptServer, d.attemptProtocol
	d.mu.RUnlock()
	target := pending
	if target == nil && live != nil {
		target = live.FeatureServer()
	}
	next, err := config.Load()
	if err != nil {
		return nil, &ipc.Response{Error: fmt.Sprintf("reload config: %v", err)}
	}
	var patch ipc.SettingsUpdate
	var saveSyncErr error
	if len(params) > 0 && string(params) != "null" {
		if err := json.Unmarshal(params, &patch); err != nil {
			return nil, &ipc.Response{Error: "invalid settings"}
		}
		if (patch.Scope == "favorite-add" || patch.Scope == "favorite-toggle") && !next.Server.IsFavorite(patch.Favorite) {
			d.mu.RLock()
			state := d.sessionStateLocked()
			server := api.FindServerByName(d.serverList, patch.Favorite)
			d.mu.RUnlock()
			if state == "not_authenticated" {
				return nil, &ipc.Response{Error: "not authenticated"}
			}
			if state != "" {
				return nil, &ipc.Response{Error: "session verification pending, try again later"}
			}
			if server == nil || !server.IsOnline() || server.EffectiveTier() > d.userTier() {
				return nil, &ipc.Response{Error: "server unavailable for this account"}
			}
			patch.Favorite = server.Name
		}
		if err := mergeSettings(next, patch); err != nil {
			return nil, &ipc.Response{Error: err.Error()}
		}
		if patch.Scope == "preferences" && ((next.Features.PortForwarding && !previous.PortForwarding) || (next.Features.ModerateNAT && !previous.ModerateNAT)) {
			if err := certificateFeatures(next.Features).Check(d.userTier(), target, api.FeatureFlags{}); err != nil {
				return nil, &ipc.Response{Error: err.Error()}
			}
		}
		if err := next.Save(); err != nil {
			if !config.IsPersisted(err) {
				return nil, &ipc.Response{Error: fmt.Sprintf("save settings: %v", err)}
			}
			// Rename already replaced the file; continue applying the new
			// values and surface the durability warning in the final reply.
			saveSyncErr = err
			log.Printf("Settings: %v", err)
		}
	}
	if strings.HasPrefix(patch.Scope, "favorite-") || patch.Scope == "auto-connect" {
		current := *before
		if patch.Scope == "auto-connect" {
			current.Connection.AutoConnect = next.Connection.AutoConnect
			current.Connection.AutoConnectLast = next.Connection.AutoConnectLast
		} else {
			current.Server.Favorites = next.Server.Favorites
		}
		d.publishConfig(&current)
		r := &ipc.Response{OK: true}
		if saveSyncErr != nil {
			r = settingsSavedError("settings saved, %v", saveSyncErr)
		}
		r.Data = ipc.MarshalData(&current)
		return nil, r
	}
	if patch.Scope == "filters" {
		live := *before
		if err := mergeSettings(&live, patch); err != nil {
			return nil, settingsSavedFailure(saveSyncErr, "%s", err.Error())
		}
		d.publishConfig(&live)
		if saveSyncErr != nil {
			return nil, settingsSavedError("settings saved, %v", saveSyncErr)
		}
		return nil, &ipc.Response{OK: true}
	}

	profileChanged := before.Features != next.Features || before.Connection.Protocol != next.Connection.Protocol
	healthy := d.killSwitchFailure() == "" && vpn.PersistenceError() == nil
	if pending != nil && healthy && !patch.DisconnectAfterSave && !profileChanged && !firewallChanged(before, next) {
		// The worker reads the latest reconnect preference when publishing.
		d.publishConfig(next)
		if live != nil {
			live.EnableReconnect(next.Connection.Reconnect)
		}
		if saveSyncErr != nil {
			r := settingsSavedError("settings saved, %v", saveSyncErr)
			r.Data = ipc.MarshalData(next)
			return nil, r
		}
		return nil, &ipc.Response{OK: true, Data: ipc.MarshalData(next)}
	}
	if pending != nil {
		d.cancelAttempt()
	}
	return &settingsChange{before: before, next: next, patch: patch, pending: pending, protocol: protocol, syncErr: saveSyncErr}, nil
}

func (d *Daemon) cmdSettings(params json.RawMessage) (result *ipc.Response) {
	d.controlMu.Lock()
	defer d.controlMu.Unlock()

	// A worker holds connectMu for the entire handshake. Stage its update
	// first so a replacement can cancel it before waiting for cleanup.
	change, reply := d.saveSettings(params)
	if reply != nil {
		return reply
	}
	d.connectMu.Lock()
	defer d.connectMu.Unlock()
	beforeSave, next, patch, saveSyncErr := change.before, change.next, change.patch, change.syncErr
	d.mu.RLock()
	liveConn := d.conn
	d.mu.RUnlock()
	target := change.pending
	if target == nil && liveConn != nil {
		target = liveConn.FeatureServer()
	}
	d.publishConfig(next)
	defer func() {
		if result != nil && result.Saved {
			result.Data = ipc.MarshalData(next)
		}
	}()
	if liveConn != nil {
		liveConn.EnableReconnect(next.Connection.Reconnect)
	}
	newKS := next.Connection.KillSwitch
	newStrict := next.Connection.StrictKillSwitch
	allowedLAN := next.Firewall.LANPrefixes()
	allowDHCPv6 := next.Firewall.AllowDHCPv6

	profileChanged := beforeSave.Features != next.Features || beforeSave.Connection.Protocol != next.Connection.Protocol
	policyChanged := firewallChanged(beforeSave, next)
	// Join a reconnecting monitor before replacing its firewall policy.
	restart := change.pending != nil || profileChanged || (policyChanged && liveConn != nil && liveConn.State() != vpn.StateConnected)
	if target != nil && restart {
		if liveConn != nil {
			liveConn.SuppressDisconnectEvents(true)
			if err := liveConn.DisconnectForSwitch(); err != nil {
				liveConn.SuppressDisconnectEvents(false)
				return settingsSavedFailure(saveSyncErr, "settings saved, disconnect failed: %v", err)
			}
			d.mu.Lock()
			d.conn = nil
			d.mu.Unlock()
		}
		var setupErr error
		if patch.DisconnectAfterSave && newKS && !newStrict {
			setupErr = d.finishIdleDisconnect()
		} else {
			setupErr = d.applyStandaloneKillSwitch(newKS)
		}
		d.recordKillSwitchResult(setupErr)
		if setupErr != nil {
			return settingsSavedFailure(saveSyncErr, "settings saved, firewall failed: %v", setupErr)
		}
		if !patch.DisconnectAfterSave {
			if d.ctx.Err() != nil || !d.verified() {
				return settingsSavedFailure(saveSyncErr, "settings saved, sign in to reconnect")
			}
			protocol := next.Connection.Protocol
			if change.pending != nil && change.protocol != "" && beforeSave.Connection.Protocol == protocol {
				protocol = change.protocol
			}
			d.launchConnectLocked(target, protocol)
		}
		if saveSyncErr != nil {
			return settingsSavedError("settings saved, %v", saveSyncErr)
		}
		return &ipc.Response{OK: true, Data: ipc.MarshalData(next)}
	}
	if patch.Scope == "preferences" && !profileChanged && !policyChanged && d.killSwitchFailure() == "" && vpn.PersistenceError() == nil {
		if saveSyncErr != nil {
			return settingsSavedError("settings saved, %v", saveSyncErr)
		}
		return &ipc.Response{OK: true, Data: ipc.MarshalData(next)}
	}
	var applyErr error
	if liveConn == nil && newKS && !newStrict && d.runtimeOff.Load() {
		// A preference save or reload is not a request to resume runtime blocking.
		applyErr = vpn.EnsureBootOnly(d.startupFirewallPolicy())
	} else if liveConn != nil && liveConn.State() != vpn.StateError && liveConn.State() != vpn.StateDisconnected {
		applyErr = liveConn.ApplyKillSwitchSettings(newKS, newStrict, allowedLAN, allowDHCPv6)
	} else {
		// Standalone/disconnected reconciliation is idempotent and always
		// attempts the requested state, so re-sending the same setting after
		// a failed nft apply retries it.
		if liveConn != nil && liveConn.State() == vpn.StateError {
			liveConn.SetIdleProtection(newKS, newStrict)
		}
		applyErr = d.applyStandaloneKillSwitch(newKS)
	}
	d.recordKillSwitchResult(applyErr)
	if applyErr != nil {
		log.Printf("Settings apply failed: %v", applyErr)
		return settingsSavedFailure(saveSyncErr, "settings saved but apply failed: %v", applyErr)
	}
	if saveSyncErr != nil {
		return settingsSavedError("settings saved, %v", saveSyncErr)
	}
	return &ipc.Response{OK: true, Data: ipc.MarshalData(next)}
}

func (d *Daemon) userTier() int {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.vpnInfo != nil {
		return d.vpnInfo.VPN.MaxTier
	}
	return 0
}

// onSystemWake is called by the sleep monitor when the system resumes from suspend.
func (d *Daemon) onSystemWake() {
	d.retryInitSessionIfStuck()

	d.mu.RLock()
	conn := d.conn
	d.mu.RUnlock()

	if conn == nil {
		return
	}

	// Signal the connection's monitor/reconnect loop to act immediately
	conn.TriggerReconnect()
}

// onNetworkChange is called by the network monitor when a link state
// or address change is observed on the physical network (F-12 fix).
// Behaves identically to onSystemWake — the connection layer is the
// source of truth for whether a reconnect is actually needed, so we
// just poke wakeCh and let monitorConnection decide.
//
// We also refresh the LAN snapshot before the reconnect check. When
// the physical NIC goes down, the kernel purges LAN routes from our
// VPN table, and when it comes back up it only repopulates main —
// meaning even the "handshake is still healthy, no reconnect needed"
// path needs to reinstall its LAN routes to keep local network
// access working without tearing down the tunnel.
func (d *Daemon) onNetworkChange() {
	d.retryInitSessionIfStuck()
	d.connectMu.Lock()
	defer d.connectMu.Unlock()
	if d.ctx.Err() != nil {
		return
	}

	d.mu.RLock()
	conn := d.conn
	d.mu.RUnlock()

	if conn == nil || conn.State() == vpn.StateDisconnected || conn.State() == vpn.StateError {
		// Only reconcile an existing standalone table. Explicit non-strict
		// disconnects must not turn the firewall back on.
		cfg := d.configSnapshot()
		if !d.runtimeOff.Load() && cfg.Connection.KillSwitch && len(cfg.Firewall.AllowedLAN) > 0 && vpn.VerifyKillSwitch() == nil {
			if d.killSwitchFailure() == "" && vpn.PersistenceError() == nil && vpn.VerifyKillSwitchPolicy(d.startupFirewallPolicy()) == nil {
				return
			}
			err := d.applyStandaloneKillSwitch(true)
			d.recordKillSwitchResult(err)
			if err != nil {
				log.Printf("refresh standalone LAN rules: %v", err)
			}
		}
		return
	}
	conn.RefreshLANSnapshot()
	if err := conn.RefreshFirewallPolicy(); err != nil {
		d.recordKillSwitchResult(err)
		log.Printf("Network change: firewall LAN policy refresh: %v", err)
	}
	conn.TriggerReconnect()
}

// retryInitSessionIfStuck recovers from a startup where the initial
// initSession failed before the network was usable (e.g. preboot kill
// switch + DHCP not yet completed, DNS not ready). In that state the
// daemon kept the saved session but never loaded a server list, and
// would stay that way until the next process restart — every connect
// attempt failing with "no servers loaded (not authenticated?)".
//
// We re-run initSession when:
//   - the session is still authenticated (so we have something to
//     restore), and
//   - the account is unverified or the server list is empty, and
//   - no VPN is up (we don't want to interfere with a live tunnel).
//
// initSessionMu.TryLock prevents a flurry of WiFi link events from
// stacking up multiple in-flight retries; if one is already running,
// the next event becomes a no-op and the in-flight call will see the
// fresh network state itself.
//
// On a successful recovery we also kick autoConnect once: the original
// goroutine has already returned (sessionReady fired with no servers),
// so without this the user would have to connect manually even with
// AutoConnect enabled.
func (d *Daemon) retryInitSessionIfStuck() {
	d.mu.RLock()
	needsRetry := d.client.IsAuthenticated() &&
		(d.vpnInfo == nil || len(d.serverList) == 0) &&
		d.conn == nil
	nextAttempt := d.initNextAttempt
	d.mu.RUnlock()
	if !needsRetry {
		return
	}

	// Pacing gate. Netlink events are not a signal that anything has
	// changed at Proton's end — on a laptop they fire continuously from
	// WiFi roaming, powersave carrier flaps, DHCP renewals, IPv6
	// privacy-address rotation and container veth churn. Retrying a
	// failed init on every one of them is what turned a single 429 into
	// a permanent one.
	if !nextAttempt.IsZero() && time.Now().Before(nextAttempt) {
		return
	}

	// If the API client is already parked in a rate-limit cooldown there
	// is nothing to gain by starting an attempt that cannot send.
	if remaining := d.client.RateLimitedFor(); remaining > 0 {
		return
	}

	if !d.initSessionMu.TryLock() {
		return
	}
	go func() {
		defer d.initSessionMu.Unlock()

		// Re-check under the lock: the attempt we queued behind may have
		// already succeeded, making this one redundant.
		d.mu.RLock()
		stillStuck := d.client.IsAuthenticated() && (d.vpnInfo == nil || len(d.serverList) == 0) && d.conn == nil
		d.mu.RUnlock()
		if !stillStuck {
			return
		}

		log.Printf("Bootstrap recovery: re-running initSession (no servers loaded)")
		d.noteInitResult(d.initSession())

		d.mu.RLock()
		recovered := d.vpnInfo != nil && len(d.serverList) > 0 && d.conn == nil
		d.mu.RUnlock()
		if recovered && d.configSnapshot().Connection.AutoConnect {
			go d.doAutoConnect()
		}
	}()
}

func (d *Daemon) broadcast(evt *ipc.Event) {
	d.clientsMu.RLock()
	defer d.clientsMu.RUnlock()
	for c, events := range d.clients {
		select {
		case events <- evt:
		default:
			c.Close()
		}
	}
}

func (d *Daemon) broadcastStats(owner *vpn.Connection) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-d.ctx.Done():
			return
		case <-ticker.C:
			d.mu.RLock()
			conn := d.conn
			d.mu.RUnlock()

			if conn != owner {
				return
			}

			// During reconnection, keep the goroutine alive but skip stats.
			// This prevents the goroutine from exiting permanently when the
			// connection temporarily enters Reconnecting/Connecting state.
			if conn.State() != vpn.StateConnected {
				continue
			}

			stats, err := conn.Stats()
			if err != nil {
				continue
			}

			d.broadcast(&ipc.Event{
				Type: "stats-update",
				Data: ipc.MarshalData(ipc.StatsUpdateData{
					RxBytes:   stats.RxBytes,
					TxBytes:   stats.TxBytes,
					Handshake: stats.LastHandshake.Unix(),
				}),
			})
		}
	}
}

const maxFavorites = 1000

func mergeSettings(dst *config.Config, patch ipc.SettingsUpdate) error {
	v := patch.Values
	switch patch.Scope {
	case "favorite-add", "favorite-remove", "favorite-toggle":
		name := patch.Favorite
		if len(name) == 0 || len(name) > 128 || strings.IndexFunc(name, func(r rune) bool { return r < 33 || r > 126 }) >= 0 {
			return fmt.Errorf("invalid server name")
		}
		exists := dst.Server.IsFavorite(name)
		remove := patch.Scope == "favorite-remove" || (patch.Scope == "favorite-toggle" && exists)
		if remove {
			dst.Server.Favorites = slices.DeleteFunc(slices.Clone(dst.Server.Favorites), func(f string) bool { return strings.EqualFold(f, name) })
		} else if !exists {
			if len(dst.Server.Favorites) >= maxFavorites {
				return fmt.Errorf("favorite limit reached (%d), remove a favorite first", maxFavorites)
			}
			dst.Server.Favorites = append(slices.Clone(dst.Server.Favorites), name)
		}
	case "auto-connect":
		return dst.Connection.SetAutoConnectMode(v.Connection.AutoConnectMode())
	case "killswitch":
		dst.Connection.KillSwitch = v.Connection.KillSwitch
	case "preferences":
		if !config.ValidProtocol(v.Connection.Protocol) {
			return fmt.Errorf("invalid protocol")
		}
		if v.Features.NetShield < 0 || v.Features.NetShield > 2 {
			return fmt.Errorf("invalid NetShield level")
		}
		before := patch.Before
		if before == nil || before.Firewall.AllowDHCPv6 != v.Firewall.AllowDHCPv6 {
			dst.Firewall.AllowDHCPv6 = v.Firewall.AllowDHCPv6
		}
		if before != nil && before.Firewall.LANMode() != v.Firewall.LANMode() {
			dst.Firewall.SetLANMode(v.Firewall.LANMode())
		}
		if before == nil || before.Connection.Protocol != v.Connection.Protocol {
			dst.Connection.Protocol = v.Connection.Protocol
		}
		if before == nil || before.Connection.KillSwitch != v.Connection.KillSwitch {
			dst.Connection.KillSwitch = v.Connection.KillSwitch
		}
		if before == nil || before.Connection.StrictKillSwitch != v.Connection.StrictKillSwitch {
			dst.Connection.StrictKillSwitch = v.Connection.StrictKillSwitch
		}
		if before == nil || before.Connection.Reconnect != v.Connection.Reconnect {
			dst.Connection.Reconnect = v.Connection.Reconnect
		}
		if before == nil || before.Connection.AutoConnectMode() != v.Connection.AutoConnectMode() {
			if err := dst.Connection.SetAutoConnectMode(v.Connection.AutoConnectMode()); err != nil {
				return err
			}
		}
		if before == nil || before.Features.NetShield != v.Features.NetShield {
			dst.Features.NetShield = v.Features.NetShield
		}
		if before == nil || before.Features.ModerateNAT != v.Features.ModerateNAT {
			dst.Features.ModerateNAT = v.Features.ModerateNAT
		}
		if before == nil || before.Features.PortForwarding != v.Features.PortForwarding {
			dst.Features.PortForwarding = v.Features.PortForwarding
		}
		if dst.Features.PortForwarding && dst.Features.ModerateNAT {
			return fmt.Errorf("port forwarding conflicts with Moderate NAT")
		}
		if before == nil || before.Features.VPNAccelerator != v.Features.VPNAccelerator {
			dst.Features.VPNAccelerator = v.Features.VPNAccelerator
		}
		if before == nil || before.UI != v.UI {
			dst.UI = v.UI
		}
		if before == nil || !slices.Equal(before.DNS.CustomDNS, v.DNS.CustomDNS) {
			dst.DNS = v.DNS
		}
	case "filters":
		dst.Server.FilterTor = v.Server.FilterTor
		dst.Server.FilterStreaming = v.Server.FilterStreaming
		dst.Server.FilterP2P = v.Server.FilterP2P
		dst.Server.FilterSecureCore = v.Server.FilterSecureCore
	default:
		return fmt.Errorf("unknown settings scope")
	}
	return nil
}

// Catch the gap between the first nft transaction and netlink subscription,
// and recover from lost route notifications without rewriting stable rules.
func (d *Daemon) watchLAN() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		cfg := d.configSnapshot()
		if cfg.Connection.KillSwitch && len(cfg.Firewall.AllowedLAN) > 0 {
			if policy, err := vpn.LoadPersistedFirewallPolicy(); err == nil && vpn.LANGrantsChanged(policy) {
				d.onNetworkChange()
			}
		}
		select {
		case <-d.ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
