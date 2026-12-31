package vpn

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"sync"
	"time"

	"pvpnex/internal/api"
	"pvpnex/internal/config"
	"pvpnex/internal/network"
	"pvpnex/internal/stealth"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// State represents the VPN connection state.
type State int

const (
	StateDisconnected State = iota
	StateConnecting
	StateConnected
	StateDisconnecting
	StateReconnecting
	StateError
)

func (s State) String() string {
	switch s {
	case StateDisconnected:
		return "Disconnected"
	case StateConnecting:
		return "Connecting"
	case StateConnected:
		return "Connected"
	case StateDisconnecting:
		return "Disconnecting"
	case StateReconnecting:
		return "Reconnecting"
	case StateError:
		return "Error"
	default:
		return "Unknown"
	}
}

// ConnectionInfo holds details about the active connection.
type ConnectionInfo struct {
	ServerName     string
	ServerIP       string
	ServerCountry  string
	EntryCountry   string // Non-empty for Secure Core connections
	ConnectedAt    time.Time
	State          State
	ForwardedPort  uint16
	ForwardedProto string // "TCP+UDP", "UDP", or "" when unmapped
	LastError      error
	RouteWarning   string
}

// Connection manages the full VPN connection lifecycle.
type Connection struct {
	mu sync.RWMutex

	client     *api.Client
	dnsBackend network.DNSBackend

	wg         *WireGuardManager
	stealthMgr *stealth.StealthManager
	routes     *RouteManager
	ks         *KillSwitch
	la         *LocalAgent
	portFwd    *PortForwarder
	sysctl     *sysctlHardener // F-10: ARP/LAN leak defenses
	info       ConnectionInfo
	protocol   string // "wireguard" or "stealth"
	onState    func(State)
	onLog      func(string)
	// suppressDisconnectEvents hides internal Disconnecting/Disconnected
	// notifications while this connection is being replaced by a switch.
	suppressDisconnectEvents bool

	// Reconnection state
	reconnect       bool
	reconnectCancel context.CancelFunc
	retryCancel     context.CancelFunc // current automatic retry, never the monitor
	monitorDone     chan struct{}
	lastServer      *api.LogicalServer
	lastCertFeats   api.CertificateFeatures
	lastKillSwitch  bool
	// strictKillSwitch makes the firewall policy independent of the tunnel:
	// Disconnect and daemon shutdown keep the rules loaded. Only an explicit
	// SetKillSwitch(false) removes them.
	strictKillSwitch bool
	lastCustomDNS    []string
	// Firewall options are copied from config by the daemon/TUI before
	// Connect. Defaults are deliberately restrictive: no LAN access and no
	// DHCPv6 unless explicitly configured.
	firewallAllowedLAN []string
	allowDHCPv6        bool
	lastFirewallPolicy FirewallPolicy

	// lastKeyPair / lastCert are the credentials the live tunnel was
	// built with. Proton certificates are valid for 7 days and are not
	// bound to a particular server, so a reconnect can reuse them.
	// Minting a fresh one per attempt — which is what this did before —
	// made every wake and every link flap cost a /vpn/v1/certificate
	// call, the most aggressively rate-limited endpoint we touch.
	lastKeyPair *api.KeyPair
	lastCert    *api.CertificateResponse

	// Wake channel — poked by daemon on system resume to skip backoff
	wakeCh chan struct{}
}

// tunnelLink returns the netlink.Link for whichever tunnel is active.
func (c *Connection) tunnelLink() netlink.Link {
	if c.stealthMgr != nil {
		return c.stealthMgr.Link()
	}
	if c.wg != nil {
		return c.wg.Link()
	}
	return nil
}

// tunnelIfIndex returns the interface index for whichever tunnel is active.
func (c *Connection) tunnelIfIndex() int {
	if c.stealthMgr != nil {
		return c.stealthMgr.IfIndex()
	}
	if c.wg != nil {
		return c.wg.IfIndex()
	}
	return 0
}

// NewConnection creates a new VPN connection manager.
func NewConnection(client *api.Client, dnsBackend network.DNSBackend) *Connection {
	return &Connection{
		client:     client,
		dnsBackend: dnsBackend,
		info:       ConnectionInfo{State: StateDisconnected},
		wakeCh:     make(chan struct{}, 1),
	}
}

// OnStateChange registers a callback for state changes.
func (c *Connection) OnStateChange(fn func(State)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.onState = fn
}

// OnLog registers a callback for log messages (from Local Agent etc.).
func (c *Connection) OnLog(fn func(string)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.onLog = fn
}

// SuppressDisconnectEvents hides this connection's internal Disconnecting and
// Disconnected notifications while a switch replaces it. Other states,
// especially Error on a failed switch, are still published so the failure
// remains visible.
func (c *Connection) SuppressDisconnectEvents(suppress bool) {
	c.mu.Lock()
	c.suppressDisconnectEvents = suppress
	c.mu.Unlock()
}

// Info returns the current connection info.
func (c *Connection) Info() ConnectionInfo {
	c.mu.RLock()
	defer c.mu.RUnlock()
	info := c.info
	// The port mapping is acquired in the background and can lapse, so
	// read it live rather than trusting what was set at connect time.
	if c.portFwd != nil {
		info.ForwardedPort, info.ForwardedProto = c.portFwd.status()
	}
	return info
}

// State returns the current connection state.
func (c *Connection) State() State {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.info.State
}

// Protocol returns the active protocol ("wireguard" or "stealth").
func (c *Connection) Protocol() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.protocol
}

// Connect establishes a VPN connection to the given server.
// On ANY failure, all partially-created resources are torn down so the
// host network is never left in a broken state.
//
// Protocol can be "wireguard", "stealth", or "smart".
// Smart mode tries WireGuard first, then falls back to stealth on failure.
func (c *Connection) Connect(ctx context.Context, server *api.LogicalServer, kp *api.KeyPair, cert *api.CertificateResponse, certFeatures api.CertificateFeatures, enableKillSwitch bool, protocol string, customDNS []string) error {
	if protocol != "" && !config.ValidProtocol(protocol) {
		return fmt.Errorf("invalid protocol")
	}
	c.setState(StateConnecting)

	// Store connection params for reconnection
	c.mu.Lock()
	c.lastServer = server
	c.lastCertFeats = certFeatures
	c.lastKillSwitch = enableKillSwitch
	c.lastCustomDNS = customDNS
	c.mu.Unlock()

	var err error
	if protocol == "" || protocol == "smart" {
		err = c.connectSmart(ctx, server, kp, cert, certFeatures, enableKillSwitch, customDNS)
	} else {
		err = c.connectWithProtocol(ctx, server, kp, cert, certFeatures, enableKillSwitch, protocol, customDNS)
	}

	if err == nil {
		// Start monitoring for reconnection
		c.monitorConnection()
	}
	return err
}

// connectSmart tries WireGuard first (5s timeout), falls back to stealth.
func (c *Connection) connectSmart(ctx context.Context, server *api.LogicalServer, kp *api.KeyPair, cert *api.CertificateResponse, certFeatures api.CertificateFeatures, enableKillSwitch bool, customDNS []string) error {
	if c.onLog != nil {
		c.onLog("Smart: trying WireGuard...")
	}

	// Try WireGuard with a short 5s probe timeout
	err := c.connectWithProtocol(ctx, server, kp, cert, certFeatures, enableKillSwitch, "wireguard", customDNS, 5*time.Second)
	if err == nil {
		if c.onLog != nil {
			c.onLog("Smart: WireGuard connected")
		}
		return nil
	}

	if c.State() == StateError {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, errFeaturePolicy) {
		return err
	}
	if c.onLog != nil {
		c.onLog("Smart: WireGuard blocked, switching to Stealth...")
	}

	// WireGuard failed — need fresh keys for the new connection
	kp2, err2 := api.GenerateKeyPair()
	if err2 != nil {
		return fmt.Errorf("smart fallback keygen: %w (original: %w)", err2, err)
	}
	cert2, err2 := c.client.RequestCert(ctx, kp2, certFeatures)
	if err2 != nil {
		return fmt.Errorf("smart fallback cert: %w (original: %w)", err2, err)
	}

	c.setState(StateConnecting)
	return c.connectWithProtocol(ctx, server, kp2, cert2, certFeatures, enableKillSwitch, "stealth", customDNS, 15*time.Second)
}

func (c *Connection) connectWithProtocol(ctx context.Context, server *api.LogicalServer, kp *api.KeyPair, cert *api.CertificateResponse, certFeatures api.CertificateFeatures, enableKillSwitch bool, protocol string, customDNS []string, laTimeout ...time.Duration) error {
	c.mu.Lock()
	c.protocol = protocol
	// Preserve an enabled kill switch on failed attempts/Smart fallback;
	// it is removed only by explicit Disconnect or disabling the setting.
	preserveOnError := enableKillSwitch || c.ks != nil
	c.mu.Unlock()

	err := c.doConnect(ctx, server, kp, cert, certFeatures, enableKillSwitch, protocol, customDNS, laTimeout...)
	if err != nil {
		if cleanupErr := c.teardown(preserveOnError); cleanupErr != nil {
			err = errors.Join(err, cleanupErr)
			c.setError(err)
			return err
		}
		c.setState(StateDisconnected)
		return err
	}
	return nil
}

// doConnect does the actual connection work. Caller handles cleanup on error.
func (c *Connection) doConnect(ctx context.Context, server *api.LogicalServer, kp *api.KeyPair, cert *api.CertificateResponse, certFeatures api.CertificateFeatures, enableKillSwitch bool, protocol string, customDNS []string, laTimeouts ...time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// Find best physical server
	if certFeatures.PortForwarding && (!server.IsP2P() || !certFeatures.RandomNAT) {
		return fmt.Errorf("Port Forwarding requires P2P and strict NAT")
	}
	ps := server.BestServer()
	if ps == nil {
		return fmt.Errorf("no online physical server for %s", server.Name)
	}

	serverIP := net.ParseIP(ps.EntryIP)
	if serverIP == nil {
		return fmt.Errorf("invalid server IP: %s", ps.EntryIP)
	}

	// Step 0: Swap the preboot kill switch table for a runtime one that
	// allows the NEW server IP, BEFORE bringing the tunnel up.
	//
	// Without this step, the preboot unit's table (loaded at early boot)
	// is still in force here — and it only allows the previous
	// connect's serverIP. Any handshake to a fresh server (different
	// IP) would be dropped by the policy-drop chain and time out. We
	// hit exactly this on Arch VM during F-3 verification: the
	// preboot table had server 79.127.141.56 baked in, but "fastest"
	// picked a stealth relay at 194.126.177.15, and the TCP dial for
	// the handshake timed out because the kill switch blocked it.
	//
	// If the user has the kill switch enabled, we replace the table
	// with one targeted at the new server (Enable is idempotent and
	// atomically swaps). If the user disabled the kill switch but a
	// preboot table is still sitting around (edge case: killswitch
	// toggled off without a reconnect, or daemon crashed mid-flow),
	// we tear it down here so the handshake can go through.
	// Resolve the Stealth TCP port before installing the firewall so the
	// server exception can be limited to the port the tunnel will use.
	stealthPort := stealth.DefaultStealthPort
	if protocol == "stealth" {
		clientCfg, cfgErr := c.client.GetClientConfig(ctx)
		if err := ctx.Err(); err != nil {
			return err
		}
		if cfgErr == nil && len(clientCfg.DefaultPorts.WireGuard.TCP) > 0 {
			stealthPort = clientCfg.DefaultPorts.WireGuard.TCP[0]
		}
	}

	c.mu.RLock()
	allowedLAN := append([]string(nil), c.firewallAllowedLAN...)
	allowDHCPv6 := c.allowDHCPv6
	c.mu.RUnlock()

	if enableKillSwitch {
		ks, err := NewKillSwitch()
		if err != nil {
			return fmt.Errorf("create kill switch: %w", err)
		}
		// Bootstrap without system DNS, even on a clean installation.
		var apiIPs []net.IP
		for _, s := range c.client.PinnedAPIIPs() {
			if ip := net.ParseIP(s); ip != nil {
				apiIPs = append(apiIPs, ip)
			}
		}
		if len(apiIPs) == 0 {
			return fmt.Errorf("no Proton API bootstrap address")
		}
		policy := FirewallPolicy{
			ServerIP:    serverIP,
			APIIPs:      apiIPs,
			Protocol:    protocol,
			StealthPort: stealthPort,
			APIPort:     APIPortFromBaseURL(c.client.BaseURL()),
			AllowedLAN:  allowedLAN,
			AllowDHCPv6: allowDHCPv6,
		}
		err = ks.EnablePolicy(policy)
		if ks.IsEnabled() {
			c.mu.Lock()
			c.ks = ks
			c.lastFirewallPolicy = ks.Policy()
			c.mu.Unlock()
		}
		if err != nil {
			return fmt.Errorf("enable kill switch: %w", err)
		}
	} else {
		// Kill switch not requested but preboot table may still exist.
		// Tear it down atomically so the handshake can dial out.
		if err := DisableKillSwitch(); err != nil {
			return err
		}
	}

	// Step 0.5: Apply sysctl hardening (F-10). This closes the ARP/LAN
	// leak class where the tunnel IP can be discovered via ARP on the
	// physical NIC. Apply is idempotent — on a reconnect the existing
	// hardener is reused and the already-changed values are not
	// re-saved (so Revert still restores the ORIGINAL pre-pVPNex values).
	c.mu.Lock()
	if c.sysctl == nil {
		h := newSysctlHardener()
		if err := h.Apply(); err != nil {
			c.mu.Unlock()
			return fmt.Errorf("apply sysctl hardening: %w", err)
		}
		c.sysctl = h
	}
	c.mu.Unlock()

	// Step 1: Create tunnel (kernel WireGuard or stealth WireGuard-over-TLS)
	if err := installIngress(leases{}); err != nil {
		return err
	}
	var tunnelLink netlink.Link
	var tunnelIfIndex int

	if protocol == "stealth" {
		sm := stealth.NewStealthManager()
		sm.OnLog = c.onLog
		sCfg := &stealth.StealthConfig{
			PrivateKey: kp.WireGuardPrivateKey,
			PublicKey:  ps.X25519PublicKey,
			ServerIP:   ps.EntryIP,
			Port:       stealthPort,
			Address:    DefaultVPNAddress,
		}
		if err := sm.Up(sCfg); err != nil {
			return fmt.Errorf("bring up stealth tunnel: %w", err)
		}
		c.mu.Lock()
		c.stealthMgr = sm
		c.mu.Unlock()
		tunnelLink = sm.Link()
		tunnelIfIndex = sm.IfIndex()
	} else {
		wg, err := NewWireGuardManager()
		if err != nil {
			return fmt.Errorf("create wireguard manager: %w", err)
		}
		wgCfg := &WireGuardConfig{
			PrivateKey: kp.WireGuardPrivateKey,
			PublicKey:  ps.X25519PublicKey,
			Endpoint:   fmt.Sprintf("%s:51820", ps.EntryIP),
			Address:    DefaultVPNAddress,
		}
		if err := wg.Up(wgCfg); err != nil {
			wg.Close()
			return fmt.Errorf("bring up wireguard: %w", err)
		}
		c.mu.Lock()
		c.wg = wg
		c.mu.Unlock()
		tunnelLink = wg.Link()
		tunnelIfIndex = wg.IfIndex()
	}

	// Step 2: Set up fwmark-based policy routing
	routes := NewRouteManager(tunnelLink, serverIP, allowedLAN...)
	routes.SetOnLog(c.onLog)
	if err := routes.Up(); err != nil {
		return fmt.Errorf("setup routes: %w", err)
	}
	c.mu.Lock()
	c.routes = routes
	c.mu.Unlock()

	if err := ctx.Err(); err != nil {
		return err
	}
	// Step 3: Start Local Agent (mTLS connection to VPN server)
	features := DefaultFeatures(&certFeatures, server)
	la, err := NewLocalAgent(kp, cert, ps.Domain, features)
	if err != nil {
		return fmt.Errorf("create local agent: %w", err)
	}
	la.mu.Lock()
	la.onLog = c.onLog
	la.mu.Unlock()
	c.mu.Lock()
	c.la = la
	c.mu.Unlock()

	laTimeout := 15 * time.Second
	if len(laTimeouts) > 0 && laTimeouts[0] > 0 {
		laTimeout = laTimeouts[0]
	}
	if err := la.waitConnected(ctx, laTimeout); err != nil {
		return fmt.Errorf("local agent: %w", err)
	}

	if err := ctx.Err(); err != nil {
		return err
	}
	// Step 4: Configure DNS
	// Never apply a legacy third-party DNS setting, including on reconnect.
	dnsServers := []net.IP{net.ParseIP("10.2.0.1")}
	if err := c.dnsBackend.SetDNS(tunnelIfIndex, dnsServers); err != nil {
		return fmt.Errorf("setup DNS (%s): %w\n"+
			"pVPNex will not connect without control of DNS, because queries "+
			"would otherwise reach your ISP unprotected. Enabling "+
			"systemd-resolved is usually the most reliable fix",
			c.dnsBackend.Name(), err)
	}

	// Step 5: Kill switch was already enabled at Step 0 (before tunnel
	// up) if requested. Refresh the API IP set now that the tunnel is
	// up — in-tunnel DNS can resolve vpn-api.proton.me to the current
	// set of addresses, which we then use to update the reconnect set
	// for this process. The next boot repeats DoH discovery. This
	// keeps the pinned list from going stale if Proton rotates API IPs.
	if enableKillSwitch {
		if ips, err := resolveAPIHosts(ctx, c.client.BaseURL()); err == nil && len(ips) > 0 {
			if err := c.refreshAPISet(ips); err != nil {
				return err
			}
		}
	}

	// Check both first connects and reconnects before reporting success.
	if enableKillSwitch {
		if err := VerifyKillSwitchPolicy(c.FirewallPolicy()); err != nil {
			if repairErr := c.RepairKillSwitch(); repairErr != nil {
				return fmt.Errorf("firewall verification: %v, repair failed: %w", err, repairErr)
			}
			if err := VerifyKillSwitchPolicy(c.FirewallPolicy()); err != nil {
				return fmt.Errorf("firewall verification after repair: %w", err)
			}
		}
		if err := VerifyRoutePolicy(); err != nil {
			return fmt.Errorf("route verification: %w", err)
		}
	}

	if err := c.dnsBackend.VerifyDNS(); err != nil {
		return fmt.Errorf("verify DNS: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if certFeatures.PortForwarding {
		// The lease worker outlives the connect call and stops before tunnel teardown.
		c.mu.RLock()
		onLog := c.onLog
		c.mu.RUnlock()
		pf := newPortForwarder(newTunnelNATPMClient(), installIngress, onLog)
		c.mu.Lock()
		c.portFwd = pf
		c.mu.Unlock()
	}

	// Success
	var entryCountry string
	if server.IsSecureCore() {
		entryCountry = server.EntryCountry
	}
	c.mu.Lock()
	// Remember the credentials this tunnel was built with so a reconnect
	// can reuse them instead of minting a new certificate.
	c.lastKeyPair = kp
	c.lastCert = cert
	c.info = ConnectionInfo{
		ServerName:    server.Name,
		ServerIP:      ps.EntryIP,
		ServerCountry: server.ExitCountry,
		EntryCountry:  entryCountry,
		ConnectedAt:   time.Now(),
		State:         StateConnected,
	}
	c.mu.Unlock()

	if c.onState != nil {
		c.onState(StateConnected)
	}

	return nil
}

// Keep a single source of truth for runtime verification, API dialing and
// subsequent LAN refreshes. A failed transaction must leave the old pins.
func (c *Connection) refreshAPISet(ips []net.IP) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ks == nil {
		return fmt.Errorf("missing firewall during API refresh")
	}
	if err := c.ks.RefreshAPIIPs(ips); err != nil {
		return fmt.Errorf("refresh API set: %w", err)
	}
	c.lastFirewallPolicy = c.ks.Policy()
	c.client.SetPinnedAPIIPs(uniqueIPv4(c.lastFirewallPolicy.APIIPs))
	return c.ks.WritePreboot()
}

// SetKillSwitch enables or disables the kill switch on a live connection.
// Can be called while connected — takes effect immediately.
func (c *Connection) SetKillSwitch(enable bool) error {
	c.mu.RLock()
	strict := c.strictKillSwitch
	lan := append([]string(nil), c.firewallAllowedLAN...)
	dhcpv6 := c.allowDHCPv6
	c.mu.RUnlock()
	return c.ApplyKillSwitchSettings(enable, strict, lan, dhcpv6)
}

// ApplyKillSwitchSettings atomically applies the complete kill-switch and
// firewall-option configuration to a live connection. It always re-applies
// the current policy (not only when the enable bool changes), so retrying
// the same setting recovers from an earlier apply failure and LAN/DHCPv6
// changes immediately update nftables, preboot rules and route permissions.
func (c *Connection) ApplyKillSwitchSettings(enable, strict bool, allowedLAN []string, allowDHCPv6 bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.info.State != StateConnected {
		return fmt.Errorf("connection changed, retry settings after reconnect")
	}
	c.strictKillSwitch = strict
	newLAN := append([]string(nil), allowedLAN...)
	oldLAN := append([]string(nil), c.firewallAllowedLAN...)
	oldDHCP := c.allowDHCPv6

	if !enable {
		if c.ks != nil {
			if err := c.ks.Disable(); err != nil {
				return err
			}
			c.ks = nil
		}
		c.lastKillSwitch = false
		c.firewallAllowedLAN = newLAN
		c.allowDHCPv6 = allowDHCPv6
		// Even with the firewall disabled, keep the VPN table's approved
		// LAN routes consistent with the saved setting.
		var routeErr error
		if c.routes != nil {
			routeErr = c.routes.SetAllowedLAN(newLAN)
		}
		if routeErr != nil {
			c.firewallAllowedLAN = oldLAN
			c.allowDHCPv6 = oldDHCP
			return fmt.Errorf("update LAN routes: %w", routeErr)
		}
		return nil
	}

	serverIP := net.ParseIP(c.info.ServerIP)
	if serverIP == nil {
		return fmt.Errorf("no active connection")
	}
	policy := c.lastFirewallPolicy
	if policy.Protocol == "" {
		policy.Protocol = c.protocol
	}
	policy.ServerIP = serverIP
	if c.client != nil {
		if apiIPs, err := ResolveAPIHosts(c.client.BaseURL()); err == nil && len(apiIPs) > 0 {
			policy.APIIPs = apiIPs
		} else if err != nil {
			log.Printf("kill switch: failed to refresh API hosts for apply: %v", err)
		}
		policy.APIPort = APIPortFromBaseURL(c.client.BaseURL())
	}
	if policy.StealthPort == 0 {
		policy.StealthPort = stealth.DefaultStealthPort
	}
	policy.AllowedLAN = newLAN
	policy.AllowDHCPv6 = allowDHCPv6

	ks, err := NewKillSwitch()
	if err != nil {
		return err
	}
	persistErr := ks.EnablePolicy(policy)
	if !ks.IsEnabled() {
		return persistErr
	}
	c.ks = ks
	c.lastFirewallPolicy = ks.Policy()
	if c.client != nil {
		c.client.SetPinnedAPIIPs(uniqueIPv4(c.lastFirewallPolicy.APIIPs))
	}
	c.lastKillSwitch = true
	c.firewallAllowedLAN = newLAN
	c.allowDHCPv6 = allowDHCPv6

	var routeErr error
	if c.routes != nil {
		routeErr = c.routes.SetAllowedLAN(newLAN)
	}
	if routeErr != nil {
		return errors.Join(persistErr, fmt.Errorf("firewall applied but updating LAN routes failed: %w", routeErr))
	}
	return persistErr
}

// FirewallPolicy returns the last applied firewall policy for verification
// and status reporting.
func (c *Connection) FirewallPolicy() FirewallPolicy {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.ks != nil {
		return c.ks.Policy()
	}
	return c.lastFirewallPolicy
}

// SetStrictKillSwitch configures whether the firewall policy survives
// tunnel teardown. Must be called before Connect / Disconnect to take effect
// on that lifecycle transition.
func (c *Connection) SetStrictKillSwitch(enabled bool) {
	c.mu.Lock()
	c.strictKillSwitch = enabled
	c.mu.Unlock()
}

// StrictKillSwitch reports whether persistent firewall mode is enabled.
func (c *Connection) StrictKillSwitch() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.strictKillSwitch
}

// ConfigureFirewall sets the configured firewall exceptions. Must be called
// before Connect. AllowedLAN entries are private or link-local CIDRs; AllowDHCPv6 keeps the
// link-local DHCPv6 client rule enabled. Both default to off/empty.
func (c *Connection) ConfigureFirewall(allowedLAN []string, allowDHCPv6 bool) {
	c.mu.Lock()
	c.firewallAllowedLAN = append([]string(nil), allowedLAN...)
	c.allowDHCPv6 = allowDHCPv6
	c.mu.Unlock()
}

// RepairKillSwitch atomically re-applies the last firewall policy. Used in
// both modes when post-connect verification finds the live rules missing or
// wrong, so teardown does not leave the host unprotected.
func (c *Connection) RepairKillSwitch() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.lastKillSwitch {
		return nil
	}
	policy := c.lastFirewallPolicy
	if serverIP := net.ParseIP(c.info.ServerIP); policy.ServerIP == nil && serverIP != nil {
		policy.ServerIP = serverIP
	}
	if policy.Protocol == "" {
		policy.Protocol = c.protocol
	}
	if policy.StealthPort == 0 {
		policy.StealthPort = stealth.DefaultStealthPort
	}
	if policy.APIPort == 0 && c.client != nil {
		policy.APIPort = APIPortFromBaseURL(c.client.BaseURL())
	}
	policy.AllowedLAN = append([]string(nil), c.firewallAllowedLAN...)
	policy.AllowDHCPv6 = c.allowDHCPv6

	ks, err := NewKillSwitch()
	if err != nil {
		return err
	}
	persistErr := ks.EnablePolicy(policy)
	if !ks.IsEnabled() {
		return persistErr
	}
	c.ks = ks
	c.lastFirewallPolicy = ks.Policy()
	return persistErr
}

// EnableReconnect enables automatic reconnection with exponential backoff.
// The monitor reads the preference at each recovery decision.
func (c *Connection) EnableReconnect(enabled bool) {
	c.mu.Lock()
	changed := c.reconnect != enabled
	c.reconnect = enabled
	if changed && !enabled && c.retryCancel != nil {
		c.retryCancel()
	}
	c.mu.Unlock()
}

// stopMonitor joins the worker before the caller decides whether to
// remove the firewall. A cancelled reconnect must never delete a newer table.
func (c *Connection) stopMonitor() {
	c.mu.Lock()
	cancel, done := c.reconnectCancel, c.monitorDone
	c.reconnectCancel = nil
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
}

// Disconnect tears down the VPN connection (user-initiated).
func (c *Connection) Disconnect() error {
	c.stopMonitor()
	retryCleanup := c.State() == StateError
	c.setState(StateDisconnecting)

	c.mu.RLock()
	preserveFirewall := shouldPreserveFirewall(false, c.strictKillSwitch, c.lastKillSwitch)
	c.mu.RUnlock()

	err := c.teardown(preserveFirewall)
	if retryCleanup {
		err = errors.Join(err, RestoreNetwork())
		if !preserveFirewall {
			err = errors.Join(err, DisableKillSwitchRuntime())
		}
	}
	if err != nil {
		c.setError(err)
		return err
	}

	c.setState(StateDisconnected)
	return nil
}

// DisconnectForSwitch tears down the current tunnel while keeping the
// firewall policy in place until the new connection
// atomically replaces the policy. This closes the delete-before-add gap when
// switching servers even in non-strict mode.
func (c *Connection) DisconnectForSwitch() error {
	c.stopMonitor()
	retryCleanup := c.State() == StateError
	c.setState(StateDisconnecting)
	err := c.teardown(true)
	if retryCleanup {
		err = errors.Join(err, RestoreNetwork())
	}
	if err != nil {
		c.setError(err)
		return err
	}
	c.setState(StateDisconnected)
	return nil
}

// shouldPreserveFirewall is the single policy decision for every teardown
// path. In strict mode an enabled kill switch is never removed by tunnel
// teardown, error cleanup, reconnect cancellation or daemon stop; only an
// explicit SetKillSwitch(false) / standalone DisableKillSwitch may remove it.
func shouldPreserveFirewall(requested, strict, killSwitchEnabled bool) bool {
	return requested || (strict && killSwitchEnabled)
}

// TriggerReconnect forces an immediate reconnection check.
// Called by the daemon when the system wakes from suspend.
func (c *Connection) TriggerReconnect() {
	if c.State() != StateConnected && c.State() != StateReconnecting {
		return
	}
	select {
	case c.wakeCh <- struct{}{}:
	default:
	}
}

// RefreshLANSnapshot re-installs the LAN snapshot into the VPN
// routing table. Called by the daemon's network-change handler after
// a link flap: when the physical NIC goes down, the kernel purges
// every route pointing at it from *every* table (including our
// custom VPN table), and when it comes back up the kernel only
// repopulates main — leaving LAN access broken even though the
// tunnel handshake is still healthy. A cheap, idempotent re-snapshot
// fixes it without forcing a full reconnect.
func (c *Connection) RefreshLANSnapshot() {
	c.mu.RLock()
	defer c.mu.RUnlock()
	routes := c.routes
	if c.info.State != StateConnected || routes == nil {
		return
	}
	routes.RefreshLANSnapshot()
}

// RefreshFirewallPolicy re-resolves actually connected approved LAN routes
// and atomically rewrites the live nftables policy (and persisted preboot
// policy) after a network/interface change. Keeps firewall rules and routing
// table permissions converged without reconnecting.
func (c *Connection) RefreshFirewallPolicy() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.info.State != StateConnected || !c.lastKillSwitch || c.ks == nil {
		return nil
	}
	policy := c.ks.Policy()
	policy.AllowedLAN = append([]string(nil), c.firewallAllowedLAN...)
	policy.AllowDHCPv6 = c.allowDHCPv6
	if !LANGrantsChanged(policy) && PersistenceError() == nil {
		return nil
	}
	err := c.ks.EnablePolicy(policy)
	c.lastFirewallPolicy = c.ks.Policy()
	return err
}

func (c *Connection) reconnectEnabled() bool { c.mu.RLock(); defer c.mu.RUnlock(); return c.reconnect }

// monitorConnection watches the WireGuard handshake and triggers
// reconnection if the tunnel goes stale. A cancelable context is always
// installed so Disconnect() can stop the monitor even when automatic
// reconnection is disabled.
func (c *Connection) monitorConnection() {
	ctx, cancel := context.WithCancel(context.Background())
	c.mu.Lock()
	c.reconnectCancel = cancel
	done := make(chan struct{})
	c.monitorDone = done
	c.mu.Unlock()

	go func() {
		defer close(done)
		var nextRenewal time.Time
		missedHandshakes := 0
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()

		for {
			c.mu.RLock()
			var terminal <-chan error
			if c.la != nil {
				terminal = c.la.errorCh
			}
			c.mu.RUnlock()
			select {
			case err := <-terminal:
				c.invalidateCredentials()
				if !c.reconnectEnabled() || errors.Is(err, errFeaturePolicy) {
					c.setError(errors.Join(err, c.teardown(true)))
					return
				}
				c.setState(StateReconnecting)
				c.doReconnect(ctx, false)
			case <-ctx.Done():
				return
			case <-c.wakeCh:
				if !c.reconnectEnabled() {
					continue
				}
				// System just woke up — check immediately
				if c.State() != StateConnected {
					return
				}
				log.Printf("Network or wake event, checking connection...")
				if c.onLog != nil {
					c.onLog("Network or wake event, checking connection...")
				}
				// Wait for the network to come back (WiFi reconnect, DHCP, etc.)
				// then check whether the tunnel survived suspend.
				available := c.waitForNetwork(ctx, 15*time.Second)
				if !c.reconnectEnabled() || ctx.Err() != nil {
					continue
				}
				if !available {
					log.Printf("Network unavailable after change, triggering reconnect")
					c.setState(StateReconnecting)
					if c.onLog != nil {
						c.onLog("Network unavailable after change, reconnecting...")
					}
					c.doReconnect(ctx, false)
					missedHandshakes = 0
					continue
				}
				// WireGuard rekeys every ~120s by design, so a tunnel
				// whose last handshake is 60-120s old is perfectly
				// healthy. The threshold here must be longer than that
				// rekey interval, otherwise routine wake/network-change
				// pokes will tear down a working tunnel mid-cycle and
				// burn through Proton's cert API quota (HTTP 429 / err
				// 2028). 150s gives the rekey a 30s grace window.
				stats, err := c.Stats()
				if err != nil || time.Since(stats.LastHandshake) > 150*time.Second {
					log.Printf("Connection stale after network or wake event (err=%v), triggering reconnect", err)
					c.setState(StateReconnecting)
					if c.onLog != nil {
						c.onLog("Connection stale after network or wake event, reconnecting...")
					}
					c.doReconnect(ctx, false)
					missedHandshakes = 0
					continue
				}
				log.Printf("Connection still healthy after network or wake event")
				if c.onLog != nil {
					c.onLog("Connection still healthy after network or wake event")
				}
				missedHandshakes = 0
			case <-ticker.C:
				if c.State() != StateConnected {
					return
				}
				warning := ""
				if err := AuditRoutePolicy(); err != nil {
					warning = err.Error()
				}
				c.mu.Lock()
				c.info.RouteWarning = warning
				c.mu.Unlock()
				if err := c.dnsBackend.VerifyDNS(); err != nil {
					if c.reconnectEnabled() {
						// doReconnect stops on ownership conflicts during teardown.
						c.setState(StateReconnecting)
						c.doReconnect(ctx, false)
						continue
					}
					c.setError(errors.Join(err, c.teardown(true)))
					return
				}
				now := time.Now()
				c.mu.RLock()
				cert, feats := c.lastCert, c.lastCertFeats
				c.mu.RUnlock()
				if cert != nil && cert.ExpirationTime > 0 && !now.Before(cert.ExpiresAt()) {
					if !c.reconnectEnabled() {
						c.setError(errors.Join(fmt.Errorf("VPN certificate expired"), c.teardown(true)))
						return
					}
					c.setState(StateReconnecting)
					c.doReconnect(ctx, false)
					continue
				}
				if renewalDue(cert, now) && !now.Before(nextRenewal) {
					nextRenewal = now.Add(5 * time.Minute)
					kp, err := api.GenerateKeyPair()
					var fresh *api.CertificateResponse
					if err == nil {
						fresh, err = c.client.RequestCert(ctx, kp, feats)
					}
					if ctx.Err() != nil {
						return
					}
					if err != nil || !usableRenewal(kp, fresh, time.Now()) {
						if err != nil {
							if wait := api.RetryAfter(err); wait > 5*time.Minute {
								nextRenewal = now.Add(wait)
							}
						}
						log.Print("Certificate renewal failed, retaining existing tunnel")
					} else {
						// Fetch before replacing the tunnel. Local Agent and WireGuard
						// must switch to the matching certificate and key together.
						c.mu.Lock()
						c.lastKeyPair = kp
						c.lastCert = fresh
						c.mu.Unlock()
						c.setState(StateReconnecting)
						c.doReconnect(ctx, true)
						missedHandshakes = 0
						continue
					}
				}
				if !c.reconnectEnabled() {
					continue
				}
				stats, err := c.Stats()
				if err != nil {
					missedHandshakes++
				} else if time.Since(stats.LastHandshake) > 3*time.Minute {
					missedHandshakes++
				} else {
					missedHandshakes = 0
				}

				// If we've missed handshakes for 30s, trigger reconnect
				if missedHandshakes >= 3 {
					c.setState(StateReconnecting)
					if c.onLog != nil {
						c.onLog("Connection stale, reconnecting...")
					}
					c.doReconnect(ctx, false)
					missedHandshakes = 0
					continue
				}
			}
		}
	}()
}

var errReconnectCleanup = errors.New("reconnect cleanup failed")

// doReconnect attempts to reconnect with exponential backoff.
// A planned certificate rotation gets one attempt even if automatic
// reconnect is off. Automatic retries consult the live preference.
func (c *Connection) doReconnect(parent context.Context, renewal bool) {
	c.mu.RLock()
	server := c.lastServer
	certFeats := c.lastCertFeats
	ks := c.lastKillSwitch
	protocol := c.protocol
	customDNS := c.lastCustomDNS
	c.mu.RUnlock()

	if server == nil {
		return
	}

	// Check if kill switch is active — if so, keep it during reconnection
	// to prevent traffic leaks.
	c.mu.RLock()
	hasKillSwitch := c.ks != nil
	c.mu.RUnlock()

	// Tear down the broken connection but preserve the kill switch
	log.Printf("Reconnect: tearing down stale connection (keepKillSwitch=%v)", hasKillSwitch)
	if err := c.teardown(hasKillSwitch); err != nil {
		c.setError(err)
		return
	}
	log.Printf("Reconnect: teardown complete")

	backoff := 2 * time.Second
	maxBackoff := 2 * time.Minute
	// Wall-clock time of the last reconnectAttempt, used to enforce
	// minReconnectInterval regardless of how often wakeCh is poked.
	var lastAttempt, retryAfter time.Time

	// A preference change must wake both the route wait and any API
	// cooldown without stopping the monitor of a healthy connection.
	ctx, cancel := context.WithCancel(parent)
	defer func() {
		c.mu.Lock()
		c.retryCancel = nil
		c.mu.Unlock()
		cancel()
	}()

retryLoop:
	for attempt := 1; ; attempt++ {
		if parent.Err() != nil {
			return
		}
		c.mu.Lock()
		enabled := c.reconnect
		if enabled && ctx.Err() != nil {
			// Off then on while unwinding the previous retry.
			cancel()
			ctx, cancel = context.WithCancel(parent)
		}
		c.retryCancel = cancel
		c.mu.Unlock()
		if !enabled && (!renewal || attempt > 1 || ctx.Err() != nil) {
			c.setError(errors.New("automatic reconnect disabled"))
			return
		}
		// Re-enabling after cancellation must not bypass a provider cooldown.
		if wait := time.Until(retryAfter); wait > 0 {
			select {
			case <-ctx.Done():
				continue
			case <-time.After(wait):
			}
		}
		// Wait for the underlying network before burning an attempt
		log.Printf("Reconnect: waiting for network...")
		if !c.waitForNetwork(ctx, 30*time.Second) {
			log.Printf("Reconnect: network still not available, retrying wait...")
			continue
		}
		if ctx.Err() != nil {
			continue
		}
		log.Printf("Reconnect: network is back")

		// Note: no API pinhole dance here anymore. The kill switch's
		// reconnect set was pre-seeded with resolved Proton API IPs at
		// Enable time, so the API is reachable via @pvpnex_reconnect without
		// any DNS egress (pre-v0.2.1 F-1 fix).

		log.Printf("Reconnect attempt %d...", attempt)
		if c.onLog != nil {
			c.onLog(fmt.Sprintf("Reconnect attempt %d...", attempt))
		}

		lastAttempt = time.Now()
		err := c.reconnectAttempt(ctx, server, certFeats, ks, protocol, customDNS, hasKillSwitch)
		if err == nil {
			log.Printf("Reconnected successfully")
			if c.onLog != nil {
				c.onLog("Reconnected successfully")
			}
			return
		}
		if ctx.Err() != nil && !errors.Is(err, errReconnectCleanup) {
			continue
		}
		log.Printf("Reconnect attempt %d failed: %v", attempt, err)
		if !c.reconnectEnabled() || errors.Is(err, errFeaturePolicy) || errors.Is(err, errReconnectCleanup) {
			c.setError(err)
			return
		}

		// If Proton is rate-limiting cert issuance (HTTP 429 / err 2028),
		// the next attempt in seconds will fail too — and every one of
		// those failed attempts pushes the cooldown further out. Sleep
		// long enough that the quota window closes before we try again.
		// We also don't honor the wakeCh shortcut here: a wake during
		// the cooldown means a netlink event fired, not the user
		// reconnecting, and skipping the wait would just re-trip the
		// limiter.
		wait := backoff
		if isCertRateLimit(err) {
			// Prefer the cooldown the API actually asked for; fall back
			// to 5 minutes when it gave no hint.
			wait = api.RetryAfter(err)
			if wait < certRateLimitCooldown {
				wait = certRateLimitCooldown
			}
			retryAfter = time.Now().Add(wait)
			log.Printf("Reconnect: cert API is rate-limiting us, waiting %s before retry", wait)
			if c.onLog != nil {
				c.onLog(fmt.Sprintf("Cert API rate-limited, waiting %s...", wait.Round(time.Second)))
			}
		}

		// Wait for the backoff. A wake signal may shorten the wait, but
		// never below minReconnectInterval and never while rate-limited.
		//
		// Before v0.3.x a wake reset the backoff to 2s and retried
		// immediately. Every netlink event pokes wakeCh, and every retry
		// mints a fresh keypair + certificate — so a laptop in modern
		// standby, whose WiFi associates and drops all night, issued a
		// cert request per flap and walked straight into a 2028. The
		// floor below is what stops that.
		if !isCertRateLimit(err) {
			select {
			case <-ctx.Done():
				continue retryLoop
			case <-c.wakeCh:
				// Honor the wake, but keep a hard floor between attempts.
				if since := time.Since(lastAttempt); since < minReconnectInterval {
					select {
					case <-ctx.Done():
						continue retryLoop
					case <-time.After(minReconnectInterval - since):
					}
				}
				// Do NOT reset the backoff: a netlink event is not
				// evidence that the failure has cleared.
				backoff = nextBackoff(backoff, maxBackoff)
				continue retryLoop
			case <-time.After(wait):
			}
		} else {
			// Rate-limited: ignore wake pokes entirely and wait it out.
			select {
			case <-ctx.Done():
				continue retryLoop
			case <-time.After(wait):
			}
		}

		backoff = nextBackoff(backoff, maxBackoff)
	}
}

// isCertRateLimit reports whether err is Proton's "too many certificates
// generated" response (API code 2028 / HTTP 429), regardless of how
// many wrap layers it's been through (request cert: max retries
// exceeded: ...).
func isCertRateLimit(err error) bool {
	return api.IsRateLimit(err)
}

const (
	// minReconnectInterval is the hard floor between two reconnect
	// attempts. Each attempt costs a fresh Proton certificate, which is
	// the most aggressively rate-limited call the client makes, so no
	// amount of netlink churn may drive attempts faster than this.
	minReconnectInterval = 30 * time.Second

	// certRateLimitCooldown is the minimum pause after the cert API
	// rate-limits us, used when the response carries no Retry-After.
	certRateLimitCooldown = 5 * time.Minute
)

// reconnectAttempt performs a single reconnect attempt: generate keys,
// request a cert, and call doConnect. Returns nil on success. On error
// it tears down any partial state (preserving the kill switch). It is
// split out from doReconnect so the outer backoff loop reads linearly
// without goto.
func (c *Connection) reconnectAttempt(ctx context.Context, server *api.LogicalServer, certFeats api.CertificateFeatures, ks bool, protocol string, customDNS []string, hasKillSwitch bool) error {
	// Reuse the existing certificate when it still has life in it.
	// Certificates are valid for 7 days and are not tied to a server, so
	// a reconnect after a wake or a link flap needs no API call at all —
	// which means a rate-limited or unreachable API no longer prevents
	// the tunnel from coming back.
	kp, cert := c.reusableCredentials()
	reused := kp != nil

	if !reused {
		var err error
		kp, err = api.GenerateKeyPair()
		if err != nil {
			return fmt.Errorf("keygen: %w", err)
		}

		cert, err = c.client.RequestCert(ctx, kp, certFeats)
		if err != nil {
			return fmt.Errorf("request cert: %w", err)
		}
	} else {
		log.Printf("Reconnect: reusing certificate (valid for %s)",
			time.Until(cert.ExpiresAt()).Round(time.Minute))
	}

	// Call doConnect directly — NOT connectWithProtocol — so we
	// control state ourselves. connectWithProtocol would broadcast
	// StateDisconnected on every failed attempt, confusing the TUI.
	c.mu.Lock()
	c.protocol = protocol
	c.mu.Unlock()

	if err := c.doConnect(ctx, server, kp, cert, certFeats, ks, protocol, customDNS, 15*time.Second); err != nil {
		// Clean up partial state from failed attempt, keep kill switch
		if cleanupErr := c.teardown(hasKillSwitch || ks); cleanupErr != nil {
			return errors.Join(errReconnectCleanup, err, cleanupErr)
		}
		// If the reused certificate is what the server rejected, drop it
		// so the next attempt mints a fresh one rather than replaying a
		// bad credential forever.
		if reused {
			c.invalidateCredentials()
		}
		return err
	}

	// doConnect already refreshed the live set, pins and preboot state.
	return nil
}

// certReuseMargin is how much validity a certificate must have left
// before a reconnect will reuse it rather than request a new one.
const certReuseMargin = 15 * time.Minute

// reusableCredentials returns the stored keypair and certificate when the
// certificate still has more than certReuseMargin of validity left.
// Returns (nil, nil) when a fresh certificate is needed.
func (c *Connection) reusableCredentials() (*api.KeyPair, *api.CertificateResponse) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	if c.lastKeyPair == nil || c.lastCert == nil {
		return nil, nil
	}
	if c.lastCert.ExpirationTime <= 0 {
		return nil, nil
	}
	if time.Now().After(c.lastCert.ExpiresAt().Add(-certReuseMargin)) {
		return nil, nil
	}
	return c.lastKeyPair, c.lastCert
}

// invalidateCredentials forgets the stored certificate so the next
// reconnect attempt requests a fresh one.
func (c *Connection) invalidateCredentials() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lastKeyPair = nil
	c.lastCert = nil
}

// nextBackoff doubles the current backoff duration, capped at cap.
// Extracted for unit testing.
func nextBackoff(current, ceiling time.Duration) time.Duration {
	next := current * 2
	if next > ceiling {
		return ceiling
	}
	return next
}

// waitForNetwork is a thin method wrapper around WaitForDefaultRoute so the
// reconnect loop reads naturally. See WaitForDefaultRoute for semantics.
func (c *Connection) waitForNetwork(ctx context.Context, timeout time.Duration) bool {
	return WaitForDefaultRoute(ctx, timeout)
}

// WaitForDefaultRoute polls until a default gateway is present in the main
// routing table, meaning the underlying network (WiFi/ethernet) is back after
// suspend. It returns as soon as the route appears (checked every 500ms), so
// it is NOT a static timer — timeout only bounds the worst case. Returns true
// if the route came back within the timeout, false if the timeout or ctx
// elapsed first. Exported so the daemon's manual connect path can wait for the
// network exactly like the reconnect loop does, rather than firing a cert
// request into a dead route and spamming "network is unreachable".
func WaitForDefaultRoute(ctx context.Context, timeout time.Duration) bool {
	// Fast path: route is already up, don't wait for the first tick.
	if hasDefaultRoute() {
		return true
	}
	deadline := time.After(timeout)
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return false
		case <-deadline:
			return false
		case <-ticker.C:
			if hasDefaultRoute() {
				return true
			}
		}
	}
}

// hasDefaultRoute checks the main routing table (254) for a default route
// including gateway-less point-to-point links. This is a lightweight netlink check — no traffic is sent.
func hasDefaultRoute() bool {
	// Filter to main table only — we don't want to match the VPN table's
	// default route which has no gateway.
	filter := &netlink.Route{Table: 254} // main table
	routes, err := netlink.RouteListFiltered(netlink.FAMILY_V4, filter, netlink.RT_FILTER_TABLE)
	if err != nil {
		return false
	}
	for _, r := range routes {
		// Reject unreachable and blackhole defaults.
		isDefault := r.Dst == nil || (r.Dst.IP.Equal(net.IPv4zero) && r.Dst.Mask != nil &&
			net.IP(r.Dst.Mask).Equal(net.IPv4zero))
		if isDefault && r.Type == unix.RTN_UNICAST && (r.LinkIndex > 0 || len(r.MultiPath) > 0) {
			return true
		}
	}
	return false
}

// Stats returns the current WireGuard peer statistics.
func (c *Connection) Stats() (*PeerStats, error) {
	c.mu.RLock()
	wg := c.wg
	sm := c.stealthMgr
	c.mu.RUnlock()

	if sm != nil {
		rx, tx, hs, err := sm.Stats()
		if err != nil {
			return nil, err
		}
		return &PeerStats{RxBytes: rx, TxBytes: tx, LastHandshake: hs}, nil
	}
	if wg != nil {
		return wg.Stats()
	}
	return nil, fmt.Errorf("not connected")
}

// teardown reverses all connection steps in reverse order.
// If keepKillSwitch is true, the kill switch rules are left active so traffic
// cannot leak during reconnection.
func (c *Connection) teardown(keepKillSwitch ...bool) error {
	requested := len(keepKillSwitch) > 0 && keepKillSwitch[0]

	c.mu.Lock()
	// Every cleanup path funnels through this decision: strict mode never
	// tears down an enabled firewall even if the caller asked for full
	// cleanup (error paths, reconnect cancellation, etc.).
	preserveKS := shouldPreserveFirewall(requested, c.strictKillSwitch, c.lastKillSwitch)
	pf := c.portFwd
	c.portFwd = nil
	la := c.la
	ks := c.ks
	routes := c.routes
	wg := c.wg
	sm := c.stealthMgr
	dnsBackend := c.dnsBackend
	ifIndex := c.tunnelIfIndex()
	// Hardening belongs to the interface. A replacement tunnel applies
	// it again before creating its interface, even during a strict switch.
	sysctl := c.sysctl
	c.sysctl = nil
	c.mu.Unlock()

	var firstErr error

	// Stop port forwarding first (it uses the tunnel)
	if pf != nil {
		firstErr = pf.Stop()
	}

	// Reverse order: local agent -> kill switch -> DNS -> routes -> tunnel

	if la != nil {
		la.Close()
		c.mu.Lock()
		c.la = nil
		c.mu.Unlock()
	}

	if ks != nil && !preserveKS {
		// Teardown removes the runtime table but keeps the persisted
		// kill-switch preference so boot/daemon restarts remain protected.
		if err := ks.DisableRuntime(); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("disable kill switch runtime: %w", err)
		}
		c.mu.Lock()
		c.ks = nil
		c.mu.Unlock()
	}

	if ifIndex > 0 && dnsBackend != nil {
		if err := dnsBackend.RevertDNS(ifIndex); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("revert DNS: %w", err)
		}
	}

	if routes != nil {
		if err := routes.Down(); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("teardown routes: %w", err)
		}
		c.mu.Lock()
		c.routes = nil
		c.mu.Unlock()
	}

	if sm != nil {
		if err := sm.Close(); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("teardown stealth: %w", err)
		}
		c.mu.Lock()
		c.stealthMgr = nil
		c.mu.Unlock()
	}

	if wg != nil {
		if err := wg.Down(); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("teardown wireguard: %w", err)
		}
		wg.Close()
		c.mu.Lock()
		c.wg = nil
		c.mu.Unlock()
	}

	// Revert sysctl hardening last — after the tunnel interface is
	// gone — so there is no window where the kernel accepts ARP for
	// the old tunnel IP while the interface still technically exists.
	if sysctl != nil {
		if _, err := netlink.LinkByName(InterfaceName); errors.As(err, new(netlink.LinkNotFoundError)) {
			firstErr = errors.Join(firstErr, sysctl.Revert())
		} else {
			firstErr = errors.Join(firstErr, fmt.Errorf("cannot confirm tunnel removal, retaining sysctl hardening"))
		}
	}

	return firstErr
}

// ForwardedPort returns the currently assigned external port (0 if none).
func (c *Connection) ForwardedPort() uint16 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.portFwd != nil {
		return c.portFwd.Port()
	}
	return 0
}

// ForwardedProtocols returns which protocols the live mapping covers
// ("TCP+UDP" or "UDP"), or "" when there is no mapping.
func (c *Connection) ForwardedProtocols() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.portFwd != nil {
		return c.portFwd.Protocols()
	}
	return ""
}

func (c *Connection) setState(state State) {
	c.mu.Lock()
	c.info.State = state
	c.info.LastError = nil
	fn := c.onState
	if c.suppressDisconnectEvents && (state == StateDisconnecting || state == StateDisconnected) {
		fn = nil
	}
	c.mu.Unlock()

	if fn != nil {
		fn(state)
	}
}

func (c *Connection) setError(err error) {
	c.mu.Lock()
	c.info.State = StateError
	c.info.LastError = err
	fn := c.onState
	c.mu.Unlock()

	if fn != nil {
		fn(StateError)
	}
}

func renewalDue(cert *api.CertificateResponse, now time.Time) bool {
	if cert == nil || cert.ExpirationTime <= 0 {
		return false
	}
	deadline := cert.ExpiresAt().Add(-certReuseMargin)
	if cert.RefreshTime > 0 && cert.RefreshAt().Before(deadline) {
		deadline = cert.RefreshAt()
	}
	return !now.Before(deadline)
}

// Validate the new identity before giving up a working connection.
func usableRenewal(kp *api.KeyPair, cert *api.CertificateResponse, now time.Time) bool {
	if kp == nil || cert == nil || !cert.ExpiresAt().After(now.Add(certReuseMargin)) {
		return false
	}
	pair, err := tls.X509KeyPair([]byte(cert.Certificate), []byte(kp.Ed25519.PrivateKeyPKIXPem()))
	return err == nil && pair.Leaf != nil && !now.Before(pair.Leaf.NotBefore) && pair.Leaf.NotAfter.After(now.Add(certReuseMargin))
}

// FeatureServer captures the existing target even during automatic retry.
func (c *Connection) FeatureServer() *api.LogicalServer {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.info.State != StateConnected && c.info.State != StateReconnecting && c.info.State != StateConnecting {
		return nil
	}
	return c.lastServer
}

// SetIdleProtection keeps subsequent error cleanup consistent with standalone policy.
func (c *Connection) SetIdleProtection(enabled, strict bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.info.State == StateError {
		c.lastKillSwitch = enabled
		c.strictKillSwitch = strict
	}
}
