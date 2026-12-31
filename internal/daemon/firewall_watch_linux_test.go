package daemon

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pvpnex/internal/api"
	"pvpnex/internal/config"
	"pvpnex/internal/ipc"
	"pvpnex/internal/vpn"
)

func requireFirewallLab(t *testing.T) {
	t.Helper()
	if os.Getenv("PVPNEX_FIREWALL_TEST") != "1" {
		t.Skip("requires disposable mount and network namespaces")
	}
	for _, kind := range []string{"mnt", "net"} {
		a, e := os.Readlink("/proc/self/ns/" + kind)
		b, f := os.Readlink("/proc/1/ns/" + kind)
		if e != nil || f != nil || a == b {
			t.Fatal("requires namespace isolation")
		}
	}
	for _, path := range []string{"/etc", "/run", "/var/lib"} {
		if _, err := os.Stat(path + "/.pvpnex-disposable-test"); err != nil {
			t.Fatal(err)
		}
	}
}

func TestIsolatedFirewallTransitions(t *testing.T) {
	requireFirewallLab(t)
	check := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	cfg := config.DefaultConfig()
	cfg.Connection.StrictKillSwitch = false
	check(config.EnsureSystemDirs())
	check(cfg.Save())
	d := New(cfg, api.NewClient(nil), nil)

	assertState := func(stage string, active bool) {
		t.Helper()
		var st ipc.StatusData
		check(json.Unmarshal(d.cmdStatus().Data, &st))
		if !st.KillSwitchConfigured || st.KillSwitchActive != active || st.KillSwitchError != "" || !vpn.PrebootStateExists() {
			t.Fatalf("%s active=%v marker=%v err=%q", stage, st.KillSwitchActive, vpn.PrebootStateExists(), st.KillSwitchError)
		}
		if !active && !vpn.KillSwitchTableAbsent() {
			t.Fatal("unexpected live table")
		}
		t.Log(stage)
	}
	const rules = "/var/lib/pvpnex/preboot.nft"
	check(d.applyStandaloneKillSwitch(true))
	assertState("baseline", true)
	// A failed cleanup after automatic session rejection is not an
	// explicit request to release non-strict filtering.
	d.conn = vpn.NewConnection(d.client, nil)
	d.sessionNotice = "cleanup_failed"
	d.retryLogoutCleanup()
	if d.conn != nil || d.sessionNotice != "" || d.runtimeOff.Load() {
		t.Fatal("automatic session cleanup opted out of protection")
	}
	assertState("automatic cleanup retains non-strict filtering", true)
	d.conn = vpn.NewConnection(d.client, nil)
	d.sessionNotice = "cleanup_failed"
	d.retryExplicitLogout = true
	d.retryLogoutCleanup()
	assertState("explicit logout retry releases non-strict filtering", false)
	check(d.applyStandaloneKillSwitch(true))
	New(cfg, api.NewClient(nil), nil).Stop()
	assertState("non-strict service stop retains active protection", true)
	const conflict = "/etc/resolv.conf.pvpnex.bak"
	check(os.WriteFile(conflict, []byte("conflict"), 0600))
	if err := vpn.RecoverForRemoval(); err == nil {
		t.Fatal("removal ignored DNS conflict")
	}
	assertState("failed removal retains filtering", true)
	check(os.Remove(conflict))
	d.client.SetSession("fixture", "fixture", "fixture")
	d.vpnInfo = &api.VPNInfoResponse{}
	d.attemptError = "failed before tunnel"
	var last ipc.StatusData
	check(json.Unmarshal(d.cmdStatus().Data, &last))
	if last.State != vpn.StateError.String() || last.ConnectionError != d.attemptError {
		t.Fatal("attempt failure lost on polling")
	}
	d.client.SetSession("", "", "")
	d.vpnInfo = nil
	if r := d.cmdLogout(); !r.OK {
		t.Fatal(r.Error)
	}
	d.reconcileKillSwitch()
	assertState("non-strict logout without a tunnel", false)
	if d.attemptError != "" {
		t.Fatal("stale connection failure after logout")
	}
	check(d.applyStandaloneKillSwitch(true))
	flush := func() {
		if out, err := exec.Command("nft", "delete", "table", "inet", "pvpnex_killswitch").CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	flush()
	d.reconcileKillSwitch()
	assertState("idle repair", true)
	d.connectMu.Lock()
	flush()
	d.reconcileKillSwitch()
	d.connectMu.Unlock()
	assertState("repair while connection lock held", true)
	for _, active := range []bool{true, false} {
		if !active {
			if r := d.cmdDisconnect(); !r.OK {
				t.Fatal(r.Error)
			}
		}
		check(vpn.ClearPrebootKillSwitch())
		d.reconcileKillSwitch()
		assertState("marker repair", active)
		before, err := os.ReadFile(rules)
		check(err)
		check(os.Remove(rules))
		d.reconcileKillSwitch()
		after, err := os.ReadFile(rules)
		check(err)
		if len(before) == 0 || !bytes.Equal(before, after) {
			t.Fatal("missing rules not restored")
		}
		check(os.WriteFile(rules, []byte("invalid"), 0600))
		d.reconcileKillSwitch()
		after, err = os.ReadFile(rules)
		check(err)
		if !bytes.Equal(before, after) {
			t.Fatal("damaged rules not restored")
		}
		assertState("rules repair", active)
		// Make the target a directory so even a privileged atomic rename fails.
		check(os.Remove(rules))
		check(os.Mkdir(rules, 0700))
		d.reconcileKillSwitch()
		if d.killSwitchFailure() == "" || vpn.PersistenceError() == nil {
			t.Fatal("boot failure not reported")
		}
		check(os.Remove(rules))
		d.reconcileKillSwitch()
		assertState("boot write failure recovery", active)
	}
	p := ipc.SettingsUpdate{Scope: "preferences", Before: cfg, Values: *cfg}
	p.Values.Connection.Reconnect = !cfg.Connection.Reconnect
	if r := d.cmdSettings(ipc.MarshalData(p)); !r.OK {
		t.Fatal(r.Error)
	}
	d.connectMu.Lock()
	d.reconcileKillSwitch()
	d.connectMu.Unlock()
	assertState("save preferences and busy tick after disconnect", false)
	if r := d.cmdSettings(nil); !r.OK {
		t.Fatal(r.Error)
	}
	assertState("reload after disconnect", false)
	prev := d.configSnapshot()
	p = ipc.SettingsUpdate{Scope: "preferences", Before: prev, Values: *prev}
	p.Values.Connection.StrictKillSwitch = true
	if r := d.cmdSettings(ipc.MarshalData(p)); !r.OK {
		t.Fatal(r.Error)
	}
	assertState("strict mode reactivation", true)
	beforeSave, err := os.Stat(rules)
	check(err)
	prev = d.configSnapshot()
	p = ipc.SettingsUpdate{Scope: "preferences", Before: prev, Values: *prev}
	p.Values.Connection.Reconnect = !prev.Connection.Reconnect
	r := d.cmdSettings(ipc.MarshalData(p))
	if !r.OK {
		t.Fatal(r.Error)
	}
	var saved config.Config
	check(json.Unmarshal(r.Data, &saved))
	if saved.Connection.Reconnect != p.Values.Connection.Reconnect || !saved.Connection.StrictKillSwitch {
		t.Fatal("wrong preferences snapshot")
	}
	afterSave, err := os.Stat(rules)
	check(err)
	if !os.SameFile(beforeSave, afterSave) {
		t.Fatal("unrelated preference replaced preboot rules")
	}
	assertState("preference save retains active rules", true)
	off := *d.configSnapshot()
	off.Connection.KillSwitch = false
	d.cfgMu.Lock()
	d.cfg = &off
	d.cfgMu.Unlock()
	d.recordKillSwitchResult(os.ErrPermission)
	d.reconcileKillSwitch()
	if d.killSwitchFailure() != "" {
		t.Fatal("disable not retried")
	}
	t.Log("watchdog retried failed disable")
	check(vpn.GuardAppliedPolicy())
	if vpn.PrebootStateExists() || !vpn.KillSwitchTableAbsent() {
		t.Fatal("guard undid explicit disable")
	}
}

func TestLocalLogoutCleanupRetry(t *testing.T) {
	path := t.TempDir() + "/session"
	store, err := api.NewSessionStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+"/block", nil, 0600); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.Connection.KillSwitch = false
	d := New(cfg, api.NewClient(nil), store)
	if d.cmdLogout().OK || d.sessionNotice != "cleanup_failed" {
		t.Fatal("missing cleanup failure")
	}
	d.retryLogoutCleanup()
	if d.sessionNotice != "cleanup_failed" {
		t.Fatal("failure cleared early")
	}
	if err := os.Remove(path + "/block"); err != nil {
		t.Fatal(err)
	}
	d.retryLogoutCleanup()
	if d.sessionNotice != "" || store.Exists() {
		t.Fatal("local cleanup did not recover")
	}
}

func TestReloadSettingsAuthorization(t *testing.T) {
	root := ipc.PeerCredentials{}
	if !ipcCommandAuthorized(root, "reload-settings") || ipcCommandAuthorized(root, "unknown") {
		t.Fatal("reload must require the same role as settings")
	}
}

// Cancel queued work and wait for any worker already in the connection
// critical section before releasing the test namespaces.
func stopIsolatedDaemon(t *testing.T, d *Daemon) {
	t.Helper()
	d.cancel()
	d.cancelAttempt()
	d.connectMu.Lock()
	defer d.connectMu.Unlock()
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.conn != nil || d.attemptServer != nil {
		t.Error("unexpected tunnel or pending target at teardown")
	}
}

// The private network has no default route, so each real worker must wait
// until replaced. Do not rely on a reachable VPN endpoint or a sleep.
func TestIsolatedPendingChanges(t *testing.T) {
	requireFirewallLab(t)
	if err := config.EnsureSystemDirs(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("/etc/resolv.conf", []byte("nameserver 192.0.2.1\n"), 0644); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.Connection.StrictKillSwitch = false
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	d := New(cfg, api.NewClient(&api.Session{UID: "u", AccessToken: "test"}), nil)
	d.vpnInfo = &api.VPNInfoResponse{}
	events := make(chan *ipc.Event, 64)
	d.clients[&ipc.Conn{}] = events
	online := []api.PhysicalServer{{Status: 1, EntryIP: "192.0.2.2"}}
	d.serverList = []api.LogicalServer{
		{Name: "DE#1", Status: 1, Servers: online},
		{Name: "FR#2", Status: 1, Servers: online},
		{Name: "US#3", Status: 1},
	}
	t.Cleanup(func() { stopIsolatedDaemon(t, d) })
	if err := d.applyStandaloneKillSwitch(true); err != nil {
		t.Fatal(err)
	}
	call := func(name string, params any) *ipc.Response {
		t.Helper()
		done := make(chan *ipc.Response, 1)
		go func() { done <- d.handleCommand(&ipc.Request{Command: name, Params: ipc.MarshalData(params)}, nil) }()
		select {
		case r := <-done:
			return r
		case <-time.After(3 * time.Second):
			t.Fatalf("%s blocked behind the pending tunnel", name)
		}
		return nil
	}
	want := func(name, protocol string) {
		t.Helper()
		var status ipc.StatusData
		if err := json.Unmarshal(d.cmdStatus().Data, &status); err != nil || status.State != "Connecting" || status.Server != name || !status.KillSwitchActive || (protocol != "" && status.Protocol != protocol) {
			t.Fatalf("expected protected %s %s, got %+v", name, protocol, status)
		}
	}
	if r := call("connect", ipc.ConnectParams{Server: "DE#1"}); !r.OK {
		t.Fatal(r.Error)
	}
	want("DE#1", "")
	if r := call("connect", ipc.ConnectParams{Server: "FR#2"}); !r.OK {
		t.Fatal(r.Error)
	}
	want("FR#2", "")
	checkCancel := make(chan struct{})
	d.mu.Lock()
	cancel := d.attemptCancel
	d.attemptCancel = func() { close(checkCancel); cancel() }
	d.mu.Unlock()
	if r := call("connect", ipc.ConnectParams{Server: "US#3"}); r.OK {
		t.Fatal("target without an online endpoint accepted")
	}
	patch := ipc.SettingsUpdate{Scope: "preferences", Before: cfg, Values: *cfg}
	// Pin the current file in this private mount namespace so atomic
	// replacement fails after validation, without affecting reads.
	path := config.ConfigFile()
	if err := exec.Command("mount", "--bind", path, path).Run(); err != nil {
		t.Fatal(err)
	}
	patch.Values.Connection.Protocol = "stealth"
	failed := call("settings", patch)
	if err := exec.Command("umount", path).Run(); err != nil {
		t.Fatal(err)
	}
	if failed.OK || failed.Saved {
		t.Fatal("failed atomic save accepted")
	}
	patch.Values.Connection.Protocol = "invalid"
	if r := call("settings", patch); r.OK {
		t.Fatal("invalid protocol accepted")
	}
	patch.Values.Connection.Protocol = cfg.Connection.Protocol
	patch.Values.Features.PortForwarding = true
	if r := call("settings", patch); r.OK {
		t.Fatal("invalid forwarding accepted")
	}
	patch.Values.Features = cfg.Features
	patch.Values.UI.Language = "fr"
	patch.Values.Connection.AutoConnect = !cfg.Connection.AutoConnect
	patch.Values.Connection.Reconnect = !cfg.Connection.Reconnect
	if r := call("settings", patch); !r.OK {
		t.Fatal(r.Error)
	}
	filters := ipc.SettingsUpdate{Scope: "filters"}
	filters.Values.Server.FilterTor = true
	if r := call("settings", filters); !r.OK {
		t.Fatal(r.Error)
	}
	if r := call("reload-settings", nil); !r.OK {
		t.Fatal(r.Error)
	}
	for _, name := range []string{"fr#2", "FR#2"} {
		if r := call("settings", ipc.SettingsUpdate{Scope: "favorite-add", Favorite: name}); !r.OK {
			t.Fatal(r.Error)
		}
	}
	if r := call("settings", ipc.SettingsUpdate{Scope: "favorite-add", Favorite: "unknown"}); r.OK {
		t.Fatal("unknown favorite accepted")
	}
	stored, err := config.Load()
	if err != nil || len(stored.Server.Favorites) != 1 || stored.Server.Favorites[0] != "FR#2" {
		t.Fatal("favorite not persisted")
	}
	d.doAutoConnect()
	select {
	case <-checkCancel:
		t.Fatal("safe or rejected changes interrupted the attempt")
	default:
	}
	patch.Values.Connection.Protocol = "stealth"
	if r := call("settings", patch); !r.OK {
		t.Fatal(r.Error)
	}
	select {
	case <-checkCancel:
	default:
		t.Fatal("old attempt not cancelled")
	}
	want("FR#2", "stealth")
	for _, name := range []string{"DE#1", "FR#2", "FR#2"} {
		select {
		case event := <-events:
			var state ipc.StateChangedData
			if err := json.Unmarshal(event.Data, &state); err != nil || state.State != "Connecting" || state.Server != name {
				t.Fatalf("unexpected switch notification: %+v", state)
			}
		default:
			t.Fatal("missing switch notification")
		}
	}
	latest, err := config.Load()
	if err != nil || !latest.Server.FilterTor || latest.UI.Language != "fr" || latest.Connection != patch.Values.Connection {
		t.Fatalf("merged settings: %+v, %v", latest, err)
	}
	if r := call("connect", ipc.ConnectParams{Server: "DE#1", Protocol: "wireguard"}); !r.OK {
		t.Fatal(r.Error)
	}
	patch = ipc.SettingsUpdate{Scope: "preferences", Before: latest, Values: *latest}
	patch.Values.Features.VPNAccelerator = !latest.Features.VPNAccelerator
	if r := call("settings", patch); !r.OK {
		t.Fatal(r.Error)
	}
	want("DE#1", "wireguard")
	patch.Values.Connection.StrictKillSwitch = true
	if r := call("settings", patch); !r.OK {
		t.Fatal(r.Error)
	}
	want("DE#1", "wireguard")
	patch.DisconnectAfterSave = true
	patch.Values.Connection.Protocol = "smart"
	if r := call("settings", patch); !r.OK {
		t.Fatal(r.Error)
	}
	var idle ipc.StatusData
	if err := json.Unmarshal(d.cmdStatus().Data, &idle); err != nil || idle.State != "Disconnected" || !idle.KillSwitchActive {
		t.Fatalf("save before logout restarted tunnel or lost strict filtering: %+v", idle)
	}
	if r := call("connect", ipc.ConnectParams{Server: "FR#2"}); !r.OK {
		t.Fatal(r.Error)
	}
	patch = ipc.SettingsUpdate{Scope: "preferences", Before: d.configSnapshot(), Values: *d.configSnapshot()}
	patch.Values.Connection.StrictKillSwitch = false
	if r := call("settings", patch); !r.OK {
		t.Fatal(r.Error)
	}
	want("FR#2", "smart")
	if r := call("disconnect", nil); !r.OK {
		t.Fatal(r.Error)
	}
	if !vpn.KillSwitchTableAbsent() {
		t.Fatal("explicit non-strict disconnect did not remove runtime policy")
	}
}

// Build pvpnexctl alongside the daemon test binary inside the lab.
func TestIsolatedCLI(t *testing.T) {
	requireFirewallLab(t)
	if os.Getenv("PVPNEX_TEST_CLI") != "1" {
		t.Skip("requires matching CLI build")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cli := filepath.Join(filepath.Dir(exe), "pvpnexctl")
	if err := config.EnsureSystemDirs(); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(ipc.SocketPath), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("/etc/resolv.conf", []byte("nameserver 192.0.2.1\n"), 0644); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.Server.LastServer = "FR#2"
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	client := api.NewClient(nil)
	d := New(cfg, client, nil)
	add := ipc.MarshalData(ipc.SettingsUpdate{Scope: "favorite-add", Favorite: "FR#2"})
	if r := d.cmdSettings(add); r.OK || r.Error != "not authenticated" {
		t.Fatal(r)
	}
	client.SetSession("fixture", "fixture", "")
	if r := d.cmdSettings(add); r.OK || r.Error != "session verification pending, try again later" {
		t.Fatal(r)
	}
	d.vpnInfo = &api.VPNInfoResponse{}
	online := []api.PhysicalServer{{Status: 1, EntryIP: "192.0.2.2"}}
	d.serverList = []api.LogicalServer{
		{Name: "FR#1", ExitCountry: "FR", Status: 1, Score: 1, Servers: online},
		{Name: "FR#2", ExitCountry: "FR", Status: 1, Score: 2, Servers: online},
	}
	if err := d.applyStandaloneKillSwitch(true); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("unix", ipc.SocketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer stopIsolatedDaemon(t, d)
	defer listener.Close()
	go func() {
		for {
			raw, err := listener.Accept()
			if err != nil {
				return
			}
			go d.handleClient(ipc.NewConn(raw))
		}
	}()
	run := func(args ...string) string {
		t.Helper()
		out, err := exec.Command(cli, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %v: %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	if got := run("favorites", "add", "fr#2"); got != "Favorite: FR#2" {
		t.Fatal(got)
	}
	if run("favorites") != "FR#2" || !strings.Contains(run("servers"), "* FR#2") {
		t.Fatal("missing favorite or marker")
	}
	for _, mode := range []string{"best", "off", "last-connected"} {
		run("auto-connect", mode)
		if run("auto-connect") != mode {
			t.Fatal("mode", mode)
		}
	}
	d.doAutoConnect()
	check := func(name string) {
		t.Helper()
		d.mu.RLock()
		defer d.mu.RUnlock()
		if d.attemptServer == nil || d.attemptServer.Name != name {
			t.Fatalf("expected target %s", name)
		}
	}
	check("FR#2")
	run("connect", "best")
	check("FR#1")
	run("favorites", "connect", "FR#2", "--yes")
	check("FR#2")
	run("favorite", "FR#2")
	if run("favorites") != "" {
		t.Fatal("toggle did not remove")
	}
	run("favorites", "toggle", "FR#2")
	run("favorites", "remove", "FR#2")
	run("connect", "last")
	check("FR#2")
	run("disconnect")
	stored, err := config.Load()
	if err != nil || len(stored.Server.Favorites) != 0 || stored.Connection.AutoConnectMode() != "last-connected" || stored.Server.LastServer != "FR#2" {
		t.Fatal("unexpected persisted state")
	}
	if err := vpn.VerifyKillSwitch(); err != nil {
		t.Fatal(err)
	}
}
