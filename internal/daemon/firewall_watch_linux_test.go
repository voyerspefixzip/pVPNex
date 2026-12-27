package daemon

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"testing"

	"pvpnex/internal/api"
	"pvpnex/internal/config"
	"pvpnex/internal/ipc"
	"pvpnex/internal/vpn"
)

func TestIsolatedFirewallTransitions(t *testing.T) {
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
