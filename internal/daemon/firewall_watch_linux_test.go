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
	check(d.applyStandaloneKillSwitch(false))
	check(vpn.GuardAppliedPolicy())
	if vpn.PrebootStateExists() || !vpn.KillSwitchTableAbsent() {
		t.Fatal("guard undid explicit disable")
	}
}
