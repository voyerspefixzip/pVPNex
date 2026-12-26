package daemon

import (
	"testing"

	"pvpnex/internal/config"
	"pvpnex/internal/ipc"
)

func TestLANPreferenceMerge(t *testing.T) {
	dst := config.DefaultConfig()
	dst.Firewall.AllowedLAN = []string{"192.168.4.0/24"}
	before := config.DefaultConfig()
	p := ipc.SettingsUpdate{Scope: "preferences", Before: before, Values: *before}
	if err := mergeSettings(dst, p); err != nil || len(dst.Firewall.AllowedLAN) != 1 {
		t.Fatal("unrelated settings overwrote LAN", err)
	}
	p.Values.Firewall.AllowedLAN = []string{"0.0.0.0/0"}
	p.Values.Firewall.AllowLANIPv6 = true
	if err := mergeSettings(dst, p); err != nil || len(dst.Firewall.LANPrefixes()) != 6 {
		t.Fatal("preset must come from daemon", err)
	}
	p.Values.Firewall.SetLANMode(config.LANOff)
	if err := mergeSettings(dst, p); err != nil || len(dst.Firewall.LANPrefixes()) != 0 {
		t.Fatal("failed to remove grants", err)
	}
}
