package tui

import (
	"testing"

	"pvpnex/internal/config"
)

func TestLANChoice(t *testing.T) {
	cfg := config.DefaultConfig()
	for i, item := range settingItems {
		if item.key != "lan" {
			continue
		}
		m := SettingsModel{cursor: i}
		for _, want := range []int{config.LANIPv4, config.LANDual, config.LANOff} {
			if cfg.Firewall.LANMode() != want {
				t.Fatal("unexpected mode", cfg.Firewall)
			}
			m.toggleSetting(cfg)
		}
		m.adjustSetting(cfg, -1)
		if cfg.Firewall.LANMode() != config.LANOff {
			t.Fatal("expected off")
		}
		m.adjustSetting(cfg, -1)
		if len(cfg.Firewall.LANPrefixes()) != 6 {
			t.Fatal("missing dual prefixes")
		}
		return
	}
	t.Fatal("missing LAN choice")
}
