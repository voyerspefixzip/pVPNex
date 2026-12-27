package tui

import (
	"testing"

	"pvpnex/internal/config"

	tea "github.com/charmbracelet/bubbletea"
)

func TestPortConfirmation(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Features.ModerateNAT = true
	m := NewSettingsModel()
	for i, item := range settingItems {
		if item.key == "port_forwarding" {
			m.cursor = i
		}
	}
	m, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter}, cfg, nil)
	if m.confirm != "port_forwarding" || cfg.Features.PortForwarding {
		t.Fatal("missing warning")
	}
	m, _ = m.Update(tea.KeyMsg{Type: tea.KeyEsc}, cfg, nil)
	if cfg.Features.PortForwarding {
		t.Fatal("cancel enabled PF")
	}
	m, _ = m.Update(tea.KeyMsg{Type: tea.KeyRight}, cfg, nil)
	m, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("y")}, cfg, nil)
	if !cfg.Features.PortForwarding || cfg.Features.ModerateNAT {
		t.Fatal("conflict")
	}
	servers := ServersModel{}
	servers.LoadFilters(cfg)
	if !servers.buildFilter().P2P {
		t.Fatal("not restricted to P2P")
	}
}

func TestFreePlanCannotEnablePF(t *testing.T) {
	cfg := config.DefaultConfig()
	m := SettingsModel{freePlan: true}
	for i, item := range settingItems {
		if item.key == "port_forwarding" {
			m.cursor = i
		}
	}
	m, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter}, cfg, nil)
	if m.confirm != "" || cfg.Features.PortForwarding || m.saveErr == nil {
		t.Fatal("free plan offered PF")
	}
}
