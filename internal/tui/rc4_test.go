package tui

import (
	"pvpnex/internal/config"
	"pvpnex/internal/ipc"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

func TestConfirmationAndCancel(t *testing.T) {
	dc := &ipc.Client{}
	yes := tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("y")}
	esc := tea.KeyMsg{Type: tea.KeyEsc}
	login := NewLoginModel()
	login, _ = login.UpdateDaemon(loginFirewallMsg{status: &ipc.StatusData{KillSwitchConfigured: true}, confirm: true}, dc)
	if !login.ksConfirm || login.ksTarget {
		t.Fatal("missing disable warning")
	}
	if m, cmd := login.UpdateDaemon(esc, dc); m.ksConfirm || cmd != nil {
		t.Fatal("escape applied firewall")
	}
	if m, cmd := login.UpdateDaemon(yes, dc); !m.ksBusy || cmd == nil {
		t.Fatal("confirmation ignored")
	}
	for _, index := range []int{1, len(settingItems) - 1} {
		cfg := config.DefaultConfig()
		s := NewSettingsModel()
		s.SetAccountInfo("test", "free")
		s.cursor = index
		s, cmd := s.Update(tea.KeyMsg{Type: tea.KeyEnter}, cfg, dc)
		if s.confirm == "" || cmd != nil || !cfg.Connection.KillSwitch {
			t.Fatal("missing confirmation")
		}
		if m, c := s.Update(esc, cfg, dc); m.confirm != "" || c != nil {
			t.Fatal("escape")
		}
		if m, c := s.Update(yes, cfg, dc); index == 1 && cfg.Connection.KillSwitch || index != 1 && (!m.busy || c == nil) {
			t.Fatal("confirmation")
		}
	}
	for _, key := range []tea.KeyMsg{esc, {Type: tea.KeyRunes, Runes: []rune("d")}} {
		s := NewStatusModel()
		s.SetConnecting("example", "CH")
		if m, c := s.UpdateDaemon(key, dc); m.state != "disconnecting" || c == nil {
			t.Fatal("cancel ignored")
		}
	}
}
