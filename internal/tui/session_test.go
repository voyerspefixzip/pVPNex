package tui

import (
	"errors"
	"testing"

	"pvpnex/internal/config"
	"pvpnex/internal/ipc"

	tea "github.com/charmbracelet/bubbletea"
)

func TestDaemonUnavailableRetriesWithoutLogin(t *testing.T) {
	a := NewApp(nil, nil, config.DefaultConfig())
	a.authenticated = true
	a.view = ViewSettings
	m, cmd := a.Update(daemonUnavailableMsg{err: errors.New("socket unavailable")})
	a = m.(App)
	if cmd == nil || a.view != ViewLoading || a.authenticated || !a.unavailable {
		t.Fatal("missing retry or incorrect login prompt")
	}
	m, cmd = a.Update(tea.KeyMsg{Type: tea.KeyCtrlC})
	if cmd == nil || m.(App).authenticated {
		t.Fatal("must allow quit")
	}
}
func TestSessionTransitions(t *testing.T) {
	a := NewApp(nil, nil, config.DefaultConfig())
	a.daemonMode = true
	a.daemonClient = &ipc.Client{}
	for _, state := range []string{"session_pending", "session_offline"} {
		a, _ = a.showSession(&ipc.StatusData{State: state})
		if a.authenticated || a.login.waiting != state {
			t.Fatal(state)
		}
		login, cmd := a.login.UpdateDaemon(tea.KeyMsg{Type: tea.KeyEnter}, a.daemonClient)
		if cmd != nil || login.step != stepUsername {
			t.Fatal("unexpected login")
		}
	}
	a, _ = a.showSession(&ipc.StatusData{State: "disconnected", MaxTier: 1})
	if !a.authenticated || a.view != ViewServers || a.vpnInfo.VPN.MaxTier != 1 {
		t.Fatal("verified session")
	}
	old := a.watchID
	m, _ := a.Update(runeKey('4'))
	a = m.(App)
	if !a.settings.accountVerified {
		t.Fatal("verified session without stored email")
	}
	m, _ = a.Update(accountInfoMsg{status: &ipc.StatusData{State: "not_authenticated", SessionNotice: "revoked"}})
	a = m.(App)
	if a.authenticated || a.view != ViewLogin || a.settings.accountVerified || a.vpnInfo != nil || a.login.err == nil {
		t.Fatal("stale authenticated view")
	}
	m, _ = a.Update(sessionPollMsg{id: old, status: &ipc.StatusData{State: "Connected"}})
	if m.(App).authenticated {
		t.Fatal("stale poll restored account")
	}
	s := NewSettingsModel()
	s.cursor = len(settingItems) - 1
	s, _ = s.Update(tea.KeyMsg{Type: tea.KeyEnter}, a.cfg, a.daemonClient)
	if s.confirm != "" {
		t.Fatal("logout available without verified account")
	}
}
