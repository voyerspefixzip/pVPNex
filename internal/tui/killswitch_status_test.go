package tui

import (
	"errors"
	"strings"
	"testing"

	"pvpnex/internal/api"
	"pvpnex/internal/config"
	"pvpnex/internal/i18n"
	"pvpnex/internal/ipc"

	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"
)

func TestLoginKillSwitchColors(t *testing.T) {
	previous := lipgloss.ColorProfile()
	t.Cleanup(func() { lipgloss.SetColorProfile(previous) })
	m := NewLoginModel()
	m.SetSize(100, 32)
	for _, profile := range []termenv.Profile{termenv.TrueColor, termenv.Ascii} {
		lipgloss.SetColorProfile(profile)
		for _, tc := range []struct {
			configured, active bool
			warning, key       string
			style              lipgloss.Style
		}{
			{true, true, "", "login.ks_disable", StyleSuccess},
			{true, false, "", "login.ks_check", StyleWarning},
			{false, true, "", "login.ks_check", StyleWarning},
			{true, true, "drift", "login.ks_check", StyleWarning},
			{false, false, "unknown", "login.ks_check", StyleWarning},
			{false, false, "", "login.ks_enable", StyleError},
		} {
			m.syncFirewall(&ipc.StatusData{
				KillSwitchConfigured: tc.configured,
				KillSwitchActive:     tc.active,
				KillSwitchError:      tc.warning,
			})
			want := tc.style.Render(i18n.T(tc.key))
			for _, screen := range []string{"", "session_pending", "session_offline"} {
				m.waiting = screen
				if !strings.Contains(m.View(), want) || m.ksTarget != (tc.key == "login.ks_enable") {
					t.Fatalf("profile %v screen %q: expected %q, got %q", profile, screen, want, m.ksLabel)
				}
			}
		}
	}
}

func TestKillSwitchEffectiveShowsErrorWhileActive(t *testing.T) {
	t.Cleanup(func() { i18n.SetLanguage(i18n.Fallback) })
	i18n.SetLanguage(i18n.Fallback)

	m := NewStatusModel()
	m.setKillSwitchStatus(&ipc.StatusData{
		KillSwitchConfigured: true,
		KillSwitchActive:     true,
		KillSwitchError:      "apply failed: policy drift",
	})
	value := m.killSwitchEffectiveValue()
	if !strings.Contains(value, i18n.T("status.killswitch_active")) || !strings.Contains(value, "policy drift") {
		t.Fatalf("active state hides enforcement error: %q", value)
	}
}

func TestSessionPollRefreshesKillSwitchStatus(t *testing.T) {
	cfg := config.DefaultConfig()
	app := NewApp(nil, nil, cfg)
	app.authenticated = true
	app.account = "user@example.invalid"
	app.daemonMode = true
	app.width, app.height = 100, 40
	app.view = ViewServers
	app.watchID = 7
	app.status.SetSize(app.width, app.contentHeight())

	m, _ := app.Update(sessionPollMsg{
		id: 7,
		status: &ipc.StatusData{
			State:                "disconnected",
			Username:             "user@example.invalid",
			KillSwitchConfigured: true,
			KillSwitchActive:     true,
			KillSwitchError:      "drift detected",
		},
	})
	got := m.(App)
	if !got.status.killSwitchActive || !got.status.killSwitchConfigured || got.status.killSwitchErr != "drift detected" {
		t.Fatalf("session poll did not refresh cached kill switch state: active=%v configured=%v err=%q",
			got.status.killSwitchActive, got.status.killSwitchConfigured, got.status.killSwitchErr)
	}
}

func TestLoginPollPreservesInputAndAuthError(t *testing.T) {
	a := NewApp(nil, nil, config.DefaultConfig())
	a.daemonMode = true
	a.daemonClient = &ipc.Client{}
	status := &ipc.StatusData{State: "not_authenticated", KillSwitchConfigured: true, KillSwitchActive: true}
	a, _ = a.showSession(status)
	a.login.username.SetValue("test")
	authErr := errors.New("authentication error")
	a.login.SetError(authErr)
	for _, warning := range []string{"new warning", ""} {
		status.KillSwitchError = warning
		status.KillSwitchConfigured = warning != ""
		status.KillSwitchActive = warning != ""
		a, _ = updateSettingsTestApp(t, a, sessionPollMsg{a.watchID, status, nil})
		a.login.SetSize(120, 40)
		if strings.Contains(a.login.View(), "new warning") != (warning != "") {
			t.Fatal("stale login warning in rendered view")
		}
		if a.login.ksWarning != warning || a.login.err != authErr || a.login.username.Value() != "test" || a.login.ksTarget != (warning == "") {
			t.Fatalf("lost login state or stale warning %q", warning)
		}
	}
}

func TestIdleSnapshotReconcilesBothViews(t *testing.T) {
	for _, state := range []string{"Disconnected", "disconnected", "Disconnecting", "Error"} {
		a := NewApp(nil, nil, config.DefaultConfig())
		a.authenticated, a.daemonMode, a.view = true, true, ViewStatus
		a.status.SetConnectedFromDaemon(&ipc.StatusData{Server: "old", ServerIP: "192.0.2.1", RxBytes: 5, ForwardedPort: 1234})
		a.servers.SetVPNState("connected")
		a.servers.SetConnectedServer("old")
		model, _ := a.Update(sessionPollMsg{a.watchID, &ipc.StatusData{State: state}, nil})
		got := model.(App)
		if got.status.state != strings.ToLower(state) || got.servers.connectedServer != "" || got.servers.vpnState == "connected" || got.status.info.ServerIP != "" || got.status.stats != nil || got.status.forwardedPort != 0 {
			t.Errorf("%s left obsolete connection details", state)
		}
	}
}

func TestConnectedEventWaitsForSnapshot(t *testing.T) {
	a := NewApp(nil, nil, config.DefaultConfig())
	a.authenticated, a.daemonMode, a.view = true, true, ViewStatus
	a.status.SetConnectedFromDaemon(&ipc.StatusData{Server: "old", ServerIP: "192.0.2.1", RxBytes: 5, ForwardedPort: 1234, KillSwitchActive: true})
	old := a.watchID
	model, cmd := a.handleDaemonEvent(&ipc.Event{Type: "state-changed", Data: ipc.MarshalData(ipc.StateChangedData{State: "Connected", Server: "new"})})
	a = model.(App)
	if cmd == nil || a.status.info.ServerIP != "" || a.status.stats != nil || a.status.forwardedPort != 0 || a.status.killSwitchActive {
		t.Error("event reused stale metadata")
	}
	model, _ = a.Update(sessionPollMsg{old, &ipc.StatusData{State: "Connected", Server: "old", KillSwitchActive: true}, nil})
	a = model.(App)
	if a.status.killSwitchActive || a.status.serverName == "old" {
		t.Error("accepted late reply")
	}
	model, _ = a.Update(sessionPollMsg{a.watchID, &ipc.StatusData{State: "Connected", Server: "new", ServerIP: "192.0.2.2"}, nil})
	a = model.(App)
	if a.status.info.ServerIP != "192.0.2.2" || a.servers.connectedServer != "new" {
		t.Error("fresh snapshot missing")
	}
}

func TestZeroStatsAndHandshake(t *testing.T) {
	m := NewStatusModel()
	m.SetConnectedFromDaemon(&ipc.StatusData{RxBytes: 4, Handshake: 123})
	m.SetConnectedFromDaemon(&ipc.StatusData{})
	if m.stats != nil {
		t.Error("zero counters kept old sample")
	}
	m.SetDaemonStats(1, 2, 0)
	if m.stats == nil || !m.stats.LastHandshake.IsZero() {
		t.Error("invented handshake")
	}
}

func TestSpinnerCannotStartDaemonPoll(t *testing.T) {
	m := NewStatusModel()
	m.SetConnectedFromDaemon(&ipc.StatusData{})
	if _, cmd := m.UpdateDaemon(tickMsg{}, &ipc.Client{}); cmd != nil {
		t.Fatal("animation tick schedules a redundant status request")
	}
}

func TestStatusRefreshInvalidatesOldTimers(t *testing.T) {
	a := NewApp(nil, nil, config.DefaultConfig())
	a.daemonMode, a.authenticated, a.view = true, true, ViewStatus
	a.daemonClient = &ipc.Client{}
	for i := 0; i < 12; i++ {
		stale := a.watchID
		a, _ = a.goToTab(ViewStatus)
		for _, msg := range []any{retryDaemonMsg{stale}, daemonSpinnerMsg{stale}, sessionPollMsg{stale, &ipc.StatusData{State: "Connected", Server: "obsolete"}, nil}} {
			model, cmd := a.Update(msg)
			if cmd != nil || model.(App).status.serverName == "obsolete" {
				t.Fatal("stale timer or reply restarted polling")
			}
		}
	}
	a.applySnapshot(&ipc.StatusData{State: "Connected", Server: "current"})
	m, cmd := a.handleDaemonEvent(&ipc.Event{Type: "stats-update", Data: ipc.MarshalData(ipc.StatsUpdateData{RxBytes: 42})})
	if cmd != nil || m.(App).status.stats != nil {
		t.Fatal("unidentified sample replaced snapshot")
	}
	if _, cmd = a.Update(retryDaemonMsg{a.watchID}); cmd == nil {
		t.Fatal("current watcher stopped")
	}
}

func TestMaskUnicodeUsername(t *testing.T) {
	if got := obfuscateUsername("abcdefgh\u65e5\u672c"); got != "abc****h\u65e5\u672c" {
		t.Fatal(got)
	}
}

func TestStatusDoesNotReuseFailure(t *testing.T) {
	m := NewStatusModel()
	m.SetError(errors.New("obsolete"))
	m.SetFromDaemonStatus(&ipc.StatusData{State: "Disconnected"})
	if m.err != nil {
		t.Fatal(m.err)
	}
	m.SetFromDaemonStatus(&ipc.StatusData{State: "Error", ConnectionError: "current", KillSwitchError: "check rules"})
	if m.err.Error() != "current" || !strings.Contains(m.viewError(), "check rules") {
		t.Fatal(m.err)
	}
	m.SetError(nil)
	_ = m.viewError()
}

func TestSearchRestoresBothSnapshots(t *testing.T) {
	m := NewServersModel(nil)
	m.baseGrid = []gridEntry{{country: "DE"}, {country: "FR"}}
	m.search.SetValue("fr")
	m.applySearch()
	if len(m.grid) != 1 || m.grid[0].country != "FR" {
		t.Fatal(m.grid)
	}
	m.search.SetValue("")
	m.applySearch()
	if len(m.grid) != 2 || m.gridCursor != 0 {
		t.Fatal(m.grid)
	}
	m.mode = modeServers
	m.listCountry = "FR"
	m.baseList = []api.LogicalServer{{Name: "FR#1"}, {Name: "FR#2"}}
	for _, query := range []string{"2", "1", ""} {
		m.search.SetValue(query)
		m.applySearch()
		if query == "" {
			if len(m.filtered) != 2 {
				t.Fatal("lost servers")
			}
		} else if len(m.filtered) != 1 || m.filtered[0].Name != "FR#"+query {
			t.Fatal(m.filtered)
		}
	}
}

func TestLoginCleanupWarningTracksPoll(t *testing.T) {
	m := NewLoginModel()
	m.SetError(errors.New("independent action"))
	m.syncFirewall(&ipc.StatusData{SessionNotice: "cleanup_failed"})
	if !m.cleanupPending {
		t.Fatal("missing cleanup warning")
	}
	m.syncFirewall(&ipc.StatusData{})
	if m.cleanupPending || m.err == nil {
		t.Fatal("lost independent error or retained stale warning")
	}
}
