package tui

import (
	"errors"
	"strings"
	"testing"

	"pvpnex/internal/config"
	"pvpnex/internal/i18n"
	"pvpnex/internal/ipc"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
)

func settingsLeaveTestApp(cfg *config.Config) App {
	app := NewApp(nil, nil, cfg)
	app.authenticated = true
	app.width, app.height = 100, 40
	app.view = ViewSettings
	app.settings = NewSettingsModel()
	app.settings.baseline = copyPreferences(cfg)
	app.settings.SetSize(app.width, app.contentHeight())
	return app
}

func updateSettingsTestApp(t *testing.T, app App, msg tea.Msg) (App, tea.Cmd) {
	t.Helper()
	m, cmd := app.Update(msg)
	got, ok := m.(App)
	if !ok {
		t.Fatalf("unexpected model %T", m)
	}
	return got, cmd
}

func settingsRowIndex(t *testing.T, key string) int {
	t.Helper()
	for i, item := range settingItems {
		if item.key == key {
			return i
		}
	}
	t.Fatalf("no settings row %q", key)
	return 0
}

func TestLeavingDirtySettingsPromptsAndDiscardsByDefault(t *testing.T) {
	t.Cleanup(func() { i18n.SetLanguage(i18n.Fallback) })
	i18n.SetLanguage(i18n.Fallback)

	cfg := config.DefaultConfig()
	app := settingsLeaveTestApp(cfg)
	app.settings.cursor = settingsRowIndex(t, "protocol")
	app, _ = updateSettingsTestApp(t, app, tea.KeyMsg{Type: tea.KeyRight})
	if cfg.Connection.Protocol != "wireguard" {
		t.Fatalf("protocol not changed: %q", cfg.Connection.Protocol)
	}

	app, _ = updateSettingsTestApp(t, app, runeKey('2'))
	if app.view != ViewSettings || app.settingsLeave != settingsLeavePrompt || app.settingsLeaveTo != ViewServers {
		t.Fatalf("missing unsaved prompt: view=%v leave=%v target=%v", app.view, app.settingsLeave, app.settingsLeaveTo)
	}
	view := ansi.Strip(app.View())
	for _, want := range []string{"Unsaved changes", "Don't save"} {
		if !strings.Contains(view, want) {
			t.Errorf("prompt is missing %q:\n%s", want, view)
		}
	}

	// Esc stays in Settings and keeps the edit available.
	app, _ = updateSettingsTestApp(t, app, tea.KeyMsg{Type: tea.KeyEsc})
	if app.view != ViewSettings || app.settingsLeave != settingsLeaveNone || cfg.Connection.Protocol != "wireguard" {
		t.Fatalf("Esc should keep editing: view=%v leave=%v protocol=%q", app.view, app.settingsLeave, cfg.Connection.Protocol)
	}

	// Enter is the default: discard and leave.
	app, _ = updateSettingsTestApp(t, app, runeKey('2'))
	app, _ = updateSettingsTestApp(t, app, tea.KeyMsg{Type: tea.KeyEnter})
	if app.view != ViewServers || app.settingsLeave != settingsLeaveNone || app.settingsLeaveTo != ViewLoading {
		t.Fatalf("default discard did not leave cleanly: view=%v leave=%v target=%v", app.view, app.settingsLeave, app.settingsLeaveTo)
	}
	if cfg.Connection.Protocol != "smart" || preferencesDirty(cfg, app.settings.baseline) {
		t.Fatalf("discard did not restore saved settings: protocol=%q", cfg.Connection.Protocol)
	}

	// Returning to Settings starts from the restored snapshot.
	app, _ = updateSettingsTestApp(t, app, runeKey('4'))
	if app.view != ViewSettings || preferencesDirty(cfg, app.settings.baseline) {
		t.Fatal("Settings did not reopen cleanly after discard")
	}
	if !strings.Contains(ansi.Strip(app.View()), "Smart") {
		t.Errorf("Settings still shows the discarded value:\n%s", ansi.Strip(app.View()))
	}
}

func TestLeavingCleanSettingsDoesNotPrompt(t *testing.T) {
	// Protocol changed and changed back: matches the baseline.
	cfg := config.DefaultConfig()
	app := settingsLeaveTestApp(cfg)
	app.settings.cursor = settingsRowIndex(t, "protocol")
	app, _ = updateSettingsTestApp(t, app, tea.KeyMsg{Type: tea.KeyRight})
	app, _ = updateSettingsTestApp(t, app, tea.KeyMsg{Type: tea.KeyLeft})
	app, _ = updateSettingsTestApp(t, app, runeKey('2'))
	if app.view != ViewServers || app.settingsLeave != settingsLeaveNone {
		t.Fatalf("clean config should leave without prompting: view=%v leave=%v", app.view, app.settingsLeave)
	}

	// LAN Off can be represented by an absent or an empty list; cycling
	// Off -> IPv4 -> Off must still count as clean.
	cfg = config.DefaultConfig()
	cfg.Firewall.AllowedLAN = nil
	app = settingsLeaveTestApp(cfg)
	app.settings.cursor = settingsRowIndex(t, "lan")
	app, _ = updateSettingsTestApp(t, app, tea.KeyMsg{Type: tea.KeyRight})
	app, _ = updateSettingsTestApp(t, app, tea.KeyMsg{Type: tea.KeyLeft})
	if cfg.Firewall.LANMode() != config.LANOff || preferencesDirty(cfg, app.settings.baseline) {
		t.Fatal("Off -> IPv4 -> Off should match the saved baseline")
	}
	app, _ = updateSettingsTestApp(t, app, runeKey('2'))
	if app.view != ViewServers || app.settingsLeave != settingsLeaveNone {
		t.Fatalf("clean LAN list should leave without prompting: view=%v leave=%v", app.view, app.settingsLeave)
	}
}

func TestLeavingDirtySettingsSaveThenLeave(t *testing.T) {
	cfg := config.DefaultConfig()
	app := settingsLeaveTestApp(cfg)
	app.daemonMode = true
	app.daemonClient = &ipc.Client{}
	app.settings.cursor = settingsRowIndex(t, "protocol")
	app, _ = updateSettingsTestApp(t, app, tea.KeyMsg{Type: tea.KeyRight})
	app, _ = updateSettingsTestApp(t, app, runeKey('2'))
	app, _ = updateSettingsTestApp(t, app, runeKey('s'))
	if app.view != ViewSettings || app.settingsLeave != settingsLeaveSaving || !app.settings.busy {
		t.Fatalf("save should keep the leave pending: view=%v leave=%v busy=%v", app.view, app.settingsLeave, app.settings.busy)
	}

	app, _ = updateSettingsTestApp(t, app, settingsAppliedMsg{saved: true})
	if app.view != ViewServers || app.settingsLeave != settingsLeaveNone || app.settingsLeaveTo != ViewLoading {
		t.Fatalf("saved settings did not continue to the requested tab: view=%v leave=%v", app.view, app.settingsLeave)
	}
	if cfg.Connection.Protocol != "wireguard" || preferencesDirty(cfg, app.settings.baseline) {
		t.Fatalf("saved settings were not kept: protocol=%q", cfg.Connection.Protocol)
	}
}

func TestLeavingDirtySettingsSaveFailureStays(t *testing.T) {
	cfg := config.DefaultConfig()
	app := settingsLeaveTestApp(cfg)
	app.daemonMode = true
	app.daemonClient = &ipc.Client{}
	app.settings.cursor = settingsRowIndex(t, "protocol")
	app, _ = updateSettingsTestApp(t, app, tea.KeyMsg{Type: tea.KeyRight})
	app, _ = updateSettingsTestApp(t, app, runeKey('2'))
	app, _ = updateSettingsTestApp(t, app, runeKey('s'))

	app, _ = updateSettingsTestApp(t, app, settingsAppliedMsg{err: errors.New("save failed")})
	if app.view != ViewSettings || app.settingsLeave != settingsLeaveNone || app.settings.saveErr == nil {
		t.Fatalf("failed save should stay in Settings: view=%v leave=%v saveErr=%v", app.view, app.settingsLeave, app.settings.saveErr)
	}
	if cfg.Connection.Protocol != "wireguard" || !preferencesDirty(cfg, app.settings.baseline) {
		t.Fatal("failed save should keep the edit pending")
	}
	app, _ = updateSettingsTestApp(t, app, runeKey('2'))
	if app.settingsLeave != settingsLeavePrompt {
		t.Fatal("leaving after a failed save should prompt again")
	}
}

func TestLeavingDirtySettingsSaveHonorsFeatureConfirmation(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Connection.KillSwitch = false
	app := settingsLeaveTestApp(cfg)
	app.daemonMode = true
	app.daemonClient = &ipc.Client{}
	app.settings.cursor = settingsRowIndex(t, "netshield")
	app, _ = updateSettingsTestApp(t, app, tea.KeyMsg{Type: tea.KeyRight})
	if cfg.Features.NetShield != 1 {
		t.Fatalf("netshield not changed: %d", cfg.Features.NetShield)
	}

	app, _ = updateSettingsTestApp(t, app, runeKey('2'))
	app, _ = updateSettingsTestApp(t, app, runeKey('s'))
	if app.settingsLeave != settingsLeaveSaving || app.settings.confirm != "save_features" || app.settings.busy {
		t.Fatalf("expected the existing feature-save warning: leave=%v confirm=%q busy=%v", app.settingsLeave, app.settings.confirm, app.settings.busy)
	}

	// Cancelling that warning must also cancel the deferred leave.
	app, _ = updateSettingsTestApp(t, app, tea.KeyMsg{Type: tea.KeyEsc})
	if app.settings.confirm != "" || app.settingsLeave != settingsLeaveNone || app.view != ViewSettings || cfg.Features.NetShield != 1 {
		t.Fatalf("cancel should keep editing: confirm=%q leave=%v view=%v", app.settings.confirm, app.settingsLeave, app.view)
	}

	app, _ = updateSettingsTestApp(t, app, runeKey('2'))
	app, _ = updateSettingsTestApp(t, app, runeKey('s'))
	app, _ = updateSettingsTestApp(t, app, runeKey('y'))
	if !app.settings.busy || app.settingsLeave != settingsLeaveSaving {
		t.Fatalf("confirming should start the save: busy=%v leave=%v", app.settings.busy, app.settingsLeave)
	}
	app, _ = updateSettingsTestApp(t, app, settingsAppliedMsg{saved: true})
	if app.view != ViewServers || app.settingsLeave != settingsLeaveNone || preferencesDirty(cfg, app.settings.baseline) {
		t.Fatalf("confirmed save did not leave cleanly: view=%v leave=%v", app.view, app.settingsLeave)
	}
}

func TestPersistedApplyFailureKeepsSavedBaseline(t *testing.T) {
	t.Cleanup(func() { i18n.SetLanguage(i18n.Fallback) })
	i18n.SetLanguage(i18n.Fallback)

	cfg := config.DefaultConfig() // Kill Switch starts ON.
	app := settingsLeaveTestApp(cfg)
	app.daemonMode = true
	app.daemonClient = &ipc.Client{}
	app.settings.cursor = settingsRowIndex(t, "killswitch")

	// Confirm the independent Kill Switch warning, then request leave + save.
	app, _ = updateSettingsTestApp(t, app, tea.KeyMsg{Type: tea.KeyEnter})
	app, _ = updateSettingsTestApp(t, app, runeKey('y'))
	if cfg.Connection.KillSwitch {
		t.Fatal("Kill Switch was not turned off")
	}
	app, _ = updateSettingsTestApp(t, app, runeKey('2'))
	app, _ = updateSettingsTestApp(t, app, runeKey('s'))

	// The daemon wrote the file (Kill Switch off) but applying nftables failed.
	applyErr := errors.New("settings saved but apply failed: nft: boom")
	app, _ = updateSettingsTestApp(t, app, settingsAppliedMsg{saved: true, err: applyErr})
	if app.view != ViewSettings || app.settingsLeave != settingsLeaveNone {
		t.Fatalf("apply failure should stay in Settings: view=%v leave=%v", app.view, app.settingsLeave)
	}
	if !app.settings.saved || app.settings.applied || app.settings.applyErr == nil || app.settings.saveErr != nil {
		t.Fatalf("wrong settings status: saved=%v applied=%v applyErr=%v saveErr=%v", app.settings.saved, app.settings.applied, app.settings.applyErr, app.settings.saveErr)
	}
	if cfg.Connection.KillSwitch || app.settings.baseline == nil || app.settings.baseline.Connection.KillSwitch || preferencesDirty(cfg, app.settings.baseline) {
		t.Fatalf("persisted Kill Switch value not adopted as baseline: cfg=%v baseline=%+v", cfg.Connection.KillSwitch, app.settings.baseline)
	}
	view := ansi.Strip(app.View())
	if !strings.Contains(view, "Saved, but applying failed") || strings.Contains(view, "Could not save") {
		t.Fatalf("wrong failure wording:\n%s", view)
	}

	// Because the value is persisted, leaving must not offer to restore the
	// stale Kill Switch ON baseline.
	app, _ = updateSettingsTestApp(t, app, runeKey('2'))
	if app.view != ViewServers || app.settingsLeave != settingsLeaveNone || cfg.Connection.KillSwitch {
		t.Fatalf("persisted value should leave without unsaved prompt: view=%v leave=%v killswitch=%v", app.view, app.settingsLeave, cfg.Connection.KillSwitch)
	}
}

func TestDiscardRestoresLanguagePreview(t *testing.T) {
	t.Cleanup(func() { i18n.SetLanguage(i18n.Fallback) })
	i18n.SetLanguage(i18n.Fallback)

	cfg := config.DefaultConfig()
	app := settingsLeaveTestApp(cfg)
	app.settings.cursor = settingsRowIndex(t, "language")
	app, _ = updateSettingsTestApp(t, app, tea.KeyMsg{Type: tea.KeyEnter})
	app, _ = updateSettingsTestApp(t, app, runeKey('j'))
	app, _ = updateSettingsTestApp(t, app, runeKey('j'))
	app, _ = updateSettingsTestApp(t, app, tea.KeyMsg{Type: tea.KeyEnter})
	if cfg.UI.Language != "de" || i18n.Current() != "de" {
		t.Fatalf("language selection not previewed: cfg=%q current=%q", cfg.UI.Language, i18n.Current())
	}

	app, _ = updateSettingsTestApp(t, app, runeKey('2'))
	if app.settingsLeave != settingsLeavePrompt {
		t.Fatal("language change did not trigger the unsaved prompt")
	}
	app, _ = updateSettingsTestApp(t, app, tea.KeyMsg{Type: tea.KeyEnter})
	if app.view != ViewServers || cfg.UI.Language != i18n.Auto || i18n.Preference() != i18n.Auto {
		t.Fatalf("language preview not restored: view=%v cfg=%q pref=%q", app.view, cfg.UI.Language, i18n.Preference())
	}
}

func TestBackgroundEventPreservesSettingsDraft(t *testing.T) {
	for _, prompt := range []bool{false, true} {
		cfg := config.DefaultConfig()
		a := settingsLeaveTestApp(cfg)
		a.daemonMode = true
		a.daemonClient = &ipc.Client{}
		cfg.Connection.Protocol = "stealth"
		if prompt {
			a, _ = updateSettingsTestApp(t, a, runeKey('2'))
		}
		for _, state := range []string{"Connecting", "Reconnecting", "Disconnected", "Error"} {
			a, _ = updateSettingsTestApp(t, a, daemonEventMsg{client: a.daemonClient, Event: &ipc.Event{Type: "state-changed", Data: ipc.MarshalData(ipc.StateChangedData{State: state})}})
			if a.view != ViewSettings || (a.settingsLeave == settingsLeavePrompt) != prompt || !preferencesDirty(a.cfg, a.settings.baseline) {
				t.Fatalf("%s interrupted draft (prompt=%t)", state, prompt)
			}
		}
		if prompt {
			a, _ = updateSettingsTestApp(t, a, runeKey('n'))
			if a.view != ViewServers {
				t.Fatal("lost destination")
			}
		}
	}
}

func TestProtocolSaveWithKillSwitchOffRequiresConfirmation(t *testing.T) {
	for _, leave := range []bool{false, true} {
		cfg := config.DefaultConfig()
		cfg.Connection.KillSwitch = false
		app := settingsLeaveTestApp(cfg)
		app.daemonMode = true
		app.daemonClient = &ipc.Client{}
		app.settings.cursor = settingsRowIndex(t, "protocol")
		app, _ = updateSettingsTestApp(t, app, tea.KeyMsg{Type: tea.KeyRight})
		if leave {
			app, _ = updateSettingsTestApp(t, app, runeKey('2'))
		}
		app, _ = updateSettingsTestApp(t, app, runeKey('s'))
		if app.settings.confirm != "save_features" || app.settings.busy {
			t.Fatalf("leave=%t: missing reconnect warning", leave)
		}
		app, _ = updateSettingsTestApp(t, app, runeKey('y'))
		if !app.settings.busy {
			t.Fatalf("leave=%t: confirmed save did not start", leave)
		}
	}
}
