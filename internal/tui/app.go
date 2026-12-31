package tui

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"pvpnex/internal/api"
	"pvpnex/internal/config"
	"pvpnex/internal/i18n"
	"pvpnex/internal/ipc"
	"pvpnex/internal/network"
	"pvpnex/internal/vpn"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

type View int

const (
	ViewLoading View = iota
	ViewLogin
	ViewServers
	ViewFavorites
	ViewStatus
	ViewSettings
)

// Package-level program reference for sending messages from background goroutines.
var globalProgram *tea.Program

// SetProgram stores the tea.Program reference for async VPN state updates.
func SetProgram(p *tea.Program) {
	globalProgram = p
}

type settingsLeaveState int

const (
	settingsLeaveNone settingsLeaveState = iota
	settingsLeavePrompt
	settingsLeaveSaving
)

type App struct {
	width   int
	height  int
	version string

	view     View
	login    LoginModel
	servers  ServersModel
	status   StatusModel
	settings SettingsModel

	settingsLeave   settingsLeaveState
	settingsLeaveTo View

	// Daemon mode (Phase 3)
	daemonClient    *ipc.Client
	daemonMode      bool
	filterSaving    bool
	queuedFilters   *ipc.SettingsUpdate
	favoriteQueue   []string
	favoriteVersion uint64

	// Standalone mode (Phase 1-2 compat)
	client     *api.Client
	store      *api.SessionStore
	cfg        *config.Config
	conn       *vpn.Connection
	vpnInfo    *api.VPNInfoResponse
	serverList []api.LogicalServer

	authenticated bool
	watchID       uint64
	waiting       string
	account       string
	plan          string
	unavailable   bool
}

type sessionRestoredMsg struct {
	VPNInfo    *api.VPNInfoResponse
	Servers    []api.LogicalServer
	Connected  bool
	StatusData *ipc.StatusData
}
type sessionExpiredMsg struct{}
type daemonUnavailableMsg struct{ err error }
type serversLoadedMsg struct {
	Servers []api.LogicalServer
	Err     error
}
type connectErrorMsg struct{ Err error }
type filtersSavedMsg struct{ err error }

// Keep writes in input order, coalescing rapid key presses into the
// latest full filter snapshot while the previous request is pending.
func (a *App) saveFilters(update ipc.SettingsUpdate) tea.Cmd {
	if a.filterSaving {
		a.queuedFilters = &update
		return nil
	}
	a.filterSaving = true
	client := a.daemonClient
	return func() tea.Msg { return filtersSavedMsg{client.UpdateSettings(update)} }
}

type daemonEventMsg struct {
	Event  *ipc.Event
	client *ipc.Client
}

const defaultVersion = "dev"

// NewApp creates a TUI with the development version label. Release builds
// should use NewAppWithVersion with their injected build version.
func NewApp(client *api.Client, store *api.SessionStore, cfg *config.Config) App {
	return NewAppWithVersion(client, store, cfg, defaultVersion)
}

// NewAppWithVersion creates a TUI whose navigation header shows version.
// Callers should pass the same ldflags-injected version printed by --version
// so the UI cannot claim a stale release.
func NewAppWithVersion(client *api.Client, store *api.SessionStore, cfg *config.Config, version string) App {
	// Set the language before building any view: the login model bakes
	// its placeholders in at construction.
	if cfg != nil {
		i18n.SetLanguage(cfg.UI.Language)
	}
	version = strings.TrimSpace(version)
	if version == "" {
		version = defaultVersion
	}
	return App{
		view:     ViewLoading,
		version:  version,
		client:   client,
		store:    store,
		cfg:      cfg,
		settings: SettingsModel{baseline: copyPreferences(cfg)},
		login:    NewLoginModel(),
	}
}

const navHeight = 3 // tab border-top + tab content + tab border-bottom

func (a App) contentHeight() int {
	return a.height - navHeight
}

// inputFocused reports whether the visible view has a text field holding
// focus. Global single-key shortcuts (the 1/2/3/4 tab switches) must yield
// to it, or digits typed into a field are swallowed as navigation --
// which is exactly what issue #3 reported for the custom DNS field.
func (a App) inputFocused() bool {
	switch a.view {
	case ViewLogin:
		return a.login.InputFocused()
	case ViewSettings:
		return a.settings.InputFocused()
	case ViewServers, ViewFavorites:
		return a.servers.InputFocused()
	}
	return false
}

// goToTab performs the navigation and follow-up commands for a tab switch.
// It is shared by direct key navigation and deferred navigation after an
// unsaved-settings save succeeds.
func (a App) goToTab(target View) (App, tea.Cmd) {
	switch target {
	case ViewStatus:
		a.view = ViewStatus
		if a.daemonMode {
			return a.refreshStatus()
		}
		if a.conn != nil && a.conn.State() == vpn.StateConnected {
			return a, TickCmd()
		}
		if a.status.state == "reconnecting" || a.status.state == "connecting" {
			return a, SpinnerTickCmd()
		}
		return a, nil
	case ViewServers, ViewFavorites:
		a.view = target
		a.servers.showFavorites(target == ViewFavorites)
		if a.daemonClient != nil && len(a.favoriteQueue) == 0 {
			cmd := a.favoriteCommand("")
			return a, cmd
		}
		return a, nil
	case ViewSettings:
		a.view = ViewSettings
		a.settings = SettingsModel{baseline: a.settings.baseline}
		a.settings.SetSize(a.width, a.contentHeight())
		if a.daemonMode {
			a.settings.SetAccountInfo(a.account, a.plan)
		}
		if a.daemonMode && a.daemonClient != nil {
			return a, a.fetchAccountInfo()
		}
		// Standalone: there is no daemon to ask, but the TUI owns
		// the API client here and already holds everything the row
		// needs. Without this the account row reads "not logged
		// in" for the whole session even when signed in (issue #1).
		if a.client != nil && a.client.IsAuthenticated() {
			a.settings.SetAccountInfo(a.accountInfo())
		}
		return a, nil
	}
	return a, nil
}

func (a App) updateSettingsLeavePrompt(msg tea.KeyMsg) (App, tea.Cmd) {
	if msg.Paste {
		return a, nil
	}
	target := a.settingsLeaveTo
	switch msg.String() {
	case "s", "S":
		return a.saveSettingsAndLeave(target)
	case "enter", "n", "N":
		a.settingsLeave = settingsLeaveNone
		a.settingsLeaveTo = ViewLoading
		restorePreferences(a.cfg, a.settings.baseline)
		return a.goToTab(target)
	case "esc", "escape":
		a.settingsLeave = settingsLeaveNone
		a.settingsLeaveTo = ViewLoading
	}
	return a, nil
}

func (a App) saveSettingsAndLeave(target View) (App, tea.Cmd) {
	if !preferencesDirty(a.cfg, a.settings.baseline) {
		a.settingsLeave = settingsLeaveNone
		a.settingsLeaveTo = ViewLoading
		return a.goToTab(target)
	}
	if a.daemonClient == nil {
		if err := a.cfg.Save(); err != nil {
			a.settings.saveErr = err
			a.settings.saved = false
			a.settings.applied = false
			a.settings.applyErr = nil
			a.settingsLeave = settingsLeaveNone
			a.settingsLeaveTo = ViewLoading
			return a, nil
		}
		a.settings.saveErr = nil
		a.settings.saved = true
		a.settings.applied = true
		a.settings.applyErr = nil
		a.settings.baseline = copyPreferences(a.cfg)
		a.settingsLeave = settingsLeaveNone
		a.settingsLeaveTo = ViewLoading
		return a.goToTab(target)
	}
	a.settingsLeave = settingsLeaveSaving
	a.settingsLeaveTo = target
	if !a.cfg.Connection.KillSwitch && reconnectRequired(a.settings.baseline, a.cfg) {
		a.settings.confirm = "save_features"
		return a, nil
	}
	var cmd tea.Cmd
	a.settings, cmd = a.settings.savePreferences(a.cfg, a.daemonClient)
	return a, cmd
}

// syncLanguage applies the configured UI language whenever it differs from
// the one in use. Checking on every update, rather than only where the
// Settings tab changes it, also catches cfg.Reload() pulling in a value
// another pvpnex instance saved.
func (a App) syncLanguage() {
	if a.cfg == nil {
		return
	}
	want := a.cfg.UI.Language
	if want == "" {
		want = i18n.Auto
	}
	if want != i18n.Preference() {
		i18n.SetLanguage(want)
	}
}

// IsDaemonMode returns true if the TUI is connected to the daemon via IPC.
func (a App) IsDaemonMode() bool {
	return a.daemonMode
}

func (a App) Init() tea.Cmd {
	return a.tryConnect()
}

// tryConnect always talks to pvpnexd over IPC. There is no standalone fallback:
// account tokens are owned exclusively by the daemon, so the TUI must never
// read session.enc or perform API login itself.
func (a App) tryConnect() tea.Cmd {
	return func() tea.Msg {
		dc, err := ipc.Dial()
		if err != nil {
			return daemonUnavailableMsg{err: err}
		}
		return daemonSnapshot(dc)
	}
}

func daemonSnapshot(dc *ipc.Client) tea.Msg {
	status, err := dc.OpeningStatus()
	if err != nil {
		dc.Close()
		return daemonUnavailableMsg{err: err}
	}
	return daemonConnectedMsg{client: dc, status: status}
}

type daemonConnectedMsg struct {
	client *ipc.Client
	status *ipc.StatusData
}

func (a App) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	var cmds []tea.Cmd

	a.syncLanguage()

	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		a.width = msg.Width
		a.height = msg.Height
		a.login.SetSize(msg.Width, msg.Height) // login uses full height (no nav)
		a.servers.SetSize(msg.Width, a.contentHeight())
		a.status.SetSize(msg.Width, a.contentHeight())
		a.settings.SetSize(msg.Width, a.contentHeight())
		return a, nil

	case tea.KeyMsg:
		switch msg.String() {
		case "ctrl+c":
			// In daemon mode, just quit TUI — VPN keeps running
			if a.daemonMode {
				if a.daemonClient != nil {
					a.daemonClient.Close()
				}
				return a, tea.Quit
			}
			// Standalone: disconnect
			if a.conn != nil {
				a.conn.Disconnect()
			}
			return a, tea.Quit
		}

		if a.settingsLeave == settingsLeavePrompt {
			return a.updateSettingsLeavePrompt(msg)
		}

		// Global tab navigation
		if a.authenticated && !a.inputFocused() {
			switch msg.String() {
			case "1", "2", "3":
				target := ViewStatus
				if msg.String() == "2" {
					target = ViewServers
				}
				if msg.String() == "3" {
					target = ViewFavorites
				}
				if a.view == ViewSettings && preferencesDirty(a.cfg, a.settings.baseline) {
					a.settingsLeave = settingsLeavePrompt
					a.settingsLeaveTo = target
					return a, nil
				}
				return a.goToTab(target)
			case "4":
				return a.goToTab(ViewSettings)
			}
		}

	case loginFirewallMsg:
		if msg.status != nil && a.cfg != nil {
			a.cfg.Connection.KillSwitch = msg.status.KillSwitchConfigured
		}
	case daemonSpinnerMsg:
		if msg.id != a.watchID || !a.spinning() {
			return a, nil
		}
		a.status.spinnerIdx = (a.status.spinnerIdx + 1) % len(spinnerFrames)
		return a, a.spin()
	case retryDaemonMsg:
		if msg.id != a.watchID {
			return a, nil
		}
		if a.daemonClient == nil {
			return a, a.tryConnect()
		}
		dc := a.daemonClient
		return a, func() tea.Msg { status, err := dc.Status(); return sessionPollMsg{msg.id, status, err} }
	case sessionPollMsg:
		if msg.id != a.watchID {
			return a, nil
		}
		if msg.err != nil {
			return a.daemonLost(msg.err)
		}
		if a.login.ksConfirm || a.login.ksBusy || a.login.step == stepLogging || a.settings.busy {
			return a, a.nextCheck()
		}
		state := loginState(msg.status)
		if state != a.waiting || (a.authenticated && a.account != msg.status.Username) {
			return a.showSession(msg.status)
		}
		var spin tea.Cmd
		if a.authenticated {
			wasSpinning := a.spinning()
			a.applySnapshot(msg.status)
			if !wasSpinning {
				spin = a.spin()
			}
		} else {
			a.login.syncFirewall(msg.status)
		}
		if a.authenticated && (a.view == ViewServers || a.view == ViewFavorites) && len(a.serverList) == 0 {
			return a, tea.Batch(a.nextCheck(), a.loadServersDaemon())
		}
		return a, tea.Batch(a.nextCheck(), spin)
	case daemonConnectedMsg:
		a.daemonMode = true
		a.daemonClient = msg.client
		a.startDaemonEvents()
		return a.showSession(msg.status)
	case daemonUnavailableMsg:
		return a.daemonLost(msg.err)
	case sessionRestoredMsg:
		a.authenticated = true
		a.vpnInfo = msg.VPNInfo
		a.servers.showFavorites(false)
		a.view = ViewServers
		a.servers = NewServersModel(a.vpnInfo)
		a.servers.LoadFilters(a.cfg)
		a.servers.SetSize(a.width, a.contentHeight())
		return a, a.loadServers()

	case sessionExpiredMsg:
		return a.showSession(&ipc.StatusData{State: "not_authenticated", SessionNotice: "revoked"})
	case LoginSuccessMsg:
		if a.unavailable {
			return a, nil
		}
		if a.daemonMode {
			if a.daemonClient == nil || a.login.step != stepLogging {
				return a, nil
			}
			dc := a.daemonClient
			a.watchID++
			return a, func() tea.Msg { return daemonSnapshot(dc) }
		}
		if a.cfg != nil {
			_ = a.cfg.Reload()
			a.settings.baseline = copyPreferences(a.cfg)
		}
		a.authenticated = true
		a.vpnInfo = msg.VPNInfo
		a.servers.showFavorites(false)
		a.view = ViewServers
		a.servers = NewServersModel(a.vpnInfo)
		a.servers.LoadFilters(a.cfg)
		a.servers.SetSize(a.width, a.contentHeight())
		return a, a.loadServers()

	case favoriteResult:
		if msg.version != a.favoriteVersion || msg.client != a.daemonClient || !a.authenticated {
			return a, nil
		}
		a.servers.favoriteErr = msg.err
		if msg.cfg != nil && a.cfg != nil {
			a.cfg.Server.LastCountry = msg.cfg.Server.LastCountry
			a.cfg.Server.Favorites = msg.cfg.Server.Favorites
			a.servers.favorites = msg.cfg.Server.Favorites
			a.servers.lastCountry = msg.cfg.Server.LastCountry
			if a.servers.favoritesOnly {
				idx := a.servers.serverIdx
				a.servers.refilterList()
				if len(a.servers.filtered) > 0 {
					a.servers.moveServer(min(idx, len(a.servers.filtered)-1))
				}
			}
		}
		if msg.write && len(a.favoriteQueue) > 0 {
			a.favoriteQueue = a.favoriteQueue[1:]
			if len(a.favoriteQueue) > 0 {
				cmd := a.favoriteCommand(a.favoriteQueue[0])
				return a, cmd
			}
		}
		return a, nil
	case filtersSavedMsg:
		a.filterSaving = false
		if next := a.queuedFilters; next != nil {
			a.queuedFilters = nil
			if a.authenticated && a.daemonClient != nil {
				cmd := a.saveFilters(*next)
				return a, cmd
			}
		}
		a.servers.filterErr = msg.err
		return a, nil
	case serversLoadedMsg:
		if !a.authenticated {
			return a, nil
		}
		if msg.Err != nil {
			a.servers.SetError(msg.Err)
		} else {
			a.serverList = msg.Servers
			a.servers.SetServers(msg.Servers)
		}
		return a, nil

	case settingsAppliedMsg:
		a.settings, _ = a.settings.Update(msg, a.cfg, a.daemonClient)
		// Persisted feature changes must restrict server selection even when
		// applying or reconnecting failed afterwards.
		if msg.saved && a.cfg != nil && (msg.merged != nil || a.servers.requireP2P != a.cfg.Features.PortForwarding) {
			a.servers.LoadFilters(a.cfg)
			idx := a.servers.serverIdx
			a.servers.rebuildGrid()
			if a.servers.mode == modeServers {
				a.servers.refilterList()
				a.servers.moveServer(idx)
			}
		}
		if a.settingsLeave == settingsLeaveSaving {
			target := a.settingsLeaveTo
			a.settingsLeave = settingsLeaveNone
			a.settingsLeaveTo = ViewLoading
			if msg.err == nil {
				return a.goToTab(target)
			}
		}
		return a, nil
	case ConnectRequestMsg:
		if !a.authenticated {
			return a, nil
		}
		a.view = ViewStatus
		a.status = NewStatusModel()
		a.status.SetSize(a.width, a.contentHeight())
		a.status.SetConnecting(msg.Server.Name, msg.Server.ExitCountry)
		a.servers.SetVPNState("connecting")
		a.servers.SetConnectedServer(msg.Server.Name)
		if a.daemonMode {
			a.status.connectSent = make(chan struct{})
			a.watchID++
			return a, tea.Batch(a.connectDaemon(msg.Server), a.spin(), a.nextCheck())
		}
		return a, tea.Batch(connectToServer(a.client, a.cfg, msg.Server, a.servers.userTier()), SpinnerTickCmd())

	case ConnectedMsg:
		a.conn = msg.Conn
		a.status.SetConnected(msg.Info)
		a.servers.SetVPNState("connected")
		if globalProgram != nil {
			msg.Conn.OnStateChange(func(state vpn.State) {
				globalProgram.Send(VPNStateChangedMsg{State: state})
			})
		}
		return a, TickCmd()

	case VPNStateChangedMsg:
		switch msg.State {
		case vpn.StateReconnecting:
			a.view = ViewStatus
			a.status.SetReconnecting()
			a.servers.SetVPNState("connecting")
			return a, SpinnerTickCmd()
		case vpn.StateConnected:
			if a.conn != nil {
				a.status.SetConnected(a.conn.Info())
			}
			a.servers.SetVPNState("connected")
			return a, TickCmd()
		case vpn.StateDisconnected:
			a.conn = nil
			a.status.SetDisconnected()
			a.servers.SetVPNState("disconnected")
			a.servers.showFavorites(false)
			a.view = ViewServers
			return a, nil
		}

	case daemonEventMsg:
		if msg.client != a.daemonClient || !a.authenticated {
			return a, nil
		}
		keepSettings := a.view == ViewSettings && (a.settingsLeave != settingsLeaveNone || a.settings.busy || preferencesDirty(a.cfg, a.settings.baseline))
		model, cmd := a.handleDaemonEvent(msg.Event)
		// Apply state and stats updates without navigating away from a draft.
		if keepSettings {
			if app, ok := model.(App); ok {
				app.view = ViewSettings
				return app, cmd
			}
		}
		return model, cmd

	case connectErrorMsg:
		a.status.SetError(msg.Err)
		if a.daemonMode {
			a.watchID++
			return a, a.nextCheck()
		}
		return a, nil

	case DisconnectedMsg:
		if !a.authenticated {
			return a, nil
		}
		a.conn = nil
		a.status.SetDisconnected()
		a.servers.SetVPNState("disconnected")
		a.servers.SetConnectedServer("")
		a.servers.showFavorites(false)
		a.view = ViewServers
		if a.daemonMode {
			return a.refreshStatus()
		}
		return a, nil

	case accountInfoMsg:
		if !a.authenticated {
			return a, nil
		}
		if msg.err != nil {
			return a.daemonLost(msg.err)
		}
		if loginState(msg.status) != "" {
			return a.showSession(msg.status)
		}
		a.settings.SetAccountInfo(msg.status.Username, msg.status.PlanName)
		// Refresh CLI edits only when the user has not started a new draft.
		if msg.startup != nil && a.view == ViewSettings && a.cfg != nil && msg.baseline == a.settings.baseline && !a.settings.busy && !preferencesDirty(a.cfg, a.settings.baseline) {
			a.cfg.Connection.AutoConnect = msg.startup.AutoConnect
			a.cfg.Connection.AutoConnectLast = msg.startup.AutoConnectLast
			a.settings.baseline = copyPreferences(a.cfg)
		}
		return a, nil
	case LogoutMsg:
		if a.daemonClient == nil {
			return a, nil
		}
		a, cmd := a.showSession(&ipc.StatusData{State: "not_authenticated"})
		a.login.ksLabel = StyleHelp.Render(i18n.T("login.ks_toggle"))
		if msg.Err != nil {
			a.login.SetError(fmt.Errorf("logout incomplete: %w", msg.Err))
		}
		return a, cmd
	}

	var cmd tea.Cmd
	switch a.view {
	case ViewLogin:
		// Login is daemon-only; the TUI never calls the Proton API or
		// touches session files itself.
		a.login, cmd = a.login.UpdateDaemon(msg, a.daemonClient)
		cmds = append(cmds, cmd)
	case ViewServers, ViewFavorites:
		if key, ok := msg.(tea.KeyMsg); ok && !key.Paste && !a.servers.InputFocused() {
			if a.view == ViewFavorites && (key.String() == "esc" || key.String() == "backspace") {
				return a.goToTab(ViewServers)
			}
			if key.String() == "f" && a.servers.mode == modeServers && a.servers.serverIdx < len(a.servers.filtered) {
				name := a.servers.filtered[a.servers.serverIdx].Name
				a.favoriteQueue = append(a.favoriteQueue, name)
				if len(a.favoriteQueue) == 1 {
					cmd = a.favoriteCommand(name)
				}
				return a, cmd
			}
		}
		before := a.servers
		a.servers, cmd = a.servers.Update(msg, a.cfg)
		if a.cfg != nil && a.daemonClient != nil && (before.filterTor != a.servers.filterTor || before.filterStreaming != a.servers.filterStreaming || before.filterSecureCore != a.servers.filterSecureCore || before.filterP2P != a.servers.filterP2P) {
			update := ipc.SettingsUpdate{Scope: "filters", Values: *a.cfg}
			cmds = append(cmds, a.saveFilters(update))
		}
		cmds = append(cmds, cmd)
	case ViewStatus:
		if a.daemonMode {
			a.status, cmd = a.status.UpdateDaemon(msg, a.daemonClient)
			if cmd != nil && a.status.state == "disconnecting" {
				a.watchID++
				cmds = append(cmds, a.nextCheck())
			}
		} else {
			a.status, cmd = a.status.Update(msg, a.conn)
		}
		cmds = append(cmds, cmd)
	case ViewSettings:
		a.settings.freePlan = a.vpnInfo != nil && a.vpnInfo.VPN.MaxTier <= 0
		leaveSaving := a.settingsLeave == settingsLeaveSaving
		wasConfirm := a.settings.confirm
		a.settings, cmd = a.settings.Update(msg, a.cfg, a.daemonClient)
		if leaveSaving && wasConfirm == "save_features" && !a.settings.busy && a.settings.confirm == "" {
			a.settingsLeave = settingsLeaveNone
			a.settingsLeaveTo = ViewLoading
		}
		cmds = append(cmds, cmd)
	}

	return a, tea.Batch(cmds...)
}

func (a App) View() string {
	if a.width == 0 {
		return ""
	}
	a.syncLanguage()

	var content string
	switch a.view {
	case ViewLoading:
		content = lipgloss.Place(a.width, a.height,
			lipgloss.Center, lipgloss.Center,
			StyleBox.Width(40).Render(
				lipgloss.JoinVertical(lipgloss.Left,
					lipgloss.NewStyle().Bold(true).Foreground(ColorPrimary).Render("pVPNex"),
					"",
					StyleDim.Render(a.loadingText()),
				),
			),
		)
	case ViewLogin:
		content = a.login.View()
	case ViewServers, ViewFavorites:
		content = a.servers.View()
	case ViewStatus:
		content = a.status.View()
	case ViewSettings:
		if a.settingsLeave == settingsLeavePrompt {
			content = a.settings.viewUnsavedChanges()
		} else {
			content = a.settings.ViewWithConfig(a.cfg)
		}
	}

	if a.authenticated && a.view != ViewLogin && a.view != ViewLoading {
		nav := a.renderNav("")
		return lipgloss.JoinVertical(lipgloss.Left, nav, content)
	}

	return content
}

func (a App) renderNav(extra string) string {
	return RenderNav(a.width, a.view, extra, a.version)
}

// versionLabel formats the build version shown below the brand. It keeps the
// plain "dev" label for builds without ldflags and avoids a double v prefix.
func versionLabel(version string) string {
	version = strings.TrimSpace(version)
	if version == "" || version == defaultVersion {
		return defaultVersion
	}
	if strings.HasPrefix(version, "v") {
		return version
	}
	return "v" + version
}

// RenderNav draws the brand and tab bar. The optional version defaults to
// "dev" for callers that render a development snapshot.
//
// Exported so tools/screenshot puts the real tab bar in the README images
// rather than a second copy of it that can drift from this one.
func RenderNav(width int, active View, extra string, versions ...string) string {
	version := defaultVersion
	if len(versions) > 0 {
		if v := strings.TrimSpace(versions[0]); v != "" {
			version = v
		}
	}
	brand := lipgloss.JoinVertical(
		lipgloss.Left,
		lipgloss.NewStyle().
			Bold(true).
			Foreground(ColorPrimary).
			Render("pVPNex"),
		StyleDim.Render(versionLabel(version)),
	)
	brand = lipgloss.NewStyle().Padding(0, 1).Render(brand)

	tabs := []struct {
		key   string
		label string
		view  View
	}{
		{"1", i18n.T("nav.status"), ViewStatus},
		{"2", i18n.T("nav.servers"), ViewServers},
		{"3", i18n.T("nav.favorites"), ViewFavorites},
		{"4", i18n.T("nav.settings"), ViewSettings},
	}

	activeTab := lipgloss.NewStyle().
		Foreground(ColorFg).
		Bold(true).
		Padding(0, 1).
		Border(lipgloss.RoundedBorder()).
		BorderForeground(ColorAccent)

	inactiveTab := lipgloss.NewStyle().
		Foreground(ColorFgDim).
		Padding(0, 1).
		Border(lipgloss.RoundedBorder()).
		BorderForeground(ColorBorder)

	var parts []string
	for _, t := range tabs {
		label := fmt.Sprintf("%s %s", t.key, t.label)
		if active == t.view {
			parts = append(parts, activeTab.Render(label))
		} else {
			parts = append(parts, inactiveTab.Render(label))
		}
	}

	tabBar := lipgloss.JoinHorizontal(lipgloss.Center, parts...)
	if width > 0 && lipgloss.Width(brand)+2+lipgloss.Width(tabBar)+lipgloss.Width(extra) > width {
		parts = nil
		for _, tab := range tabs {
			label := tab.key + " " + tab.label
			if tab.view == active {
				parts = append(parts, StyleSelected.Render(label))
			} else {
				parts = append(parts, StyleDim.Render(label))
			}
		}
		tabBar = strings.Join(parts, "  ")
		if lipgloss.Width(brand)+2+lipgloss.Width(tabBar) > width {
			return lipgloss.JoinVertical(lipgloss.Left, brand, tabBar)
		}
	}
	nav := lipgloss.JoinHorizontal(lipgloss.Top, brand, "  ", tabBar, extra)
	return lipgloss.NewStyle().
		Width(width).
		Render(nav)
}

// --- Standalone mode functions ---

func (a App) loadServers() tea.Cmd {
	return func() tea.Msg {
		ctx := context.Background()
		resp, err := a.client.GetServers(ctx)
		if err != nil {
			return serversLoadedMsg{Err: err}
		}
		return serversLoadedMsg{Servers: resp.LogicalServers}
	}
}

func connectToServer(client *api.Client, cfg *config.Config, server *api.LogicalServer, tier int) tea.Cmd {
	return func() tea.Msg {
		ctx := context.Background()

		dnsBackend, err := network.DetectBackend()
		if err != nil {
			return connectErrorMsg{Err: fmt.Errorf("detect network backend: %w", err)}
		}

		kp, err := api.GenerateKeyPair()
		if err != nil {
			return connectErrorMsg{Err: fmt.Errorf("generate keys: %w", err)}
		}

		certFeatures := api.CertificateFeatures{
			NetShieldLevel: cfg.Features.NetShield,
			SplitTCP:       cfg.Features.VPNAccelerator,
			RandomNAT:      !cfg.Features.ModerateNAT,
			PortForwarding: cfg.Features.PortForwarding,
		}

		certFeatures, err = client.ResolveFeatures(ctx, certFeatures, tier, server)
		if err != nil {
			return connectErrorMsg{Err: err}
		}
		cert, err := client.RequestCert(ctx, kp, certFeatures)
		if err != nil {
			return connectErrorMsg{Err: fmt.Errorf("request certificate: %w", err)}
		}

		conn := vpn.NewConnection(client, dnsBackend)
		conn.EnableReconnect(cfg.Connection.Reconnect)
		conn.SetStrictKillSwitch(cfg.Connection.StrictKillSwitch)
		conn.ConfigureFirewall(cfg.Firewall.LANPrefixes(), cfg.Firewall.AllowDHCPv6)

		if err := conn.Connect(ctx, server, kp, cert, certFeatures, cfg.Connection.KillSwitch, cfg.Connection.Protocol, cfg.DNS.CustomDNS); err != nil {
			return connectErrorMsg{Err: err}
		}

		_ = cfg.Reload()
		cfg.Server.LastServer = server.Name
		cfg.Server.LastCountry = server.ExitCountry
		cfg.AddHistory(server.Name)
		cfg.Save()

		return ConnectedMsg{Info: conn.Info(), Conn: conn}
	}
}

// --- Daemon mode functions ---

func (a *App) startDaemonEvents() {
	if a.daemonClient == nil {
		return
	}
	a.daemonClient.SetEventHandler(func(evt *ipc.Event) {
		if globalProgram != nil {
			globalProgram.Send(daemonEventMsg{Event: evt, client: a.daemonClient})
		}
	})
}

func (a App) handleDaemonEvent(evt *ipc.Event) (tea.Model, tea.Cmd) {
	// Stats events carry no connection identity. Consume counters only
	// from the same snapshot as the endpoint and firewall state.
	if evt.Type != "state-changed" {
		return a, nil
	}
	var data ipc.StateChangedData
	if json.Unmarshal(evt.Data, &data) != nil {
		return a, nil
	}
	switch data.State {
	case "Connected", "Connecting", "Reconnecting", "Disconnecting", "Disconnected", "error", "Error":
	default:
		return a, nil
	}
	a.watchID++
	// A state event has no verified policy, endpoint or mapping. Keep
	// showing progress until the daemon supplies one complete snapshot.
	state := data.State
	if state == "Connected" && a.status.state == "connected" && (data.Server == "" || data.Server == a.status.serverName) {
		return a, tea.Batch(a.checkNow(), a.spin())
	}
	if state == "Connected" {
		state = "Connecting"
	}
	a.applySnapshot(&ipc.StatusData{State: state, Server: data.Server, Country: data.Country})
	a.status.killSwitchKnown = false
	switch data.State {
	case "Connected":
		return a, tea.Batch(a.checkNow(), a.spin())
	case "Connecting", "Reconnecting":
		a.view = ViewStatus
	case "Disconnected":
		a.servers.showFavorites(false)
		a.view = ViewServers
	case "error", "Error":
		a.view = ViewStatus
		if data.Error != "" {
			a.status.SetError(fmt.Errorf("%s", data.Error))
		}
		return a, tea.Batch(a.checkNow(), a.spin())
	}
	return a, tea.Batch(a.nextCheck(), a.spin())
}

func (a *App) applySnapshot(s *ipc.StatusData) {
	a.status.SetFromDaemonStatus(s)
	switch a.status.state {
	case "connected":
		a.servers.SetVPNState("connected")
		a.servers.SetConnectedServer(s.Server)
	case "connecting", "reconnecting":
		a.servers.SetVPNState("connecting")
		a.servers.SetConnectedServer(s.Server)
	default:
		a.servers.SetVPNState("disconnected")
		a.servers.SetConnectedServer("")
	}
}

type favoriteResult struct {
	client  *ipc.Client
	version uint64
	write   bool
	cfg     *config.Config
	err     error
}

// Serialize toggles in key order. A slow tab refresh must not overwrite
// the acknowledgement for a later edit or a new session.
func (a *App) favoriteCommand(name string) tea.Cmd {
	a.favoriteVersion++
	version, dc := a.favoriteVersion, a.daemonClient
	return func() tea.Msg {
		result := favoriteResult{client: dc, version: version, write: name != ""}
		if dc == nil {
			result.err = fmt.Errorf("daemon unavailable")
			return result
		}
		if name == "" {
			data, err := dc.Favorites()
			if err != nil {
				result.err = err
				return result
			}
			result.cfg = &config.Config{Server: config.ServerConfig{Favorites: data.Favorites, LastCountry: data.LastCountry}}
		} else {
			_, result.cfg, result.err = dc.UpdateSettingsSnapshot(ipc.SettingsUpdate{Scope: "favorite-toggle", Favorite: name})
		}
		return result
	}
}

func (a App) loadServersDaemon() tea.Cmd {
	dc := a.daemonClient
	return func() tea.Msg {
		data, err := dc.Servers()
		if err != nil {
			return serversLoadedMsg{Err: err}
		}
		var servers []api.LogicalServer
		for _, s := range data.Servers {
			servers = append(servers, api.LogicalServer{
				Score:       s.Score,
				Name:        s.Name,
				ExitCountry: s.Country,
				City:        s.City,
				Load:        s.Load,
				Tier:        s.Tier,
				Features:    s.Features,
				Status:      boolToStatus(s.Online),
			})
		}
		return serversLoadedMsg{Servers: servers}
	}
}

func (a App) connectDaemon(server *api.LogicalServer) tea.Cmd {
	dc := a.daemonClient
	name := server.Name
	return func() tea.Msg {
		if a.status.connectSent != nil {
			defer close(a.status.connectSent)
		}
		if err := dc.Connect(name, ""); err != nil {
			return connectErrorMsg{Err: err}
		}
		return nil // state changes come via events
	}
}

type accountInfoMsg struct {
	startup  *config.ConnectionConfig
	baseline *config.Config
	status   *ipc.StatusData
	err      error
}

// accountInfo returns the signed-in login and plan title from local
// state. In daemon mode the same values arrive over IPC; in standalone
// the TUI holds them already, so nothing has to be fetched. LoginEmail
// is persisted in the session file, so it survives a restart.
func (a App) accountInfo() (username, planName string) {
	if a.client != nil {
		username = a.client.LoginEmail()
	}
	if a.vpnInfo != nil {
		planName = a.vpnInfo.VPN.PlanTitle
	}
	return username, planName
}

func (a App) fetchAccountInfo() tea.Cmd {
	dc := a.daemonClient
	return func() tea.Msg {
		status, err := dc.Status()
		result := accountInfoMsg{status: status, err: err, baseline: a.settings.baseline}
		if err == nil && loginState(status) == "" {
			if cfg, err := dc.Settings(); err == nil {
				result.startup = &cfg.Connection
			}
		}
		return result
	}
}

type daemonSpinnerMsg struct{ id uint64 }

func (a App) spinning() bool {
	return a.view == ViewStatus && (a.status.state == "connecting" || a.status.state == "reconnecting")
}

func (a App) spin() tea.Cmd {
	if !a.spinning() {
		return nil
	}
	id := a.watchID
	return tea.Tick(100*time.Millisecond, func(time.Time) tea.Msg { return daemonSpinnerMsg{id} })
}

// The session watcher owns the only recurring daemon status request.
// Invalidate both queued timers and outstanding replies on transitions.
func (a App) refreshStatus() (App, tea.Cmd) {
	a.watchID++
	return a, tea.Batch(a.checkNow(), a.spin())
}

func (a App) checkNow() tea.Cmd {
	id := a.watchID
	return func() tea.Msg { return retryDaemonMsg{id} }
}

func boolToStatus(online bool) int {
	if online {
		return 1
	}
	return 0
}

type retryDaemonMsg struct{ id uint64 }
type sessionPollMsg struct {
	id     uint64
	status *ipc.StatusData
	err    error
}

func loginState(s *ipc.StatusData) string {
	switch s.State {
	case "session_pending", "session_offline", "not_authenticated":
		return s.State
	}
	return ""
}

func (a App) nextCheck() tea.Cmd {
	delay := 5 * time.Second
	if a.unavailable || a.waiting == "session_pending" || (a.authenticated && a.view == ViewStatus && a.status.state != "connected" && a.status.state != "disconnected") {
		delay = 2 * time.Second
	}
	id := a.watchID
	return tea.Tick(delay, func(time.Time) tea.Msg { return retryDaemonMsg{id} })
}

func (a App) loadingText() string {
	if a.unavailable {
		return i18n.T("app.daemon_retry")
	}
	return i18n.T("app.connecting")
}

func (a App) daemonLost(err error) (App, tea.Cmd) {
	if a.daemonClient != nil {
		a.daemonClient.Close()
	}
	id := a.watchID + 1
	w, h := a.width, a.height
	a = NewAppWithVersion(nil, nil, a.cfg, a.version)
	a.width, a.height = w, h
	a.watchID = id
	a.unavailable = true
	return a, a.nextCheck()
}

func (a App) showSession(s *ipc.StatusData) (App, tea.Cmd) {
	a.watchID++
	a.unavailable = false
	a.settingsLeave = settingsLeaveNone
	a.settingsLeaveTo = ViewLoading
	a.waiting = loginState(s)
	a.authenticated = a.waiting == ""
	a.account, a.plan = s.Username, s.PlanName
	a.settings = SettingsModel{}
	a.serverList = nil
	a.favoriteVersion++
	a.favoriteQueue = nil
	a.servers = ServersModel{}
	a.vpnInfo = nil
	a.conn = nil
	a.status = NewStatusModel()
	a.status.SetSize(a.width, a.contentHeight())
	a.login = NewLoginModel()
	a.login.SetSize(a.width, a.height)
	if !a.authenticated {
		a.view = ViewLogin
		a.login, _ = a.login.UpdateDaemon(loginFirewallMsg{status: s}, a.daemonClient)
		if a.waiting != "not_authenticated" {
			a.login.waiting = a.waiting
		}
		if s.SessionNotice == "revoked" {
			a.login.SetError(fmt.Errorf("%s", i18n.T("login.revoked")))
		}
		return a, tea.Batch(a.nextCheck(), a.login.Init())
	}
	if a.cfg != nil {
		_ = a.cfg.Reload()
	}
	a.settings.baseline = copyPreferences(a.cfg)
	a.vpnInfo = &api.VPNInfoResponse{VPN: api.VPNInfo{MaxTier: s.MaxTier, PlanTitle: s.PlanName}}
	a.servers = NewServersModel(a.vpnInfo)
	a.servers.LoadFilters(a.cfg)
	a.servers.SetSize(a.width, a.contentHeight())
	a.view = ViewServers
	a.applySnapshot(s)
	switch a.status.state {
	case "connecting", "reconnecting", "connected", "disconnecting", "error":
		a.view = ViewStatus
	}
	cmds := []tea.Cmd{a.nextCheck(), a.loadServersDaemon(), a.spin()}
	return a, tea.Batch(cmds...)
}
