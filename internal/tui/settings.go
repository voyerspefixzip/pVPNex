package tui

import (
	"errors"
	"fmt"
	"net"
	"reflect"
	"strings"

	"pvpnex/internal/config"
	"pvpnex/internal/i18n"
	"pvpnex/internal/ipc"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// settingItem.label and the entries of choices are i18n keys, looked up
// when the view renders so a language switch shows up immediately. The
// protocol names are product names and are not translated.
type settingItem struct {
	label   string
	key     string
	kind    string // "bool", "choice", "dns", "action"
	choices []string
}

var settingItems = []settingItem{
	{label: "settings.protocol", key: "protocol", kind: "choice"},
	{label: "settings.killswitch", key: "killswitch", kind: "bool"},
	{label: "settings.strict_killswitch", key: "strict_killswitch", kind: "bool"},
	{label: "settings.lan", key: "lan", kind: "choice", choices: []string{"settings.off", "settings.lan_v4", "settings.lan_dual"}},
	{label: "settings.vpn_accelerator", key: "vpn_accelerator", kind: "bool"},
	{label: "settings.moderate_nat", key: "moderate_nat", kind: "bool"},
	{label: "settings.port_forwarding", key: "port_forwarding", kind: "bool"},
	{label: "settings.netshield", key: "netshield", kind: "choice", choices: []string{"settings.netshield_off", "settings.netshield_malware", "settings.netshield_all"}},
	{label: "settings.reconnect", key: "reconnect", kind: "bool"},
	{label: "settings.auto_connect", key: "auto_connect", kind: "choice", choices: []string{"settings.off", "settings.auto_best", "settings.auto_last"}},
	{label: "settings.dns", key: "dns", kind: "dns"},
	{label: "settings.language", key: "language", kind: "choice"},
	{label: "", key: "separator", kind: "separator"},
	{label: "settings.account", key: "logout", kind: "action"},
}

var protocolNames = []string{"Smart", "WireGuard", "Stealth"}

// languageOptions lists what the language picker offers: following the
// system first, then every bundled translation. It is built from the
// locale files, so a new translation appears here without code changes.
func languageOptions() []string {
	opts := []string{i18n.Auto}
	for _, l := range i18n.Languages() {
		opts = append(opts, l.Code)
	}
	return opts
}

// languageLabel is how an option reads in the picker and on the settings
// row. Each language is shown in its own name, so someone who lands in a
// language they can't read can still find theirs.
func languageLabel(opt string) string {
	if opt == "" || opt == i18n.Auto {
		return i18n.T("settings.language_system", i18n.Name(i18n.Detect()))
	}
	return i18n.Name(opt)
}

// pickerMaxRows is how many languages the picker shows before scrolling.
const pickerMaxRows = 10

// settingsLabelWidth is the width of the label column: the longest label
// in the current language. German labels run past the old fixed 20.
func settingsLabelWidth() int {
	w := 20
	for _, item := range settingItems {
		if item.label == "" {
			continue
		}
		if lw := lipgloss.Width(i18n.T(item.label)); lw > w {
			w = lw
		}
	}
	return w
}

// padLabel pads s to width display columns. fmt's %-20s counts bytes,
// which comes up short for labels with umlauts.
func padLabel(s string, width int) string {
	if gap := width - lipgloss.Width(s); gap > 0 {
		return s + strings.Repeat(" ", gap)
	}
	return s
}

// LogoutMsg signals the app to return to the login screen. Err carries
// partial logout failures (for example remote revocation failed while local
// cleanup succeeded) so the login screen can report them.
type LogoutMsg struct{ Err error }

func copyPreferences(cfg *config.Config) *config.Config {
	if cfg == nil {
		return nil
	}
	v := *cfg
	v.Firewall.AllowedLAN = append([]string(nil), cfg.Firewall.AllowedLAN...)
	v.DNS.CustomDNS = append([]string(nil), cfg.DNS.CustomDNS...)
	return &v
}

func preferencesDirty(cfg, baseline *config.Config) bool {
	if cfg == nil || baseline == nil {
		return false
	}
	cur, saved := copyPreferences(cfg), copyPreferences(baseline)
	for _, c := range []*config.Config{cur, saved} {
		// Server fields are daemon/standalone connection history, not
		// editable in Settings; only compare the preferences the Settings
		// screen owns. Treat empty and absent lists as the same value.
		c.Server = config.ServerConfig{}
		if len(c.Firewall.AllowedLAN) == 0 {
			c.Firewall.AllowedLAN = nil
		}
		if len(c.DNS.CustomDNS) == 0 {
			c.DNS.CustomDNS = nil
		}
	}
	return !reflect.DeepEqual(*cur, *saved)
}

// restorePreferences puts the editable config back to the last saved
// snapshot. Language selection previews immediately, so restore it too.
func restorePreferences(cfg, baseline *config.Config) {
	if cfg == nil || baseline == nil {
		return
	}
	server := cfg.Server
	*cfg = *copyPreferences(baseline)
	cfg.Server = server
	i18n.SetLanguage(cfg.UI.Language)
}

type SettingsModel struct {
	accountVerified bool
	freePlan        bool
	baseline        *config.Config
	confirm         string
	busy            bool
	width, height   int
	cursor          int
	saved           bool
	// DNS text input
	dnsEditing bool
	dnsInput   string
	dnsErr     string

	// Language picker popup
	langPicking bool
	langCursor  int
	langScroll  int

	// saveErr holds the last failed write to the config file, so the view
	// can report it instead of showing "Settings saved!" regardless.
	saveErr error
	// applied/appErr track the separate daemon apply step over IPC.
	featuresSaved bool
	applied       bool
	applyErr      error
	// Account info (populated from daemon)
	username string
	planName string
}

// settingsAppliedMsg reports the daemon's settings result. saved means the
// configuration file was written; err may still be non-nil when applying the
// persisted values failed.
type settingsAppliedMsg struct {
	merged *config.Config
	saved  bool
	err    error
}

func NewSettingsModel() SettingsModel { return SettingsModel{} }

func (m *SettingsModel) SetSize(w, h int) { m.width = w; m.height = h }

// InputFocused reports whether a text field inside Settings currently has
// focus. While it does, the global 1/2/3/4 tab shortcuts in app.go must not
// consume key presses (issue #3).
func (m SettingsModel) InputFocused() bool {
	return m.busy || m.confirm != "" || m.dnsEditing || m.langPicking
}

func (m *SettingsModel) SetAccountInfo(username, planName string) {
	m.accountVerified = true
	m.username = username
	m.planName = planName
}

func (m SettingsModel) Update(msg tea.Msg, cfg *config.Config, dc *ipc.Client) (SettingsModel, tea.Cmd) {
	switch msg := msg.(type) {
	case settingsAppliedMsg:
		m.busy = false
		if !msg.saved {
			m.saved = false
			m.saveErr = msg.err
			if msg.err != nil {
				m.applyErr = msg.err
				m.applied = false
			}
			return m, nil
		}
		// The daemon persisted the file. Advance the baseline even when
		// applying failed, otherwise discarding later would restore stale
		// values the daemon has already replaced on disk.
		if msg.merged != nil {
			restorePreferences(cfg, msg.merged)
		}
		featuresChanged := cfg != nil && m.baseline != nil && reconnectRequired(m.baseline, cfg)
		if cfg != nil {
			m.baseline = copyPreferences(cfg)
		}
		m.saved = true
		m.saveErr = nil
		m.featuresSaved = featuresChanged
		if msg.err != nil {
			m.applyErr = msg.err
			m.applied = false
			return m, nil
		}
		m.applyErr = nil
		m.applied = true
		return m, nil
	case tea.KeyMsg:
		if m.busy {
			return m, nil
		}
		if m.confirm != "" {
			action := m.confirm
			m.confirm = ""
			if msg.String() != "y" || msg.Paste {
				return m, nil
			}
			if action == "save_features" && dc != nil && cfg != nil {
				return m.savePreferences(cfg, dc)
			}
			if action == "logout" && dc != nil {
				m.busy = true
				update := ipc.SettingsUpdate{Scope: "preferences", DisconnectAfterSave: true, Before: m.baseline, Values: *copyPreferences(cfg)}
				return m, func() tea.Msg {
					var saveErr error
					if update.Before == nil || !reflect.DeepEqual(*update.Before, update.Values) {
						saveErr = dc.UpdateSettings(update)
					}
					logoutErr := dc.Logout()
					return LogoutMsg{Err: errors.Join(saveErr, logoutErr)}
				}
			}
			m.toggleSetting(cfg)
			m.saved = false
			m.applied = false
			return m, nil
		}
		if m.dnsEditing {
			return m.handleDNSInput(msg, cfg)
		}
		// So does the language picker
		if m.langPicking {
			return m.handleLanguagePicker(msg, cfg), nil
		}

		key := msg.String()
		if (key == "enter" || key == " " || key == "left" || key == "right") && cfg != nil {
			item := settingItems[m.cursor].key
			paid := (item == "port_forwarding" && !cfg.Features.PortForwarding) || (item == "moderate_nat" && !cfg.Features.ModerateNAT)
			if paid && m.freePlan {
				m.saveErr = fmt.Errorf("%s", i18n.T("settings.paid"))
				return m, nil
			}
			if item == "killswitch" || item == "strict_killswitch" || paid {
				m.confirm = item
				return m, nil
			}
		}
		switch key {
		case "up", "k":
			m.moveCursor(-1)
		case "down", "j":
			m.moveCursor(1)
		case "enter", " ":
			return m.handleAction(cfg, dc)
		case "left":
			m.adjustSetting(cfg, -1)
			m.saved = false
			m.saveErr = nil
			m.applied = false
			m.applyErr = nil
		case "right":
			m.adjustSetting(cfg, 1)
			m.saved = false
			m.saveErr = nil
			m.applied = false
			m.applyErr = nil
		case "s":
			if cfg != nil && dc != nil {
				if !cfg.Connection.KillSwitch && m.baseline != nil && reconnectRequired(m.baseline, cfg) {
					m.confirm = "save_features"
					return m, nil
				}
				return m.savePreferences(cfg, dc)
			}
			if cfg != nil {
				if err := cfg.Save(); err != nil {
					m.saveErr = err
					m.saved = false
					m.applied = false
					m.applyErr = nil
					return m, nil
				}
				m.saveErr = nil
				m.saved = true
				m.applied = false
				m.applyErr = nil
				m.applied = true
			}
		}
	}
	return m, nil
}

func (m *SettingsModel) moveCursor(dir int) {
	m.cursor += dir
	if m.cursor < 0 {
		m.cursor = 0
	}
	if m.cursor >= len(settingItems) {
		m.cursor = len(settingItems) - 1
	}
	// Skip separators
	if settingItems[m.cursor].kind == "separator" {
		m.cursor += dir
		if m.cursor < 0 {
			m.cursor = 0
		}
		if m.cursor >= len(settingItems) {
			m.cursor = len(settingItems) - 1
		}
	}
}

func reconnectRequired(before, next *config.Config) bool {
	return before.Features != next.Features || before.Connection.Protocol != next.Connection.Protocol
}

func (m SettingsModel) savePreferences(cfg *config.Config, dc *ipc.Client) (SettingsModel, tea.Cmd) {
	patch := ipc.SettingsUpdate{Scope: "preferences", Before: m.baseline, Values: *copyPreferences(cfg)}
	m.busy = true
	return m, func() tea.Msg {
		saved, merged, err := dc.UpdateSettingsSnapshot(patch)
		return settingsAppliedMsg{saved: saved, merged: merged, err: err}
	}
}

func (m SettingsModel) handleAction(cfg *config.Config, dc *ipc.Client) (SettingsModel, tea.Cmd) {
	item := settingItems[m.cursor]

	switch item.key {
	case "dns":
		// Toggle between Proton and Custom
		if cfg == nil {
			return m, nil
		}
		// Open the editor pre-filled with whatever is configured. It used
		// to clear a custom entry straight back to Proton, so correcting
		// a typo meant wiping the value and retyping it from scratch.
		// Clearing the field and confirming is how you go back to Proton.
		m.dnsEditing = true
		m.dnsInput = strings.Join(cfg.DNS.CustomDNS, " ")
		m.dnsErr = ""
		return m, nil
	case "language":
		if cfg == nil {
			return m, nil
		}
		m.openLanguagePicker(cfg)
		return m, nil
	case "logout":
		if dc != nil && cfg != nil && m.accountVerified {
			m.confirm = "logout"
		}
		return m, nil
	default:
		m.toggleSetting(cfg)
		m.saved = false
	}
	return m, nil
}

func (m SettingsModel) handleDNSInput(msg tea.KeyMsg, cfg *config.Config) (SettingsModel, tea.Cmd) {
	switch msg.String() {
	case "enter":
		input := strings.TrimSpace(m.dnsInput)
		if input == "" && cfg != nil {
			// Emptying the field is how the user returns to Proton DNS.
			cfg.DNS.CustomDNS = nil
			m.saved = false
			m.saveErr = nil
		}
		if input != "" && cfg != nil {
			servers, invalid := parseDNSInput(input)
			if len(invalid) > 0 {
				// Stay in the field so the address can be corrected
				// rather than losing it and leaving DNS half applied.
				m.dnsErr = i18n.T("settings.invalid_ip", strings.Join(invalid, ", "))
				return m, nil
			}
			if len(servers) > 0 {
				if len(servers) != 1 || servers[0] != "10.2.0.1" {
					m.dnsErr = i18n.T("settings.proton_only")
					return m, nil
				}
				cfg.DNS.CustomDNS = servers
				m.saved = false
				m.saveErr = nil
			}
		}
		m.dnsErr = ""
		m.dnsEditing = false
		m.dnsInput = ""
	case "esc", "escape":
		m.dnsEditing = false
		m.dnsInput = ""
	case "backspace":
		if len(m.dnsInput) > 0 {
			m.dnsInput = m.dnsInput[:len(m.dnsInput)-1]
		}
	default:
		ch := msg.String()
		if len(ch) == 1 {
			m.dnsInput += ch
		}
	}
	return m, nil
}

// parseDNSInput splits comma or space separated resolver addresses and
// returns the valid ones plus whatever failed to parse. Anything accepted
// here is handed straight to the resolver config, so an unvalidated typo
// produced a tunnel with silently broken DNS and no feedback.
func parseDNSInput(input string) (servers []string, invalid []string) {
	input = strings.ReplaceAll(input, ",", " ")
	for _, p := range strings.Fields(input) {
		if p == "" {
			continue
		}
		if net.ParseIP(p) == nil {
			invalid = append(invalid, p)
			continue
		}
		servers = append(servers, p)
	}
	return servers, invalid
}

func (m *SettingsModel) toggleSetting(cfg *config.Config) {
	if cfg == nil {
		return
	}
	item := settingItems[m.cursor]
	if item.kind == "separator" || item.kind == "action" {
		return
	}
	switch item.key {
	case "lan":
		cfg.Firewall.SetLANMode((cfg.Firewall.LANMode() + 1) % 3)
	case "protocol":
		switch cfg.Connection.Protocol {
		case "smart":
			cfg.Connection.Protocol = "wireguard"
		case "wireguard":
			cfg.Connection.Protocol = "stealth"
		default:
			cfg.Connection.Protocol = "smart"
		}
	case "killswitch":
		cfg.Connection.KillSwitch = !cfg.Connection.KillSwitch
	case "strict_killswitch":
		cfg.Connection.StrictKillSwitch = !cfg.Connection.StrictKillSwitch
	case "vpn_accelerator":
		cfg.Features.VPNAccelerator = !cfg.Features.VPNAccelerator
	case "moderate_nat":
		cfg.Features.ModerateNAT = !cfg.Features.ModerateNAT
		if cfg.Features.ModerateNAT {
			cfg.Features.PortForwarding = false
		}
	case "port_forwarding":
		cfg.Features.PortForwarding = !cfg.Features.PortForwarding
		if cfg.Features.PortForwarding {
			cfg.Features.ModerateNAT = false
		}
	case "netshield":
		cfg.Features.NetShield = (cfg.Features.NetShield + 1) % 3
	case "reconnect":
		cfg.Connection.Reconnect = !cfg.Connection.Reconnect
	case "auto_connect":
		m.adjustSetting(cfg, 1)
	}
}

func autoIndex(c config.ConnectionConfig) int {
	switch c.AutoConnectMode() {
	case "best":
		return 1
	case "last-connected":
		return 2
	default:
		return 0
	}
}

func (m *SettingsModel) adjustSetting(cfg *config.Config, dir int) {
	if cfg == nil {
		return
	}
	item := settingItems[m.cursor]
	if item.kind == "separator" || item.kind == "action" {
		return
	}
	switch item.key {
	case "auto_connect":
		modes := []string{"off", "best", "last-connected"}
		_ = cfg.Connection.SetAutoConnectMode(modes[(autoIndex(cfg.Connection)+dir+3)%3])
	case "lan":
		cfg.Firewall.SetLANMode((cfg.Firewall.LANMode() + dir + 3) % 3)
	case "netshield":
		v := cfg.Features.NetShield + dir
		if v < 0 {
			v = 2
		}
		cfg.Features.NetShield = v % 3
	case "protocol":
		protos := []string{"smart", "wireguard", "stealth"}
		idx := 0
		for i, p := range protos {
			if cfg.Connection.Protocol == p {
				idx = i
				break
			}
		}
		idx += dir
		if idx < 0 {
			idx = len(protos) - 1
		}
		cfg.Connection.Protocol = protos[idx%len(protos)]
	case "dns":
		// Toggle between Proton and Custom via left/right
		if cfg != nil {
			if len(cfg.DNS.CustomDNS) > 0 {
				cfg.DNS.CustomDNS = nil
				m.saved = false
				m.saveErr = nil
			} else {
				m.dnsEditing = true
				m.dnsInput = ""
			}
		}
	}
}

// openLanguagePicker shows the picker with the current choice selected.
func (m *SettingsModel) openLanguagePicker(cfg *config.Config) {
	m.langPicking = true
	m.langCursor = 0
	for i, o := range languageOptions() {
		if o == cfg.UI.Language {
			m.langCursor = i
			break
		}
	}
	m.langScroll = 0
	m.clampLanguageScroll()
}

func (m SettingsModel) handleLanguagePicker(msg tea.KeyMsg, cfg *config.Config) SettingsModel {
	opts := languageOptions()
	switch msg.String() {
	case "up", "k":
		if m.langCursor > 0 {
			m.langCursor--
		}
	case "down", "j":
		if m.langCursor < len(opts)-1 {
			m.langCursor++
		}
	case "home", "g":
		m.langCursor = 0
	case "end", "G":
		m.langCursor = len(opts) - 1
	case "enter", " ":
		// Apply right away so the user sees the choice; like every other
		// setting it is written to disk with s.
		cfg.UI.Language = opts[m.langCursor]
		i18n.SetLanguage(cfg.UI.Language)
		m.langPicking = false
		m.saved = false
		m.saveErr = nil
	case "esc", "escape", "q":
		m.langPicking = false
	}
	m.clampLanguageScroll()
	return m
}

// clampLanguageScroll keeps the picker's cursor inside the visible window.
func (m *SettingsModel) clampLanguageScroll() {
	if m.langCursor < m.langScroll {
		m.langScroll = m.langCursor
	}
	if m.langCursor >= m.langScroll+pickerMaxRows {
		m.langScroll = m.langCursor - pickerMaxRows + 1
	}
}

// viewLanguagePicker renders the language picker popup in place of the
// settings box.
func (m SettingsModel) viewLanguagePicker(cfg *config.Config) string {
	opts := languageOptions()
	end := m.langScroll + pickerMaxRows
	if end > len(opts) {
		end = len(opts)
	}

	var rows []string
	for i := m.langScroll; i < end; i++ {
		opt := opts[i]
		label := languageLabel(opt)
		if opt != i18n.Auto {
			label += StyleDim.Render("  " + opt)
		}
		mark := "  "
		if opt == cfg.UI.Language || (opt == i18n.Auto && cfg.UI.Language == "") {
			mark = StyleSuccess.Render("✓ ")
		}
		if i == m.langCursor {
			rows = append(rows, StyleSelected.Render("> ")+mark+StyleSelected.Render(label))
		} else {
			rows = append(rows, "  "+mark+StyleNormal.Render(label))
		}
	}

	var scroll string
	if len(opts) > pickerMaxRows {
		scroll = StyleDim.Render(fmt.Sprintf("[%d/%d]", m.langCursor+1, len(opts)))
	}

	content := lipgloss.JoinVertical(lipgloss.Left,
		StyleTitle.Render(i18n.T("settings.language_title")), "",
		lipgloss.JoinVertical(lipgloss.Left, rows...),
		scroll, "",
		StyleHelp.Render(i18n.T("settings.help_language")),
	)
	box := StyleActiveBox.Width(56).Render(content)
	return lipgloss.Place(m.width, m.height-1, lipgloss.Center, lipgloss.Center, box)
}

// viewUnsavedChanges is the second-level prompt shown when leaving Settings
// with edits that were never saved.
func (m SettingsModel) viewUnsavedChanges() string {
	content := lipgloss.JoinVertical(lipgloss.Left,
		StyleWarning.Render(i18n.T("settings.leave_title")),
		"",
		StyleNormal.Render(i18n.T("settings.leave_body")),
		"",
		StyleHelp.Render(i18n.T("settings.leave_help")),
	)
	box := StyleBox.Width(70).Render(content)
	return lipgloss.Place(m.width, m.height-1, lipgloss.Center, lipgloss.Center, box)
}

func (m SettingsModel) ViewWithConfig(cfg *config.Config) string {
	if m.confirm != "" || m.busy {
		label := map[string]string{
			"logout":            "settings.confirm.logout",
			"port_forwarding":   "settings.confirm.port_forwarding",
			"moderate_nat":      "settings.confirm.moderate_nat",
			"save_features":     "settings.confirm.save_features",
			"killswitch":        "settings.confirm.killswitch",
			"strict_killswitch": "settings.confirm.strict_killswitch",
		}[m.confirm]
		if m.busy {
			label = "settings.confirm.busy"
		}
		return lipgloss.Place(m.width, m.height, lipgloss.Center, lipgloss.Center, StyleBox.Width(50).Render(StyleWarning.Render(i18n.T(label))))
	}
	if m.langPicking && cfg != nil {
		return m.viewLanguagePicker(cfg)
	}
	title := StyleTitle.Render(i18n.T("settings.title"))
	labelW := settingsLabelWidth()

	var rows []string
	for i, item := range settingItems {
		if item.kind == "separator" {
			rows = append(rows, "")
			continue
		}

		var line string
		if item.key == "logout" {
			line = m.renderAccountRow(labelW)
		} else {
			value := getSettingValue(cfg, item, m.dnsEditing && m.cursor == i, m.dnsInput)
			line = padLabel(i18n.T(item.label), labelW) + "  " + value
		}

		if i == m.cursor {
			rows = append(rows, StyleSelected.Render("> "+line))
		} else {
			rows = append(rows, StyleNormal.Render("  "+line))
		}
	}

	var statusLine string
	switch {
	case m.dnsErr != "":
		statusLine = StyleError.Render(m.dnsErr)
	case m.saveErr != nil:
		statusLine = StyleError.Render(i18n.T("settings.save_failed", m.saveErr))
	case m.saved:
		statusLine = StyleSuccess.Render(i18n.T("settings.saved"))
		if m.applyErr != nil {
			statusLine = StyleError.Render(i18n.T("settings.apply_failed", m.applyErr))
		} else if m.featuresSaved {
			statusLine += "  " + StyleWarning.Render(i18n.T("settings.features_saved"))
		} else if m.applied {
			statusLine += "  " + StyleSuccess.Render(i18n.T("settings.applied"))
		}
	}

	helpText := i18n.T("settings.help")
	if m.dnsEditing {
		helpText = i18n.T("settings.help_dns")
	}
	help := StyleHelp.Render(helpText)

	content := lipgloss.JoinVertical(lipgloss.Left,
		title, "",
		lipgloss.JoinVertical(lipgloss.Left, rows...), "",
		statusLine, "",
		help,
	)

	// 70, not 60: at 60 the box leaves 54 columns inside its padding, and
	// both the account row (label, address, plan: 55) and the key hint line
	// (62) wrapped out of it — the plan name and "s: save" fell onto lines of
	// their own. 70 fits the widest of them with a little room left.
	box := StyleBox.Width(70).Render(content)
	return lipgloss.Place(m.width, m.height-1, lipgloss.Center, lipgloss.Center, box)
}

func (m SettingsModel) renderAccountRow(labelW int) string {
	label := padLabel(i18n.T("settings.account"), labelW)
	if m.username == "" && m.accountVerified {
		return label + "  " + i18n.T("settings.signed_in") + "  " + i18n.T("settings.logout_hint")
	}
	if m.username == "" {
		return label + "  " + StyleDim.Render(i18n.T("settings.not_logged_in"))
	}
	obfuscated := obfuscateUsername(m.username)
	plan := m.planName
	if plan == "" {
		plan = i18n.T("settings.plan_unknown")
	}
	// Two lines, not one. The settings box is 60 columns; label, address,
	// plan and hint on a single row come to about 75, and the overflow wrapped
	// out past the box border instead of inside it.
	return label + "  " + StyleValue.Render(obfuscated) + "  " + StyleDim.Render("("+plan+")") +
		// The extra 2 make up for the "> " / "  " cursor prefix the view
		// puts in front of the first line only.
		"\n" + strings.Repeat(" ", labelW+2) + "  " + StyleWarning.Render(i18n.T("settings.logout_hint"))
}

func obfuscateUsername(username string) string {
	r := []rune(username)
	if len(r) <= 6 {
		return username
	}
	show := 3
	if len(r) > 12 {
		show = 4
	}
	hidden := len(r) - show*2
	if hidden < 1 {
		hidden = 1
	}
	return string(r[:show]) + strings.Repeat("*", hidden) + string(r[len(r)-show:])
}

func getSettingValue(cfg *config.Config, item settingItem, editing bool, dnsInput string) string {
	if cfg == nil {
		return StyleDim.Render("?")
	}
	switch item.key {
	case "lan":
		return choiceValue(cfg.Firewall.LANMode(), item.choices)
	case "protocol":
		idx := 0
		switch cfg.Connection.Protocol {
		case "wireguard":
			idx = 1
		case "stealth":
			idx = 2
		}
		return StyleValue.Render(protocolNames[idx])
	case "killswitch":
		return boolValue(cfg.Connection.KillSwitch)
	case "strict_killswitch":
		return boolValue(cfg.Connection.StrictKillSwitch)
	case "vpn_accelerator":
		return boolValue(cfg.Features.VPNAccelerator)
	case "moderate_nat":
		return boolValue(cfg.Features.ModerateNAT)
	case "port_forwarding":
		return boolValue(cfg.Features.PortForwarding)
	case "netshield":
		return choiceValue(cfg.Features.NetShield, item.choices)
	case "language":
		return StyleValue.Render(languageLabel(cfg.UI.Language))
	case "reconnect":
		return boolValue(cfg.Connection.Reconnect)
	case "auto_connect":
		return choiceValue(autoIndex(cfg.Connection), item.choices)
	case "dns":
		if editing {
			cursor := lipgloss.NewStyle().Foreground(ColorAccent).Render("|")
			return StyleValue.Render(dnsInput) + cursor
		}
		return StyleDim.Render(i18n.T("settings.dns_proton"))
	}
	return "?"
}

func boolValue(v bool) string {
	if v {
		return StyleSuccess.Render(i18n.T("settings.on"))
	}
	return StyleDim.Render(i18n.T("settings.off"))
}

func choiceValue(idx int, choices []string) string {
	if idx < 0 || idx >= len(choices) {
		return "?"
	}
	return StyleValue.Render(i18n.T(choices[idx]))
}
