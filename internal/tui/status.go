package tui

import (
	"fmt"
	"strings"
	"time"

	"pvpnex/internal/i18n"
	"pvpnex/internal/ipc"
	"pvpnex/internal/vpn"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

type tickMsg time.Time

var spinnerFrames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

type StatusModel struct {
	connectSent    chan struct{}
	width, height  int
	state          string
	serverName     string
	country        string
	entryCountry   string
	connectedAt    time.Time
	forwardedPort  uint16
	forwardedProto string
	info           vpn.ConnectionInfo
	stats          *vpn.PeerStats
	err            error
	spinnerIdx     int

	routeWarning         string
	killSwitchKnown      bool
	killSwitchConfigured bool
	killSwitchActive     bool
	killSwitchStrict     bool
	killSwitchErr        string
}

func NewStatusModel() StatusModel {
	return StatusModel{state: "disconnected"}
}

func (m *StatusModel) SetSize(w, h int) { m.width = w; m.height = h }

func (m *StatusModel) SetConnecting(name, country string) {
	m.state = "connecting"
	m.serverName = name
	m.country = country
	m.err = nil
}

func (m *StatusModel) SetConnected(info vpn.ConnectionInfo) {
	m.state = "connected"
	m.info = info
	m.serverName = info.ServerName
	m.country = info.ServerCountry
	m.entryCountry = info.EntryCountry
	m.connectedAt = info.ConnectedAt
	m.forwardedPort = info.ForwardedPort
	m.forwardedProto = info.ForwardedProto
	m.err = nil
}

func (m *StatusModel) SetReconnecting()   { m.state = "reconnecting" }
func (m *StatusModel) SetError(err error) { m.state = "error"; m.err = err }
func (m *StatusModel) SetDisconnected() {
	m.state = "disconnected"
	m.serverName, m.country, m.entryCountry = "", "", ""
	m.stats, m.err = nil, nil
	m.info = vpn.ConnectionInfo{}
	m.connectedAt = time.Time{}
	m.forwardedPort, m.forwardedProto = 0, ""
}

func (m *StatusModel) SetConnectedFromDaemon(data *ipc.StatusData) {
	m.setKillSwitchStatus(data)
	m.err = nil
	m.state = "connected"
	m.serverName = data.Server
	m.country = data.Country
	m.entryCountry = data.EntryCountry
	m.connectedAt = time.Now().Add(-time.Duration(data.Duration) * time.Second)
	m.forwardedPort = data.ForwardedPort
	m.forwardedProto = data.ForwardedProto
	m.info = vpn.ConnectionInfo{
		ServerName:     data.Server,
		ServerIP:       data.ServerIP,
		ServerCountry:  data.Country,
		EntryCountry:   data.EntryCountry,
		ConnectedAt:    m.connectedAt,
		State:          vpn.StateConnected,
		ForwardedPort:  data.ForwardedPort,
		ForwardedProto: data.ForwardedProto,
	}
	m.SetDaemonStats(data.RxBytes, data.TxBytes, data.Handshake)
}

func (m *StatusModel) setKillSwitchStatus(data *ipc.StatusData) {
	m.routeWarning = data.RouteWarning
	m.killSwitchKnown = true
	m.killSwitchConfigured = data.KillSwitchConfigured
	m.killSwitchActive = data.KillSwitchActive
	m.killSwitchStrict = data.KillSwitchStrict
	m.killSwitchErr = data.KillSwitchError
}

func truncateStatusError(s string, limit int) string {
	r := []rune(s)
	if len(r) <= limit {
		return s
	}
	if limit <= 1 {
		return string(r[:limit])
	}
	return string(r[:limit-1]) + "…"
}

func (m StatusModel) killSwitchSettingValue() string {
	if !m.killSwitchKnown {
		return "—"
	}
	v := i18n.T("settings.off")
	if m.killSwitchConfigured {
		v = i18n.T("settings.on")
		if m.killSwitchStrict {
			v += " (" + i18n.T("settings.strict_killswitch") + ")"
		}
	}
	return v
}

func (m StatusModel) killSwitchEffectiveValue() string {
	if !m.killSwitchKnown {
		return "—"
	}
	v := i18n.T("status.killswitch_inactive")
	if m.killSwitchActive {
		v = i18n.T("status.killswitch_active")
	}
	if m.killSwitchErr != "" {
		v += " (" + truncateStatusError(m.killSwitchErr, 60) + ")"
	}
	return v
}

func (m *StatusModel) SetFromDaemonStatus(data *ipc.StatusData) {
	state := strings.ToLower(data.State)
	if state == "connected" {
		m.SetConnectedFromDaemon(data)
		return
	}
	m.setKillSwitchStatus(data)
	switch state {
	case "connecting", "reconnecting", "disconnected", "disconnecting":
		m.SetDisconnected()
		m.state = state
		if state == "connecting" || state == "reconnecting" {
			m.serverName, m.country = data.Server, data.Country
		}
	case "error":
		m.SetDisconnected()
		reason := data.ConnectionError
		if reason == "" {
			reason = i18n.T("status.connection_lost")
		}
		m.SetError(fmt.Errorf("%s", reason))
	default:
		m.SetDisconnected()
		m.SetError(fmt.Errorf("%s", i18n.T("status.connection_lost")))
	}
}

func (m *StatusModel) SetDaemonStats(rx, tx, handshake int64) {
	m.stats = nil
	if rx == 0 && tx == 0 && handshake <= 0 {
		return
	}
	m.stats = &vpn.PeerStats{RxBytes: rx, TxBytes: tx}
	if handshake > 0 {
		m.stats.LastHandshake = time.Unix(handshake, 0)
	}
}

func TickCmd() tea.Cmd {
	return tea.Tick(2*time.Second, func(t time.Time) tea.Msg { return tickMsg(t) })
}

func SpinnerTickCmd() tea.Cmd {
	return tea.Tick(100*time.Millisecond, func(t time.Time) tea.Msg { return tickMsg(t) })
}

// UpdateDaemon handles updates when connected to daemon via IPC.
func (m StatusModel) UpdateDaemon(msg tea.Msg, dc *ipc.Client) (StatusModel, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		switch msg.String() {
		case "d", "esc", "escape":
			if m.state == "connected" && msg.String() != "d" {
				return m, nil
			}
			if m.state == "connected" || m.state == "reconnecting" || m.state == "connecting" {
				m.state = "disconnecting"
				return m, func() tea.Msg {
					if m.connectSent != nil {
						<-m.connectSent
					}
					if err := dc.Disconnect(); err != nil {
						return connectErrorMsg{Err: err}
					}
					return DisconnectedMsg{}
				}
			}
			if m.state == "error" || m.state == "disconnected" {
				return m, func() tea.Msg { return DisconnectedMsg{} }
			}

		}
	}
	return m, nil
}

func (m StatusModel) Update(msg tea.Msg, conn *vpn.Connection) (StatusModel, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		switch msg.String() {
		case "d":
			if (m.state == "connected" || m.state == "reconnecting") && conn != nil {
				m.state = "disconnecting"
				return m, func() tea.Msg {
					conn.Disconnect()
					return DisconnectedMsg{}
				}
			}
			// On error/disconnected, "d" goes back to servers
			if m.state == "error" || m.state == "disconnected" {
				return m, func() tea.Msg { return DisconnectedMsg{} }
			}
		case "esc", "escape":
			// Esc on error/disconnected also goes back
			if m.state == "error" || m.state == "disconnected" {
				return m, func() tea.Msg { return DisconnectedMsg{} }
			}
		case "r":
			if m.state == "connected" && conn != nil {
				if stats, err := conn.Stats(); err == nil {
					m.stats = stats
				}
			}
		}
	case tickMsg:
		if m.state == "connected" && conn != nil {
			if stats, err := conn.Stats(); err == nil {
				m.stats = stats
			}
			// Same reason as the daemon path above: the mapping arrives
			// after connect and can lapse, so re-read it every tick.
			info := conn.Info()
			m.forwardedPort = info.ForwardedPort
			m.forwardedProto = info.ForwardedProto
			return m, TickCmd()
		}
		if m.state == "connecting" || m.state == "reconnecting" {
			m.spinnerIdx = (m.spinnerIdx + 1) % len(spinnerFrames)
			return m, SpinnerTickCmd()
		}
	}
	return m, nil
}

func (m StatusModel) View() string {
	switch m.state {
	case "connecting":
		return m.viewConnecting()
	case "connected":
		return m.viewConnected()
	case "reconnecting":
		return m.viewReconnecting()
	case "error":
		return m.viewError()
	case "disconnecting":
		return m.viewDisconnecting()
	default:
		return m.viewDisconnected()
	}
}

func (m StatusModel) viewConnecting() string {
	flag := countryFlag(m.country)
	spinner := StyleWarning.Render(spinnerFrames[m.spinnerIdx])
	content := lipgloss.JoinVertical(lipgloss.Left,
		StyleTitle.Render(spinner+" "+i18n.T("status.connecting")),
		"",
		kvRow(i18n.T("status.server"), fmt.Sprintf("%s %s", flag, m.serverName)),
		"",
		StyleDim.Render(i18n.T("status.establishing")),
		StyleHelp.Render(i18n.T("status.cancel")),
	)
	box := StyleBox.Width(50).Render(content)
	return lipgloss.Place(m.width, m.height-1, lipgloss.Center, lipgloss.Center, box)
}

func (m StatusModel) viewConnected() string {
	flag := countryFlag(m.country)
	badge := StyleBadgeSuccess.Render(i18n.T("status.connected"))
	title := lipgloss.JoinHorizontal(lipgloss.Center, badge, "  ", m.serverName)
	duration := time.Since(m.connectedAt).Round(time.Second)

	rows := []string{
		title, "",
		kvRow(i18n.T("status.server"), fmt.Sprintf("%s %s", flag, m.serverName)),
		kvRow(i18n.T("status.country"), fmt.Sprintf("%s %s", flag, m.country)),
		kvRow(i18n.T("status.server_ip"), m.info.ServerIP),
		kvRow(i18n.T("status.duration"), formatDuration(duration)),
		kvRow(i18n.T("status.killswitch_setting"), m.killSwitchSettingValue()),
		kvRow(i18n.T("status.killswitch_effective"), m.killSwitchEffectiveValue()),
	}

	if m.routeWarning != "" {
		rows = append(rows, StyleError.Render(m.routeWarning))
	}
	if m.entryCountry != "" {
		rows = append(rows,
			kvRow(i18n.T("status.route"), fmt.Sprintf("%s %s -> %s %s",
				countryFlag(m.entryCountry), m.entryCountry,
				countryFlag(m.country), m.country)))
	}

	if m.forwardedPort > 0 {
		value := fmt.Sprintf("%d", m.forwardedPort)
		if m.forwardedProto != "" {
			value += " (" + m.forwardedProto + ")"
		}
		rows = append(rows, kvRow(i18n.T("status.port_forward"), value))
	}

	if m.stats != nil {
		handshake := "—"
		if !m.stats.LastHandshake.IsZero() {
			handshake = m.stats.LastHandshake.Format("15:04:05")
		}
		rows = append(rows, "",
			StyleDim.Render(i18n.T("status.traffic")),
			kvRow(i18n.T("status.upload"), formatBytes(m.stats.TxBytes)),
			kvRow(i18n.T("status.download"), formatBytes(m.stats.RxBytes)),
			kvRow(i18n.T("status.handshake"), handshake),
		)
	}

	rows = append(rows, "", StyleHelp.Render(i18n.T("status.help_connected")))

	content := lipgloss.JoinVertical(lipgloss.Left, rows...)
	box := StyleActiveBox.Width(50).Render(content)
	return lipgloss.Place(m.width, m.height-1, lipgloss.Center, lipgloss.Center, box)
}

func (m StatusModel) viewError() string {
	reason := i18n.T("status.connection_lost")
	if m.err != nil {
		reason = m.err.Error()
	}
	content := lipgloss.JoinVertical(lipgloss.Left,
		StyleError.Render(i18n.T("status.failed")), "",
		StyleNormal.Render(reason), "",
		kvRow(i18n.T("status.killswitch_setting"), m.killSwitchSettingValue()),
		kvRow(i18n.T("status.killswitch_effective"), m.killSwitchEffectiveValue()),
		StyleHelp.Render(i18n.T("status.help_error")),
	)
	box := StyleBox.Width(60).Render(content)
	return lipgloss.Place(m.width, m.height-1, lipgloss.Center, lipgloss.Center, box)
}

func (m StatusModel) viewReconnecting() string {
	flag := countryFlag(m.country)
	spinner := StyleWarning.Render(spinnerFrames[m.spinnerIdx])
	content := lipgloss.JoinVertical(lipgloss.Left,
		StyleWarning.Render(spinner+" "+i18n.T("status.reconnecting")),
		"",
		kvRow(i18n.T("status.server"), fmt.Sprintf("%s %s", flag, m.serverName)),
		"",
		StyleDim.Render(i18n.T("status.connection_lost")),
		"",
		StyleHelp.Render(i18n.T("status.help_reconnecting")),
	)
	box := StyleBox.Width(50).Render(content)
	return lipgloss.Place(m.width, m.height-1, lipgloss.Center, lipgloss.Center, box)
}

func (m StatusModel) viewDisconnecting() string {
	content := lipgloss.JoinVertical(lipgloss.Left,
		StyleTitle.Render(i18n.T("status.disconnecting")), "",
		StyleDim.Render(i18n.T("status.tearing_down")),
	)
	box := StyleBox.Width(50).Render(content)
	return lipgloss.Place(m.width, m.height-1, lipgloss.Center, lipgloss.Center, box)
}

func (m StatusModel) viewDisconnected() string {
	notice := ""
	if m.err != nil {
		notice = StyleError.Render(m.err.Error())
	}
	content := lipgloss.JoinVertical(lipgloss.Left,
		StyleTitle.Render(i18n.T("status.not_connected")), notice,
		kvRow(i18n.T("status.killswitch_setting"), m.killSwitchSettingValue()),
		kvRow(i18n.T("status.killswitch_effective"), m.killSwitchEffectiveValue()), "",
		StyleDim.Render(i18n.T("status.select_server")), "",
		StyleHelp.Render(i18n.T("status.help_disconnected")),
	)
	box := StyleBox.Width(50).Render(content)
	return lipgloss.Place(m.width, m.height-1, lipgloss.Center, lipgloss.Center, box)
}

// statusLabelKeys are every label kvRow is given, so the label column can
// be as wide as the longest one in the current language. A fixed width
// wrapped German's "Portweiterleitung" onto a second line.
var statusLabelKeys = []string{
	"status.server", "status.country", "status.server_ip", "status.duration",
	"status.route", "status.port_forward", "status.upload", "status.download",
	"status.handshake", "status.killswitch_setting", "status.killswitch_effective",
}

func kvRow(label, value string) string {
	width := StyleLabel.GetWidth()
	for _, k := range statusLabelKeys {
		if w := lipgloss.Width(i18n.T(k)) + 1; w > width {
			width = w
		}
	}
	return StyleLabel.Width(width).Render(label) + StyleValue.Render("  "+value)
}

func formatDuration(d time.Duration) string {
	h := int(d.Hours())
	m := int(d.Minutes()) % 60
	s := int(d.Seconds()) % 60
	if h > 0 {
		return fmt.Sprintf("%dh %dm %ds", h, m, s)
	}
	if m > 0 {
		return fmt.Sprintf("%dm %ds", m, s)
	}
	return fmt.Sprintf("%ds", s)
}

func formatBytes(b int64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(b)/float64(1<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(b)/float64(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(b)/float64(1<<10))
	default:
		return fmt.Sprintf("%d B", b)
	}
}
