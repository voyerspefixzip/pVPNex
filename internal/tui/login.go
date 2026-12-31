package tui

import (
	"context"
	"fmt"
	"time"

	"pvpnex/internal/api"
	"pvpnex/internal/i18n"
	"pvpnex/internal/ipc"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

type loginStep int

const (
	stepUsername loginStep = iota
	stepPassword
	step2FA
	stepLogging
)

type LoginModel struct {
	ksConfirm, ksBusy, ksTarget bool
	cleanupPending              bool
	waiting                     string
	ksLabel, ksWarning          string
	width, height               int
	step                        loginStep
	username                    textinput.Model
	password                    textinput.Model
	twofa                       textinput.Model
	err                         error
	status                      string
}

type loginFirewallMsg struct {
	status  *ipc.StatusData
	err     error
	confirm bool
}

type loginDoneMsg struct {
	VPNInfo *api.VPNInfoResponse
}
type loginErrMsg struct{ err error }
type login2FAMsg struct{}

func NewLoginModel() LoginModel {
	username := textinput.New()
	username.Placeholder = "user@example.invalid"
	username.CharLimit = 128
	username.Width = 40
	username.Focus()

	password := textinput.New()
	password.Placeholder = i18n.T("login.password_placeholder")
	password.EchoMode = textinput.EchoPassword
	password.EchoCharacter = '*'
	password.CharLimit = 256
	password.Width = 40

	twofa := textinput.New()
	twofa.Placeholder = i18n.T("login.2fa_placeholder")
	// Only a six-digit one-time code is accepted; mask it like a password
	// so no sensitive input is echoed on screen. Long-term TOTP secrets
	// belong in a separate authenticator app.
	twofa.EchoMode = textinput.EchoPassword
	twofa.EchoCharacter = '*'
	twofa.CharLimit = 6
	twofa.Width = 40

	return LoginModel{
		step:     stepUsername,
		username: username,
		password: password,
		twofa:    twofa,
	}
}

func (m LoginModel) Init() tea.Cmd {
	return textinput.Blink
}

func (m LoginModel) InputFocused() bool {
	return m.step != stepLogging
}

func (m *LoginModel) SetSize(w, h int) {
	m.width = w
	m.height = h
}

// SetError displays a non-field-specific error on the login screen, used
// when the daemon is unavailable or a logout only partially succeeded.
func (m *LoginModel) SetError(err error) {
	m.err = err
	m.status = ""
}

// Keep status polling independent of credentials and action errors.
func (m *LoginModel) syncFirewall(s *ipc.StatusData) {
	m.cleanupPending = s.SessionNotice == "cleanup_failed"
	m.ksWarning = s.KillSwitchError
	m.ksTarget = !s.KillSwitchConfigured && !s.KillSwitchActive && m.ksWarning == ""
	switch {
	case m.ksWarning != "" || s.KillSwitchConfigured != s.KillSwitchActive:
		m.ksLabel = StyleWarning.Render(i18n.T("login.ks_check"))
	case s.KillSwitchActive:
		m.ksLabel = StyleSuccess.Render(i18n.T("login.ks_disable"))
		if s.SessionNotice == "revoked" || m.cleanupPending {
			m.ksWarning = i18n.T("login.ks_retained")
		}
	default:
		m.ksLabel = StyleError.Render(i18n.T("login.ks_enable"))
	}
}

// UpdateDaemon handles login via daemon IPC.
func (m LoginModel) UpdateDaemon(msg tea.Msg, dc *ipc.Client) (LoginModel, tea.Cmd) {
	if res, ok := msg.(loginFirewallMsg); ok {
		m.ksBusy = false
		m.err = res.err
		if res.status != nil {
			m.ksConfirm = res.confirm
			m.syncFirewall(res.status)
		}
		return m, nil
	}
	if key, ok := msg.(tea.KeyMsg); ok && dc != nil && m.step != stepLogging {
		if m.ksBusy {
			return m, nil
		}
		if m.ksConfirm {
			m.ksConfirm = false
			if key.String() != "y" || key.Paste {
				return m, nil
			}
			target := m.ksTarget
			m.ksBusy = true
			return m, func() tea.Msg {
				update := ipc.SettingsUpdate{Scope: "killswitch"}
				update.Values.Connection.KillSwitch = target
				err := dc.UpdateSettings(update)
				status, statusErr := dc.Status()
				if err == nil {
					err = statusErr
				}
				if err == nil && (status.KillSwitchConfigured != target || status.KillSwitchActive != target) {
					err = fmt.Errorf("%s", i18n.T("login.ks_mismatch"))
				}
				return loginFirewallMsg{status, err, false}
			}
		}
		if key.String() == "ctrl+k" {
			m.ksBusy = true
			return m, func() tea.Msg { s, e := dc.Status(); return loginFirewallMsg{s, e, true} }
		}
	}
	if m.waiting != "" {
		return m, nil
	}
	var cmd tea.Cmd

	switch msg := msg.(type) {
	case tea.KeyMsg:
		switch msg.String() {
		case "enter":
			return m.handleEnterDaemon(dc)
		case "tab", "shift+tab":
			return m.handleTab()
		case "esc":
			m.err = nil
		}

	case loginDoneMsg:
		return m, func() tea.Msg { return LoginSuccessMsg(msg) }
	case loginErrMsg:
		m.err = msg.err
		m.status = ""
		if m.step == stepLogging {
			m.step = stepUsername
			m.username.Focus()
		}
		return m, nil
	case login2FAMsg:
		m.step = step2FA
		m.status = ""
		m.twofa.Focus()
		return m, textinput.Blink
	}

	switch m.step {
	case stepUsername:
		m.username, cmd = m.username.Update(msg)
	case stepPassword:
		m.password, cmd = m.password.Update(msg)
	case step2FA:
		m.twofa, cmd = m.twofa.Update(msg)
	}

	return m, cmd
}

func (m LoginModel) handleEnterDaemon(dc *ipc.Client) (LoginModel, tea.Cmd) {
	switch m.step {
	case stepUsername:
		if m.username.Value() == "" {
			return m, nil
		}
		m.step = stepPassword
		m.username.Blur()
		m.password.Focus()
		return m, textinput.Blink
	case stepPassword:
		if m.password.Value() == "" {
			return m, nil
		}
		m.step = stepLogging
		m.password.Blur()
		m.status = i18n.T("login.authenticating")
		m.err = nil
		cmd := m.doLoginDaemon(dc, "")
		m.password.Reset()
		return m, cmd
	case step2FA:
		if m.twofa.Value() == "" {
			return m, nil
		}
		m.step = stepLogging
		m.twofa.Blur()
		m.status = i18n.T("login.verifying_2fa")
		cmd := m.doLoginDaemon(dc, m.twofa.Value())
		m.twofa.Reset()
		return m, cmd
	}
	return m, nil
}

func (m LoginModel) doLoginDaemon(dc *ipc.Client, twoFA string) tea.Cmd {
	username := m.username.Value()
	password := m.password.Value()
	code := twoFA
	if code != "" && !api.Valid2FACode(code) {
		return func() tea.Msg {
			return loginErrMsg{err: fmt.Errorf("%s: %s", i18n.T("login.error_2fa"), i18n.T("login.error_2fa_format"))}
		}
	}
	return func() tea.Msg {
		if dc == nil {
			return loginErrMsg{err: fmt.Errorf("daemon unavailable (is pvpnexd running?)")}
		}
		err := dc.Login(username, password, code)
		if err != nil {
			if err.Error() == "2fa_required" {
				return login2FAMsg{}
			}
			return loginErrMsg{err: err}
		}
		// Login succeeded — daemon is now authenticated
		// Return a minimal VPNInfo (daemon manages the real one)
		return loginDoneMsg{}
	}
}

func (m LoginModel) Update(msg tea.Msg, client *api.Client, store *api.SessionStore) (LoginModel, tea.Cmd) {
	if m.waiting != "" {
		return m, nil
	}
	var cmd tea.Cmd

	switch msg := msg.(type) {
	case tea.KeyMsg:
		switch msg.String() {
		case "enter":
			return m.handleEnter(client, store)
		case "tab", "shift+tab":
			return m.handleTab()
		case "esc":
			m.err = nil
		}

	case loginDoneMsg:
		return m, func() tea.Msg { return LoginSuccessMsg(msg) }

	case login2FAMsg:
		m.step = step2FA
		m.status = ""
		m.twofa.Focus()
		return m, textinput.Blink

	case loginErrMsg:
		m.err = msg.err
		m.status = ""
		if m.step == stepLogging {
			m.step = stepUsername
			m.username.Focus()
		}
		return m, nil
	}

	switch m.step {
	case stepUsername:
		m.username, cmd = m.username.Update(msg)
	case stepPassword:
		m.password, cmd = m.password.Update(msg)
	case step2FA:
		m.twofa, cmd = m.twofa.Update(msg)
	}

	return m, cmd
}

func (m LoginModel) handleEnter(client *api.Client, store *api.SessionStore) (LoginModel, tea.Cmd) {
	switch m.step {
	case stepUsername:
		if m.username.Value() == "" {
			return m, nil
		}
		m.step = stepPassword
		m.username.Blur()
		m.password.Focus()
		return m, textinput.Blink
	case stepPassword:
		if m.password.Value() == "" {
			return m, nil
		}
		m.step = stepLogging
		m.password.Blur()
		m.status = i18n.T("login.authenticating")
		m.err = nil
		return m, m.doLogin(client, store)
	case step2FA:
		if m.twofa.Value() == "" {
			return m, nil
		}
		m.step = stepLogging
		m.twofa.Blur()
		m.status = i18n.T("login.verifying_2fa")
		return m, m.do2FA(client, store)
	}
	return m, nil
}

func (m LoginModel) handleTab() (LoginModel, tea.Cmd) {
	switch m.step {
	case stepUsername:
		m.step = stepPassword
		m.username.Blur()
		m.password.Focus()
		return m, textinput.Blink
	case stepPassword:
		m.step = stepUsername
		m.password.Blur()
		m.username.Focus()
		return m, textinput.Blink
	}
	return m, nil
}

func (m LoginModel) doLogin(client *api.Client, store *api.SessionStore) tea.Cmd {
	username := m.username.Value()
	password := m.password.Value()
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		auth, err := client.Login(ctx, username, password)
		if err != nil {
			return loginErrMsg{err: fmt.Errorf("%s: %w", i18n.T("login.error_login"), err)}
		}
		if api.Needs2FA(auth) {
			return login2FAMsg{}
		}
		session := client.GetSession()
		if err := store.Save(&session); err != nil {
			return loginErrMsg{err: err}
		}
		info, err := client.GetVPNInfo(ctx)
		if err != nil {
			return loginErrMsg{err: err}
		}
		return loginDoneMsg{VPNInfo: info}
	}
}

func (m LoginModel) do2FA(client *api.Client, store *api.SessionStore) tea.Cmd {
	input := m.twofa.Value()
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		if !api.Valid2FACode(input) {
			return loginErrMsg{err: fmt.Errorf("%s: %s", i18n.T("login.error_2fa"), i18n.T("login.error_2fa_format"))}
		}
		code := input
		if err := client.Submit2FA(ctx, code); err != nil {
			return loginErrMsg{err: fmt.Errorf("%s: %w", i18n.T("login.error_2fa"), err)}
		}
		session := client.GetSession()
		if err := store.Save(&session); err != nil {
			return loginErrMsg{err: err}
		}
		info, err := client.GetVPNInfo(ctx)
		if err != nil {
			return loginErrMsg{err: err}
		}
		return loginDoneMsg{VPNInfo: info}
	}
}

func (m LoginModel) View() string {
	if m.ksConfirm || m.ksBusy {
		label := "settings.confirm.busy"
		if m.ksConfirm {
			label = "login.warn_on"
			if !m.ksTarget {
				label = "login.warn_off"
			}
		}
		return lipgloss.Place(m.width, m.height, lipgloss.Center, lipgloss.Center, StyleBox.Width(50).Render(StyleWarning.Render(i18n.T(label))))
	}
	if m.waiting != "" {
		text := i18n.T("login.session_pending")
		if m.waiting == "session_offline" {
			text = i18n.T("login.session_offline")
		}
		text += "\n" + m.ksLabel
		if m.ksWarning != "" {
			text += "\n" + StyleWarning.Render(m.ksWarning)
		}
		if m.err != nil {
			text += "\n" + m.err.Error()
		}
		return lipgloss.Place(m.width, m.height, lipgloss.Center, lipgloss.Center, StyleBox.Width(52).Render(text))
	}
	title := lipgloss.NewStyle().Bold(true).Foreground(ColorPrimary).Render("pVPNex - Proton VPN")
	subtitle := StyleDim.Render(i18n.T("login.subtitle"))

	var fields string
	if m.step == step2FA {
		fields = lipgloss.JoinVertical(lipgloss.Left,
			StyleLabel.Render(i18n.T("login.2fa")),
			m.twofa.View(),
		)
	} else {
		fields = lipgloss.JoinVertical(lipgloss.Left,
			StyleLabel.Render(i18n.T("login.email")),
			m.username.View(),
			"",
			StyleLabel.Render(i18n.T("login.password")),
			m.password.View(),
		)
	}

	var statusLine string
	if m.err != nil {
		statusLine = StyleError.Render(m.err.Error())
	} else if m.status != "" {
		statusLine = StyleWarning.Render(m.status)
	}

	if m.cleanupPending {
		statusLine += "\n" + StyleError.Render(i18n.T("login.cleanup_failed"))
	}
	if m.ksWarning != "" {
		statusLine += "\n" + StyleWarning.Render(m.ksWarning)
	}
	help := StyleHelp.Render(i18n.T("login.help"))

	content := lipgloss.JoinVertical(lipgloss.Left,
		title, subtitle, "", fields, "", statusLine, "", help, m.ksLabel,
	)

	box := StyleBox.Width(56).Render(content)
	return lipgloss.Place(m.width, m.height, lipgloss.Center, lipgloss.Center, box)
}
