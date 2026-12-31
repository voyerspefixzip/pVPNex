package tui

import (
	"cmp"
	"fmt"
	"math"
	"slices"
	"strings"

	"pvpnex/internal/api"
	"pvpnex/internal/config"
	"pvpnex/internal/i18n"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"golang.org/x/text/collate"
	"golang.org/x/text/language"
)

const (
	sidebarWidth = 24
	serverJump   = 20
)

const (
	cardInnerW = 16
	cardInnerH = 2
	cardOuterW = cardInnerW + 2
	cardOuterH = cardInnerH + 2
	cardGap    = 0
)

type serverViewMode int

const (
	modeGrid serverViewMode = iota
	modeServers
)

type serverSort uint8

const (
	sortLoad serverSort = iota
	sortName
	sortBest
)

type ServersModel struct {
	sortBy        serverSort
	descending    bool
	baseGrid      []gridEntry
	baseList      []api.LogicalServer
	filterErr     error
	favoriteErr   error
	favorites     []string
	favoritesOnly bool
	browseCountry string
	browseIndex   int
	browseName    string
	switchTarget  *api.LogicalServer
	width, height int

	vpnInfo    *api.VPNInfoResponse
	allServers []api.LogicalServer

	mode serverViewMode

	// Grid (country cards)
	grid        []gridEntry
	gridCursor  int
	gridCols    int
	gridScrollY int

	// Server list (drill-down into country, or search results)
	filtered    []api.LogicalServer
	listCountry string // country we drilled into (empty if search results)
	serverIdx   int
	listScrollY int

	search    textinput.Model
	searching bool

	filterTor        bool
	filterStreaming  bool
	filterSecureCore bool
	requireP2P       bool
	filterP2P        bool

	lastCountry     string
	vpnState        string // "disconnected", "connecting", "connected"
	connectedServer string // name of currently connected server

	loading bool
	err     error
}

type gridEntry struct {
	minLoad int
	country string
	server  api.LogicalServer
	count   int
}

func NewServersModel(vpnInfo *api.VPNInfoResponse) ServersModel {
	search := textinput.New()
	search.Placeholder = i18n.T("servers.search_placeholder")
	search.CharLimit = 64
	search.Width = sidebarWidth - 8

	return ServersModel{
		vpnInfo:  vpnInfo,
		loading:  true,
		search:   search,
		vpnState: "disconnected",
	}
}

// InputFocused reports whether the server search box has focus. While it
// does, the global 1/2/3/4 tab shortcuts in app.go must not consume key
// presses, or a digit typed into a server name (DE#3, US-NY#12) switches
// tab instead. Same bug as issue #3, same fix.
func (m ServersModel) InputFocused() bool { return m.searching || m.switchTarget != nil }

func (m *ServersModel) SetSize(w, h int) {
	m.width = w
	m.height = h
	m.gridCols = m.calcCols()
}

func (m *ServersModel) SetServers(servers []api.LogicalServer) {
	m.switchTarget = nil
	m.err = nil
	var selected string
	if m.mode == modeServers && m.serverIdx < len(m.filtered) {
		selected = m.filtered[m.serverIdx].Name
	}
	m.allServers = servers
	m.loading = false
	m.rebuildGrid()
	m.refilterList()
	if m.searching && m.mode == modeGrid {
		m.applySearch()
	}
	if selected != "" {
		m.selectName(selected, 0)
	}
}

func (m *ServersModel) SetError(err error) { m.err = err; m.loading = false }

func (m *ServersModel) SetVPNState(state string) {
	if state != m.vpnState {
		m.switchTarget = nil
	}
	m.vpnState = state
}
func (m *ServersModel) SetConnectedServer(name string) {
	if name != m.connectedServer {
		m.switchTarget = nil
	}
	m.connectedServer = name
}

func (m *ServersModel) LoadFilters(cfg *config.Config) {
	if cfg == nil {
		return
	}
	m.filterTor = cfg.Server.FilterTor
	m.filterStreaming = cfg.Server.FilterStreaming
	m.filterSecureCore = cfg.Server.FilterSecureCore
	m.requireP2P = cfg.Features.PortForwarding
	m.filterP2P = cfg.Server.FilterP2P
	m.lastCountry = cfg.Server.LastCountry
	m.favorites = cfg.Server.Favorites
}

func (m *ServersModel) SaveFilters(cfg *config.Config) {
	if cfg == nil {
		return
	}
	cfg.Server.FilterTor = m.filterTor
	cfg.Server.FilterStreaming = m.filterStreaming
	cfg.Server.FilterSecureCore = m.filterSecureCore
	cfg.Server.FilterP2P = m.filterP2P
}

func (m *ServersModel) buildFilter() api.ServerFilter {
	return api.ServerFilter{
		OnlineOnly: true,
		Tor:        m.filterTor,
		Streaming:  m.filterStreaming,
		SecureCore: m.filterSecureCore,
		P2P:        m.filterP2P || m.requireP2P,
	}
}

func (m *ServersModel) userTier() int {
	if m.vpnInfo != nil {
		return m.vpnInfo.VPN.MaxTier
	}
	return 0
}

func (m *ServersModel) rebuildGrid() {
	filter := m.buildFilter()
	accessible := api.FilterServers(m.allServers, filter, m.userTier())

	// FilterServers is already in Best order. Keep the first server in
	// each country as its quick-connect target, independent of display order.
	index := make(map[string]int)
	m.baseGrid = nil
	for _, s := range accessible {
		i, ok := index[s.ExitCountry]
		if !ok {
			i = len(m.baseGrid)
			index[s.ExitCountry] = i
			m.baseGrid = append(m.baseGrid, gridEntry{country: s.ExitCountry, server: s, minLoad: s.Load})
		}
		entry := &m.baseGrid[i]
		entry.count++
		entry.minLoad = min(entry.minLoad, s.Load)
	}

	m.grid = slices.Clone(m.baseGrid)
	m.sortGrid()
	if m.gridCursor >= len(m.grid) {
		m.gridCursor = 0
	}
	m.gridCols = m.calcCols()
}

// Best always follows the provider score, with load breaking ties.
// Reversing the display never changes the target of q or Q.
func compareBest(a, b *api.LogicalServer) int {
	return cmp.Or(cmp.Compare(a.Score, b.Score), cmp.Compare(a.Load, b.Load))
}

func (m *ServersModel) displayOrder(order int) int {
	if m.descending {
		return -order
	}
	return order
}

func (m *ServersModel) sortGrid() {
	// Keep collation local to this sort. Language changes take effect
	// without sharing the collator's scratch space across models.
	order := collate.New(language.Make(i18n.Current()), collate.IgnoreCase)
	names := make(map[string]string, len(m.grid))
	for _, entry := range m.grid {
		names[entry.country] = countryName(entry.country)
	}
	slices.SortStableFunc(m.grid, func(a, b gridEntry) int {
		if m.sortBy == sortBest {
			return compareBest(&a.server, &b.server)
		}
		if m.sortBy == sortLoad && a.minLoad != b.minLoad {
			return m.displayOrder(cmp.Compare(a.minLoad, b.minLoad))
		}
		return m.displayOrder(cmp.Or(order.CompareString(names[a.country], names[b.country]), strings.Compare(a.country, b.country)))
	})
}

func (m *ServersModel) sortList() {
	slices.SortStableFunc(m.filtered, func(a, b api.LogicalServer) int {
		if m.sortBy == sortBest {
			return compareBest(&a, &b)
		}
		if m.sortBy == sortLoad && a.Load != b.Load {
			return m.displayOrder(cmp.Compare(a.Load, b.Load))
		}
		return m.displayOrder(strings.Compare(strings.ToUpper(a.Name), strings.ToUpper(b.Name)))
	})
}

func (m *ServersModel) selectName(name string, fallback int) {
	idx := slices.IndexFunc(m.filtered, func(s api.LogicalServer) bool { return s.Name == name })
	if idx < 0 {
		idx = fallback
	}
	m.moveServer(idx - m.serverIdx)
}

func (m *ServersModel) changeSort(reverse bool) {
	if reverse {
		if m.sortBy == sortBest {
			return
		}
		m.descending = !m.descending
	} else {
		m.sortBy = (m.sortBy + 1) % (sortBest + 1)
	}
	// Keep the highlighted country and server visible after reordering.
	if m.gridCursor < len(m.grid) {
		country := m.grid[m.gridCursor].country
		m.grid = slices.Clone(m.grid)
		m.sortGrid()
		m.gridCursor = slices.IndexFunc(m.grid, func(g gridEntry) bool { return g.country == country })
		m.ensureVisible()
	}
	if m.mode == modeServers && m.serverIdx < len(m.filtered) {
		name := m.filtered[m.serverIdx].Name
		m.filtered = slices.Clone(m.filtered)
		m.sortList()
		m.selectName(name, m.serverIdx)
	}
}

func (m *ServersModel) calcCols() int {
	gridW := m.width - sidebarWidth - 2 // sidebar border and left grid padding
	if gridW < cardOuterW {
		return 1
	}
	cols := gridW / (cardOuterW + cardGap)
	if cols < 1 {
		cols = 1
	}
	return cols
}

func (m *ServersModel) visibleRows() int {
	h := m.height - 2 // just the info line
	rows := h / (cardOuterH + cardGap)
	if rows < 1 {
		rows = 1
	}
	return rows
}

func (m *ServersModel) visibleListRows() int {
	h := m.height - 4
	if h < 3 {
		h = 3
	}
	return h
}

func (m *ServersModel) favorite(name string) bool {
	return (config.ServerConfig{Favorites: m.favorites}).IsFavorite(name)
}

func (m *ServersModel) showFavorites(only bool) {
	if only == m.favoritesOnly {
		return
	}
	m.switchTarget = nil
	m.favoritesOnly = only
	m.search.SetValue("")
	m.searching = false
	if only {
		m.browseCountry, m.browseIndex, m.browseName = "", 0, ""
		if m.mode == modeServers {
			m.browseCountry, m.browseIndex = m.listCountry, m.serverIdx
			if m.serverIdx < len(m.filtered) {
				m.browseName = m.filtered[m.serverIdx].Name
			}
		}
		m.listCountry = ""
		m.mode = modeServers
		m.refilterList()
	} else {
		m.mode = modeGrid
		m.rebuildGrid()
		if m.browseCountry != "" {
			m.mode = modeServers
			m.filterByCountry(m.browseCountry)
			m.selectName(m.browseName, m.browseIndex)
		}
	}
}

func (m ServersModel) requestConnection(server api.LogicalServer) (ServersModel, tea.Cmd) {
	if m.vpnState == "connected" {
		if strings.EqualFold(m.connectedServer, server.Name) {
			return m, nil
		}
		m.switchTarget = &server
		return m, nil
	}
	m.lastCountry = server.ExitCountry
	return m, func() tea.Msg { return ConnectRequestMsg{Server: &server} }
}

func (m *ServersModel) quickConnectServer() *api.LogicalServer {
	filter := m.buildFilter()
	if m.vpnState == "connected" {
		filter.ExcludeName = m.connectedServer
	}
	if m.favoritesOnly {
		return api.FindFastestServer(m.filtered, filter, m.userTier())
	}
	filter.Country = m.lastCountry
	return api.FindQuickServer(m.allServers, filter, m.userTier())
}

func (m *ServersModel) filterByCountry(country string) {
	f := m.buildFilter()
	f.Country = country
	m.baseList = api.FilterServers(m.allServers, f, m.userTier())
	m.listCountry = country
	m.searchList(strings.ToLower(m.search.Value()))
}

func (m *ServersModel) refilterList() {
	if m.favoritesOnly {
		m.baseList = nil
		names := make(map[string]bool, len(m.favorites))
		for _, name := range m.favorites {
			names[strings.ToUpper(name)] = true
		}
		for _, s := range api.FilterServers(m.allServers, m.buildFilter(), m.userTier()) {
			if names[strings.ToUpper(s.Name)] {
				m.baseList = append(m.baseList, s)
			}
		}
		m.applySearch()
		return
	}
	if m.listCountry != "" {
		m.filterByCountry(m.listCountry)
	}
}

// --- Update ---

func (m ServersModel) Update(msg tea.Msg, cfg *config.Config) (ServersModel, tea.Cmd) {
	var cmd tea.Cmd

	if m.switchTarget != nil {
		if key, ok := msg.(tea.KeyMsg); ok {
			target := m.switchTarget
			m.switchTarget = nil
			if key.String() == "y" && !key.Paste && m.vpnState == "connected" {
				m.lastCountry = target.ExitCountry
				return m, func() tea.Msg { return ConnectRequestMsg{Server: target} }
			}
		}
		return m, nil
	}
	if m.searching {
		switch msg := msg.(type) {
		case tea.KeyMsg:
			switch msg.String() {
			case "esc":
				m.searching = false
				m.search.Blur()
				m.search.SetValue("")
				if m.mode == modeServers && (m.listCountry != "" || m.favoritesOnly) {
					m.refilterList()
				} else {
					m.rebuildGrid()
				}
				return m, nil
			case "enter":
				m.searching = false
				m.search.Blur()
				// In grid mode with search results, select the first match
				if m.mode == modeGrid && len(m.grid) > 0 {
					m.gridCursor = 0
				}
				return m, nil
			}
		}
		m.search, cmd = m.search.Update(msg)
		m.applySearch()
		return m, cmd
	}

	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.gridCols = m.calcCols()
	case tea.KeyMsg:
		if !msg.Paste {
			switch msg.String() {
			case "n", "N":
				m.changeSort(false)
				return m, nil
			case "r", "R":
				m.changeSort(true)
				return m, nil
			}
		}
		if m.mode == modeServers {
			return m.updateServerList(msg, cfg)
		}
		return m.updateGrid(msg, cfg)
	}

	return m, nil
}

func (m ServersModel) updateGrid(msg tea.KeyMsg, cfg *config.Config) (ServersModel, tea.Cmd) {
	switch msg.String() {
	case "/":
		m.searching = true
		m.search.SetValue("")
		m.search.Focus()
		return m, textinput.Blink
	case "t":
		m.filterTor = !m.filterTor
		m.rebuildGrid()
		m.saveAndPersist(cfg)
	case "s":
		m.filterStreaming = !m.filterStreaming
		m.rebuildGrid()
		m.saveAndPersist(cfg)
	case "c":
		m.filterSecureCore = !m.filterSecureCore
		m.rebuildGrid()
		m.saveAndPersist(cfg)
	case "p":
		if m.requireP2P {
			return m, nil
		}
		m.filterP2P = !m.filterP2P
		m.rebuildGrid()
		m.saveAndPersist(cfg)
	case "up", "k":
		if m.gridCursor >= m.gridCols {
			m.gridCursor -= m.gridCols
		}
		m.ensureVisible()
	case "down", "j":
		if m.gridCursor+m.gridCols < len(m.grid) {
			m.gridCursor += m.gridCols
		} else if m.gridCursor < len(m.grid)-1 {
			m.gridCursor = len(m.grid) - 1
		}
		m.ensureVisible()
	case "left", "h":
		if m.gridCursor > 0 {
			m.gridCursor--
			m.ensureVisible()
		}
	case "right", "l":
		if m.gridCursor < len(m.grid)-1 {
			m.gridCursor++
			m.ensureVisible()
		}
	case "enter":
		if len(m.grid) > 0 && m.gridCursor < len(m.grid) {
			country := m.grid[m.gridCursor].country
			m.search.SetValue("")
			m.filterByCountry(country)
			m.mode = modeServers
		}
	case "q":
		if len(m.grid) > 0 && m.gridCursor < len(m.grid) {
			entry := m.grid[m.gridCursor]
			if m.vpnState == "connected" && entry.server.Name == m.connectedServer {
				filter := m.buildFilter()
				filter.Country, filter.ExcludeName = entry.country, m.connectedServer
				if server := api.FindFastestServer(m.allServers, filter, m.userTier()); server != nil {
					return m.requestConnection(*server)
				}
				return m, nil
			}
			return m.requestConnection(entry.server)
		}
	case "Q":
		server := m.quickConnectServer()
		if server != nil {
			return m.requestConnection(*server)
		}
	}
	return m, nil
}

func (m ServersModel) updateServerList(msg tea.KeyMsg, cfg *config.Config) (ServersModel, tea.Cmd) {
	switch msg.String() {
	case "esc", "backspace":
		if m.favoritesOnly {
			return m, nil
		}
		m.mode = modeGrid
		m.search.SetValue("")
		m.applySearch()
		for i, entry := range m.grid {
			if entry.country == m.listCountry {
				m.gridCursor = i
				m.ensureVisible()
				break
			}
		}
		m.listCountry = ""
		return m, nil
	case "/":
		m.searching = true
		m.search.SetValue("")
		m.search.Focus()
		return m, textinput.Blink
	case "t":
		m.filterTor = !m.filterTor
		m.refilterList()
		m.rebuildGrid() // keep grid in sync
		m.saveAndPersist(cfg)
	case "s":
		m.filterStreaming = !m.filterStreaming
		m.refilterList()
		m.rebuildGrid()
		m.saveAndPersist(cfg)
	case "c":
		m.filterSecureCore = !m.filterSecureCore
		m.refilterList()
		m.rebuildGrid()
		m.saveAndPersist(cfg)
	case "p":
		if m.requireP2P {
			return m, nil
		}
		m.filterP2P = !m.filterP2P
		m.refilterList()
		m.rebuildGrid()
		m.saveAndPersist(cfg)
	case "up", "k":
		m.moveServer(-1)
	case "down", "j":
		m.moveServer(1)
	case "left":
		m.moveServer(-serverJump)
	case "right":
		m.moveServer(serverJump)
	case "enter":
		if len(m.filtered) > 0 && m.serverIdx < len(m.filtered) {
			return m.requestConnection(m.filtered[m.serverIdx])
		}
	case "q":
		filter := m.buildFilter()
		if m.vpnState == "connected" {
			filter.ExcludeName = m.connectedServer
		}
		if server := api.FindFastestServer(m.filtered, filter, m.userTier()); server != nil {
			return m.requestConnection(*server)
		}
	case "Q":
		server := m.quickConnectServer()
		if server != nil {
			return m.requestConnection(*server)
		}
	}
	return m, nil
}

func (m *ServersModel) saveAndPersist(cfg *config.Config) {
	m.SaveFilters(cfg)
}

func (m *ServersModel) ensureVisible() {
	if m.gridCols == 0 {
		return
	}
	row := m.gridCursor / m.gridCols
	visibleRows := m.visibleRows()
	if row < m.gridScrollY {
		m.gridScrollY = row
	}
	if row >= m.gridScrollY+visibleRows {
		m.gridScrollY = row - visibleRows + 1
	}
}

func (m *ServersModel) moveServer(delta int) {
	if len(m.filtered) == 0 {
		return
	}
	m.serverIdx = min(max(0, m.serverIdx+delta), len(m.filtered)-1)
	vis := m.visibleListRows()
	if m.serverIdx < m.listScrollY {
		m.listScrollY = m.serverIdx
	}
	if m.serverIdx >= m.listScrollY+vis {
		m.listScrollY = m.serverIdx - vis + 1
	}
}

func (m *ServersModel) searchList(query string) {
	m.filtered = make([]api.LogicalServer, 0, len(m.baseList))
	for _, s := range m.baseList {
		if query == "" || strings.Contains(strings.ToLower(s.Name), query) || strings.Contains(strings.ToLower(s.City), query) {
			m.filtered = append(m.filtered, s)
		}
	}
	m.sortList()
	m.serverIdx, m.listScrollY = 0, 0
}

func (m *ServersModel) applySearch() {
	query := strings.ToLower(m.search.Value())
	if m.mode == modeServers && (m.listCountry != "" || m.favoritesOnly) {
		m.searchList(query)
		return
	}

	// Search country cards in the grid.
	m.grid = slices.Clone(m.baseGrid)
	m.sortGrid()
	m.gridCursor, m.gridScrollY = 0, 0
	if query == "" {
		return
	}
	var filtered []gridEntry
	for _, g := range m.grid {
		name := countryName(g.country)
		english := i18n.CountryEnglish(isoCountry(g.country))
		if strings.Contains(strings.ToLower(g.country), query) ||
			strings.Contains(strings.ToLower(name), query) ||
			strings.Contains(strings.ToLower(english), query) {
			filtered = append(filtered, g)
		}
	}
	m.grid = filtered
	if m.gridCursor >= len(m.grid) {
		m.gridCursor = 0
	}
}

// --- View ---

func (m ServersModel) View() string {
	if m.loading {
		return lipgloss.Place(m.width, m.height-1, lipgloss.Center, lipgloss.Center,
			StyleDim.Render(i18n.T("servers.loading")))
	}
	if m.err != nil {
		return lipgloss.Place(m.width, m.height-1, lipgloss.Center, lipgloss.Center,
			StyleError.Render(i18n.T("servers.error", m.err)))
	}

	if m.switchTarget != nil {
		prompt := i18n.T("servers.confirm_switch", m.connectedServer, m.switchTarget.Name)
		return lipgloss.Place(m.width, m.height-1, lipgloss.Center, lipgloss.Center, StyleBox.Width(max(12, min(m.width-6, 60))).Render(StyleWarning.Render(prompt)))
	}
	sidebar := m.viewSidebar()
	var main string
	if m.mode == modeServers {
		main = m.viewServerList()
	} else {
		main = m.viewGrid()
	}

	if m.favoriteErr != nil {
		main = lipgloss.JoinVertical(lipgloss.Left, StyleError.Render(i18n.T("servers.error", m.favoriteErr)), main)
	}
	if m.filterErr != nil {
		main = lipgloss.JoinVertical(lipgloss.Left, StyleError.Render(i18n.T("servers.error", m.filterErr)), main)
	}
	return lipgloss.JoinHorizontal(lipgloss.Top, sidebar, main)
}

func (m ServersModel) sortHint() string {
	if m.sortBy == sortBest {
		return " n " + i18n.T("servers.nav_sort_best")
	}
	label := i18n.T("servers.nav_sort_load")
	if m.sortBy == sortName {
		label = i18n.T("servers.nav_sort_name")
	}
	direction := "↑"
	if m.descending {
		direction = "↓"
	}
	return fmt.Sprintf(" n %s %s r %s", label, direction, i18n.T("servers.nav_reverse"))
}

func (m ServersModel) viewSidebar() string {
	w := sidebarWidth - 2

	// --- Connect button (encased, state-aware, same width as search box) ---
	boxInnerW := w - 4 // matches search box Width
	btnBase := lipgloss.NewStyle().
		Width(boxInnerW - 2). // minus padding
		Align(lipgloss.Center).
		Bold(true)

	var btnText string
	var btnBorderColor lipgloss.Color
	var btnFg lipgloss.Color
	switch m.vpnState {
	case "connecting":
		btnText = i18n.T("servers.btn_connecting")
		btnBorderColor = ColorWarning
		btnFg = ColorWarning
	case "connected":
		btnText = i18n.T("servers.btn_change")
		btnBorderColor = ColorSuccess
		btnFg = ColorSuccess
	default:
		btnText = i18n.T("servers.btn_connect")
		btnBorderColor = ColorError
		btnFg = ColorError
	}

	connectBtn := lipgloss.NewStyle().
		Width(boxInnerW).
		Border(lipgloss.RoundedBorder()).
		BorderForeground(btnBorderColor).
		Padding(0, 1).
		Render(btnBase.Foreground(btnFg).Render(btnText))

	// Last country below button
	var lastLine string
	if m.lastCountry != "" {
		flag := countryFlag(m.lastCountry)
		lastLine = StyleDim.Render(" " + i18n.T("servers.last") + " " + flag + " " + m.lastCountry)
	}

	// --- Search box ---
	searchStyle := lipgloss.NewStyle().
		Width(w-4).
		Border(lipgloss.RoundedBorder()).
		BorderForeground(ColorBorder).
		Padding(0, 1)

	var searchBox string
	if m.searching {
		searchStyle = searchStyle.BorderForeground(ColorAccent)
		searchBox = searchStyle.Render(m.search.View())
	} else {
		searchBox = searchStyle.Render(StyleDim.Render(i18n.T("servers.search_hint")))
	}

	// --- Filters ---
	filterLines := []string{StyleDim.Render(i18n.T("servers.filters"))}
	filters := []struct {
		key    string
		label  string
		active bool
	}{
		{"t", "Tor", m.filterTor},
		{"s", "Streaming", m.filterStreaming},
		{"c", "SecureCore", m.filterSecureCore},
		{"p", "P2P", m.filterP2P || m.requireP2P},
	}
	for _, f := range filters {
		style := StyleDim
		prefix := " "
		if f.active {
			style = StyleSelected
			prefix = "*"
		}
		filterLines = append(filterLines, style.Render(fmt.Sprintf(" %s %s %s", f.key, prefix, f.label)))
	}
	filterSection := lipgloss.JoinVertical(lipgloss.Left, filterLines...)

	// --- Nav help ---
	var navLines []string
	navLine := func(key, labelKey string, args ...any) string {
		return StyleDim.Render(fmt.Sprintf(" %-6s %s", key, i18n.T(labelKey, args...)))
	}
	navLines = append(navLines, StyleDim.Render(i18n.T("servers.nav")))
	navLines = append(navLines, navLine("j/k", "servers.nav_move"))
	if m.mode == modeGrid {
		navLines = append(navLines, navLine("h/l", "servers.nav_move"))
		navLines = append(navLines, navLine("enter", "servers.nav_servers"))
		navLines = append(navLines, navLine("q", "servers.nav_quick"))
		navLines = append(navLines, navLine("Q", "servers.nav_last"))
	} else {
		navLines = append(navLines, navLine("←/→", "servers.nav_jump", serverJump))
		navLines = append(navLines, navLine("enter", "servers.nav_connect"))
		navLines = append(navLines, navLine("q", "servers.nav_best"))
		navLines = append(navLines, navLine("f", "servers.nav_favorite"))
		navLines = append(navLines, navLine("esc", "servers.nav_back"))
	}
	navLines = append(navLines, StyleDim.Render(m.sortHint()))
	navLines = append(navLines, navLine("/", "servers.nav_search"))
	navSection := lipgloss.JoinVertical(lipgloss.Left, navLines...)

	parts := []string{connectBtn}
	if lastLine != "" {
		parts = append(parts, lastLine)
	}
	// Keep the entire shortcut list visible in a 24-row terminal.
	padding := 1
	if m.height < 26 {
		padding = 0
		parts = append(parts, searchBox, filterSection, navSection)
	} else {
		parts = append(parts, "", searchBox, "", filterSection, "", navSection)
	}

	content := lipgloss.JoinVertical(lipgloss.Left, parts...)

	return lipgloss.NewStyle().
		Width(sidebarWidth).
		Height(m.height-1).
		Padding(padding, 1).
		BorderRight(true).
		BorderStyle(lipgloss.NormalBorder()).
		BorderForeground(ColorBorder).
		Render(content)
}

func (m ServersModel) viewGrid() string {
	cols := m.gridCols
	if cols == 0 {
		cols = 1
	}

	totalServers := 0
	for _, g := range m.grid {
		totalServers += g.count
	}
	info := StyleDim.Render(" " + i18n.T("servers.summary", totalServers, len(m.grid)))

	visRows := m.visibleRows()
	totalRows := int(math.Ceil(float64(len(m.grid)) / float64(cols)))

	maxScroll := totalRows - visRows
	if maxScroll < 0 {
		maxScroll = 0
	}
	if m.gridScrollY > maxScroll {
		m.gridScrollY = maxScroll
	}
	if m.gridScrollY < 0 {
		m.gridScrollY = 0
	}

	var rows []string
	for row := m.gridScrollY; row < m.gridScrollY+visRows && row < totalRows; row++ {
		var cards []string
		for col := 0; col < cols; col++ {
			idx := row*cols + col
			if idx >= len(m.grid) {
				cards = append(cards, emptyCard())
				continue
			}
			cards = append(cards, m.renderCard(idx))
		}
		rows = append(rows, lipgloss.JoinHorizontal(lipgloss.Top, cards...))
	}

	grid := lipgloss.JoinVertical(lipgloss.Left, rows...)

	var scrollHint string
	if totalRows > visRows {
		scrollHint = StyleDim.Render(fmt.Sprintf(" [%d/%d]", m.gridScrollY+1, totalRows))
	}

	return lipgloss.NewStyle().
		PaddingLeft(1).
		Render(lipgloss.JoinVertical(lipgloss.Left, info+scrollHint, grid))
}

func (m ServersModel) viewServerList() string {
	if len(m.filtered) == 0 {
		title := " " + i18n.T("servers.none_found")
		if m.favoritesOnly && len(m.favorites) == 0 {
			title = " " + i18n.T("servers.empty_favorites")
		} else if m.listCountry != "" {
			flag := countryFlag(m.listCountry)
			title = " " + i18n.T("servers.none_in_country", flag, m.listCountry)
		}
		return lipgloss.NewStyle().Width(max(12, m.width-sidebarWidth-1)).Padding(1, 2).Render(StyleDim.Render(title))
	}

	country := m.filtered[0].ExitCountry
	flag := countryFlag(country)
	title := StyleTitle.Render(" " + i18n.Plural("servers.list_title", len(m.filtered), flag, country))

	if m.favoritesOnly {
		title = StyleTitle.Render(" " + i18n.T("nav.favorites"))
	}
	visH := m.visibleListRows()
	start := m.listScrollY
	end := start + visH
	if end > len(m.filtered) {
		end = len(m.filtered)
	}

	var rows []string
	for i := start; i < end; i++ {
		s := m.filtered[i]
		rows = append(rows, m.renderServerRow(&s, i == m.serverIdx))
	}

	var scrollHint string
	if len(m.filtered) > visH {
		scrollHint = StyleDim.Render(fmt.Sprintf("  [%d/%d]", m.serverIdx+1, len(m.filtered)))
	}

	return lipgloss.NewStyle().
		Padding(0, 1).
		Render(lipgloss.JoinVertical(lipgloss.Left,
			title+scrollHint, "",
			lipgloss.JoinVertical(lipgloss.Left, rows...),
		))
}

func (m ServersModel) renderServerRow(s *api.LogicalServer, selected bool) string {
	loadColor := LoadColor(s.Load)
	loadStr := lipgloss.NewStyle().Foreground(loadColor).Render(fmt.Sprintf("%3d%%", s.Load))

	var features []string
	if s.IsP2P() {
		features = append(features, "P2P")
	}
	if s.IsStreaming() {
		features = append(features, "Stream")
	}
	if s.IsTor() {
		features = append(features, "Tor")
	}
	if s.IsSecureCore() {
		features = append(features, "SC")
	}
	featureStr := ""
	if len(features) > 0 {
		featureStr = StyleDim.Render(" [" + strings.Join(features, ",") + "]")
	}
	city := ""
	if s.City != "" {
		city = StyleDim.Render(" " + s.City)
	}

	line := fmt.Sprintf(" %-14s %s%s%s", s.Name, loadStr, city, featureStr)
	mark := " "
	if m.favorite(s.Name) {
		mark = "*"
	}
	if selected {
		return StyleSelected.Render(mark + ">" + line)
	}
	return StyleNormal.Render(mark + " " + line)
}

// --- Card rendering ---

var (
	cardBorderNormal = lipgloss.NewStyle().
				Width(cardInnerW).
				Height(cardInnerH).
				Padding(0, 1).
				Border(lipgloss.RoundedBorder()).
				BorderForeground(ColorBorder)

	cardBorderSelected = lipgloss.NewStyle().
				Width(cardInnerW).
				Height(cardInnerH).
				Padding(0, 1).
				Border(lipgloss.RoundedBorder()).
				BorderForeground(ColorAccent).
				Background(lipgloss.Color("#1a3a1a"))

	cardBorderEmpty = lipgloss.NewStyle().
			Width(cardInnerW).
			Height(cardInnerH).
			Padding(0, 1).
			Border(lipgloss.RoundedBorder()).
			BorderForeground(ColorBgLight)
)

func emptyCard() string {
	return cardBorderEmpty.Render("")
}

func (m ServersModel) renderCard(idx int) string {
	entry := m.grid[idx]
	selected := idx == m.gridCursor

	flag := countryFlag(entry.country)
	cName := countryName(entry.country)
	countText := StyleDim.Render(i18n.Plural("servers.count", entry.count))

	// The card holds 14 columns: flag (2), a space, and 11 for the name.
	// Longer names ("United Kingdom", "Nordmazedonien") used to wrap onto
	// a third line, which made that card taller than its row.
	content := lipgloss.JoinVertical(lipgloss.Left,
		fmt.Sprintf("%s %s", flag, truncateWidth(cName, cardInnerW-2-3)),
		countText,
	)

	if selected {
		return cardBorderSelected.Render(content)
	}
	return cardBorderNormal.Render(content)
}

// truncateWidth shortens s to at most width display columns, ending in an
// ellipsis when it had to cut.
func truncateWidth(s string, width int) string {
	if lipgloss.Width(s) <= width {
		return s
	}
	runes := []rune(s)
	for len(runes) > 0 && lipgloss.Width(string(runes))+1 > width {
		runes = runes[:len(runes)-1]
	}
	return string(runes) + "…"
}

// isoCountry maps the codes Proton's API uses to the ISO 3166-1 alpha-2 ones
// the flag and name lookups expect.
//
// Proton returns "UK" for the United Kingdom, which is not an ISO code: the
// regional indicator pair for it is not a flag sequence, so it rendered as
// two boxed letters, and the name lookup missed and fell through to "UK".
func isoCountry(code string) string {
	if strings.ToUpper(code) == "UK" {
		return "GB"
	}
	return code
}

func countryFlag(code string) string {
	code = isoCountry(code)
	if len(code) != 2 {
		return "  "
	}
	code = strings.ToUpper(code)
	return string(rune(0x1F1E6+int(code[0])-'A')) + string(rune(0x1F1E6+int(code[1])-'A'))
}

// countryName returns the country's name in the current UI language.
// The names live in internal/i18n/locales; an unknown code is shown as is.
func countryName(code string) string {
	return i18n.Country(isoCountry(code))
}
