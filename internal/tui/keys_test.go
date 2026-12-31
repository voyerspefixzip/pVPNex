package tui

// Regression guard for issue #3: while a text field has focus, the global
// 1/2/3/4 tab shortcuts must not swallow the key press. They used to, which
// made the custom DNS field unusable for any address containing 1, 2 or 3,
// and that is most real resolvers.

import (
	"strings"
	"testing"

	"pvpnex/internal/api"
	"pvpnex/internal/config"
	"pvpnex/internal/i18n"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

func runeKey(r rune) tea.KeyMsg {
	return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}}
}

func TestServerListArrowNavigation(t *testing.T) {
	m := NewServersModel(nil)
	m.mode = modeServers
	m.SetSize(80, 10)
	m.baseList = make([]api.LogicalServer, 60)
	m.filtered = m.baseList[:48]
	m.filtered[20].Name = "DE#21"
	for _, step := range []struct {
		key  tea.KeyType
		want int
	}{
		{tea.KeyDown, 1}, {tea.KeyRight, 21}, {tea.KeyRight, 41},
		{tea.KeyRight, 47}, {tea.KeyRight, 47}, {tea.KeyLeft, 27},
		{tea.KeyUp, 26}, {tea.KeyLeft, 6}, {tea.KeyLeft, 0},
		{tea.KeyLeft, 0}, {tea.KeyRight, 20},
	} {
		m, _ = m.Update(tea.KeyMsg{Type: step.key}, nil)
		if m.serverIdx != step.want || m.serverIdx < m.listScrollY || m.serverIdx >= m.listScrollY+m.visibleListRows() {
			t.Fatalf("after %v: selected %d, want %d, scroll %d", step.key, m.serverIdx, step.want, m.listScrollY)
		}
	}
	_, connect := m.Update(tea.KeyMsg{Type: tea.KeyEnter}, nil)
	if connect == nil || connect().(ConnectRequestMsg).Server.Name != "DE#21" {
		t.Fatal("Enter did not select the highlighted server after a jump")
	}
}

func TestServerListArrowsOnEmptyResults(t *testing.T) {
	m := ServersModel{mode: modeServers}
	for _, key := range []tea.KeyType{tea.KeyRight, tea.KeyLeft} {
		m, _ = m.Update(tea.KeyMsg{Type: key}, nil)
		if m.serverIdx != 0 || m.listScrollY != 0 {
			t.Fatalf("empty list moved to index %d, scroll %d", m.serverIdx, m.listScrollY)
		}
	}
}

func TestServerArrowsRespectGridAndSearch(t *testing.T) {
	m := NewServersModel(nil)
	m.grid = []gridEntry{{country: "DE"}, {country: "FR"}, {country: "US"}}
	m, _ = m.Update(tea.KeyMsg{Type: tea.KeyRight}, nil)
	if m.gridCursor != 1 {
		t.Fatal("right arrow should move one country in the grid")
	}

	m.mode = modeServers
	m.listCountry = "DE"
	m.baseList = make([]api.LogicalServer, 20)
	for i := range m.baseList {
		m.baseList[i].City = "Dresden"
	}
	m, _ = m.Update(runeKey('/'), nil)
	m, _ = m.Update(runeKey('D'), nil)
	m, _ = m.Update(tea.KeyMsg{Type: tea.KeyLeft}, nil)
	if m.search.Position() != 0 {
		t.Fatal("left arrow should move the search cursor")
	}
	m, _ = m.Update(tea.KeyMsg{Type: tea.KeyRight}, nil)
	if m.search.Position() != 1 || m.serverIdx != 0 {
		t.Fatal("right arrow should only move the search cursor")
	}
}

// settingsAppEditingDNS builds an authenticated app sitting on the
// Settings tab with the DNS field open, as pressing Space on the DNS row
// leaves it.
func settingsAppEditingDNS(cfg *config.Config) App {
	app := NewApp(nil, nil, cfg)
	app.authenticated = true
	app.width, app.height = 80, 24
	app.view = ViewSettings
	app.settings = NewSettingsModel()
	app.settings.SetSize(80, 24)
	app.settings.dnsEditing = true
	app.settings.dnsInput = ""
	return app
}

func typeInto(app App, s string) App {
	var m tea.Model = app
	for _, r := range s {
		m, _ = m.Update(runeKey(r))
	}
	return m.(App)
}

func TestDNSInput_AcceptsDigitsUsedByTabShortcuts(t *testing.T) {
	cfg := config.DefaultConfig()

	for _, addr := range []string{"1.1.1.1", "9.9.9.9", "192.168.1.1", "2.3.1.2"} {
		got := typeInto(settingsAppEditingDNS(cfg), addr)

		if got.view != ViewSettings {
			t.Errorf("typing %q navigated away from Settings (view=%v)", addr, got.view)
		}
		if !got.settings.dnsEditing {
			t.Errorf("typing %q dropped out of DNS edit mode", addr)
		}
		if got.settings.dnsInput != addr {
			t.Errorf("typing %q produced dnsInput=%q", addr, got.settings.dnsInput)
		}
	}
}

// The shortcuts must still work when nothing has focus, or the fix would
// have traded one bug for another.
func TestTabShortcuts_StillWorkWhenNoInputFocused(t *testing.T) {
	cfg := config.DefaultConfig()

	base := func() App {
		app := NewApp(nil, nil, cfg)
		app.authenticated = true
		app.width, app.height = 80, 24
		app.view = ViewStatus
		app.settings = NewSettingsModel()
		app.settings.SetSize(80, 24)
		return app
	}

	for _, tc := range []struct {
		key  rune
		want View
	}{
		{'2', ViewServers},
		{'3', ViewFavorites},
		{'4', ViewSettings},
		{'1', ViewStatus},
	} {
		m, _ := base().Update(runeKey(tc.key))
		if got := m.(App).view; got != tc.want {
			t.Errorf("key %q switched to view %v, want %v", tc.key, got, tc.want)
		}
	}
}

func TestInputFocused_TracksTheVisibleView(t *testing.T) {
	cfg := config.DefaultConfig()

	app := settingsAppEditingDNS(cfg)
	if !app.inputFocused() {
		t.Error("Settings with the DNS field open should report focus")
	}

	app.settings.dnsEditing = false
	if app.inputFocused() {
		t.Error("Settings with no field open should not report focus")
	}

	app.view = ViewStatus
	app.settings.dnsEditing = true
	if app.inputFocused() {
		t.Error("focus in a view that is not visible must not block shortcuts")
	}
}

func TestQuickSwitchRequiresExplicitConfirmation(t *testing.T) {
	for _, mode := range []serverViewMode{modeGrid, modeServers} {
		for _, key := range []rune{'q', 'Q'} {
			m := NewServersModel(nil)
			m.SetSize(90, 28)
			m.SetServers([]api.LogicalServer{{Name: "FR#2", ExitCountry: "FR", Status: 1}})
			m.mode = mode
			if mode == modeServers {
				m.filterByCountry("FR")
			}
			_, cmd := m.Update(runeKey(key), nil)
			if cmd == nil {
				t.Fatal("disconnected quick connect lost")
			}
			m.SetVPNState("connected")
			m.SetConnectedServer("DE#1")
			prompt, cmd := m.Update(runeKey(key), nil)
			if cmd != nil || !prompt.InputFocused() || !strings.Contains(ansi.Strip(prompt.View()), "FR#2") {
				t.Fatal("missing switch prompt")
			}
			for _, cancel := range []tea.KeyMsg{{Type: tea.KeyEsc}, {Type: tea.KeyRunes, Runes: []rune{'y'}, Paste: true}, runeKey('n')} {
				next, cmd := prompt.Update(cancel, nil)
				if cmd != nil || next.switchTarget != nil {
					t.Fatal("switch unexpectedly confirmed")
				}
			}
			_, cmd = prompt.Update(runeKey('y'), nil)
			if cmd == nil || cmd().(ConnectRequestMsg).Server.Name != "FR#2" {
				t.Fatal("wrong confirmed target")
			}
		}
	}
}

func TestFavoritesSelectionAndSearch(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Favorites = []string{"FR#2", "FR#3"}
	app := NewApp(nil, nil, cfg)
	app.authenticated = true
	app.view = ViewServers
	app.servers = NewServersModel(nil)
	app.servers.SetSize(100, 30)
	app.servers.LoadFilters(cfg)
	app.servers.SetServers([]api.LogicalServer{
		{Name: "DE#1", Status: 1, ExitCountry: "DE"},
		{Name: "FR#2", Status: 1, ExitCountry: "FR"},
		{Name: "FR#3", Status: 1, ExitCountry: "FR", Tier: 2},
	})
	app.servers.mode = modeServers
	app.servers.filterByCountry("DE")
	app, _ = updateSettingsTestApp(t, app, runeKey('3'))
	if app.view != ViewFavorites || len(app.servers.filtered) != 1 || app.servers.filtered[0].Name != "FR#2" {
		t.Fatal("favorites did not respect membership and tier")
	}
	if !strings.HasPrefix(ansi.Strip(app.servers.renderServerRow(&app.servers.filtered[0], true)), "*") {
		t.Fatal("star must precede cursor")
	}
	app, _ = updateSettingsTestApp(t, app, runeKey('/'))
	for _, r := range "f34" {
		app, _ = updateSettingsTestApp(t, app, runeKey(r))
	}
	if app.view != ViewFavorites || app.servers.search.Value() != "f34" || len(app.favoriteQueue) != 0 {
		t.Fatal("shortcut captured search input")
	}
	app, _ = updateSettingsTestApp(t, app, tea.KeyMsg{Type: tea.KeyEsc})
	app, cmd := updateSettingsTestApp(t, app, runeKey('f'))
	if cmd == nil || len(app.favoriteQueue) != 1 || app.favoriteQueue[0] != "FR#2" {
		t.Fatal("wrong favorite edit")
	}
	app, _ = updateSettingsTestApp(t, app, favoriteResult{version: app.favoriteVersion, write: true, cfg: config.DefaultConfig()})
	if len(app.servers.filtered) != 0 || len(cfg.Server.Favorites) != 0 {
		t.Fatal("favorite not removed")
	}
	app, _ = updateSettingsTestApp(t, app, runeKey('2'))
	if app.view != ViewServers || app.servers.favoritesOnly || app.servers.listCountry != "DE" || len(app.servers.filtered) != 1 {
		t.Fatal("favorites leaked into normal servers")
	}
}

func TestAutoConnectModeKeys(t *testing.T) {
	cfg := config.DefaultConfig()
	m := NewSettingsModel()
	m.cursor = settingsRowIndex(t, "auto_connect")
	for _, step := range []struct {
		key  tea.KeyType
		mode string
	}{
		{tea.KeyRight, "best"}, {tea.KeyRight, "last-connected"}, {tea.KeyEnter, "off"}, {tea.KeyLeft, "last-connected"},
	} {
		m, _ = m.Update(tea.KeyMsg{Type: step.key}, cfg, nil)
		if cfg.Connection.AutoConnectMode() != step.mode {
			t.Fatal(step.mode)
		}
	}
}

func TestFavoriteTogglesStayOrdered(t *testing.T) {
	cfg := config.DefaultConfig()
	app := NewApp(nil, nil, cfg)
	app.authenticated = true
	app.view = ViewServers
	app.servers = NewServersModel(nil)
	app.servers.SetServers([]api.LogicalServer{{Name: "DE#1", Status: 1, ExitCountry: "DE"}})
	app.servers.mode = modeServers
	app.servers.filterByCountry("DE")
	app, first := updateSettingsTestApp(t, app, runeKey('f'))
	app, second := updateSettingsTestApp(t, app, runeKey('f'))
	if first == nil || second != nil || len(app.favoriteQueue) != 2 {
		t.Fatal("edits were not serialized")
	}
	added := config.DefaultConfig()
	added.Server.Favorites = []string{"DE#1"}
	app, next := updateSettingsTestApp(t, app, favoriteResult{version: app.favoriteVersion, write: true, cfg: added})
	if !app.servers.favorite("DE#1") || next == nil {
		t.Fatal("first acknowledgement lost")
	}
	app, _ = updateSettingsTestApp(t, app, favoriteResult{version: app.favoriteVersion, write: true, cfg: config.DefaultConfig()})
	if app.servers.favorite("DE#1") || len(app.favoriteQueue) != 0 {
		t.Fatal("second toggle lost")
	}
}

func TestFavoritesFitStandardTerminal(t *testing.T) {
	t.Cleanup(func() { i18n.SetLanguage(i18n.Fallback) })
	for _, lang := range []string{"en", "de", "fr"} {
		i18n.SetLanguage(lang)
		m := NewServersModel(nil)
		m.SetSize(80, 24-navHeight)
		m.SetServers([]api.LogicalServer{{Name: "DE#1", Status: 1, ExitCountry: "DE"}})
		m.SetVPNState("connected")
		m.showFavorites(true)
		for _, names := range [][]string{nil, {"DE#1"}} {
			cfg := config.DefaultConfig()
			cfg.Server.Favorites = names
			cfg.Server.LastCountry = "DE"
			m.LoadFilters(cfg)
			m.refilterList()
			for _, mode := range []serverSort{sortLoad, sortName, sortBest} {
				m.sortBy = mode
				screen := lipgloss.JoinVertical(lipgloss.Left, RenderNav(80, ViewFavorites, ""), m.View())
				if w, h := lipgloss.Size(screen); w > 80 || h > 24 {
					t.Errorf("%s favorites %v rendered at %dx%d", lang, names, w, h)
				}
				if !strings.Contains(ansi.Strip(screen), m.sortHint()) || strings.Contains(m.sortHint(), " r ") != (mode != sortBest) {
					t.Errorf("%s invalid sort hint %q", lang, m.sortHint())
				}
			}
		}
	}
}

func TestFavoriteListJump(t *testing.T) {
	m := NewServersModel(nil)
	m.SetSize(80, 24)
	m.showFavorites(true)
	m.filtered = make([]api.LogicalServer, 35)
	for _, step := range []struct {
		key  tea.KeyType
		want int
	}{{tea.KeyRight, 20}, {tea.KeyRight, 34}, {tea.KeyLeft, 14}, {tea.KeyLeft, 0}} {
		m, _ = m.Update(tea.KeyMsg{Type: step.key}, nil)
		if m.serverIdx != step.want {
			t.Fatalf("index %d, want %d", m.serverIdx, step.want)
		}
	}
}

func TestConnectedSelectionAndQuickSwitch(t *testing.T) {
	for _, favorites := range []bool{false, true} {
		m := NewServersModel(nil)
		m.SetSize(80, 24)
		m.favorites = []string{"FR#1", "FR#2"}
		m.SetServers([]api.LogicalServer{
			{Name: "FR#1", ExitCountry: "FR", Score: 1, Status: 1},
			{Name: "FR#2", ExitCountry: "FR", Score: 2, Status: 1},
		})
		m.SetVPNState("connected")
		m.SetConnectedServer("FR#1")
		check := func(model ServersModel, key tea.KeyMsg) {
			t.Helper()
			prompt, cmd := model.Update(key, nil)
			if cmd != nil || prompt.switchTarget == nil || prompt.switchTarget.Name != "FR#2" {
				t.Fatalf("wrong switch prompt for %s, favorites=%v", key.String(), favorites)
			}
		}
		check(m, runeKey('q'))
		if favorites {
			m.showFavorites(true)
		} else {
			m.mode = modeServers
			m.filterByCountry("FR")
		}
		check(m, runeKey('q'))
		m.moveServer(1)
		check(m, tea.KeyMsg{Type: tea.KeyEnter})
		m.filtered = m.filtered[:1]
		if next, cmd := m.Update(runeKey('q'), nil); cmd != nil || next.switchTarget != nil {
			t.Fatal("offered a switch to the active server")
		}
	}
}

func TestSaveFromFavoritesPreservesBrowsePosition(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Favorites = []string{"DE#1"}
	app := NewApp(nil, nil, cfg)
	app.authenticated = true
	app.view = ViewServers
	app.servers = NewServersModel(nil)
	app.servers.SetSize(80, 24)
	app.servers.LoadFilters(cfg)
	app.servers.SetServers([]api.LogicalServer{
		{Name: "DE#1", Status: 1, ExitCountry: "DE"}, {Name: "DE#2", Status: 1, ExitCountry: "DE"},
	})
	app.servers.mode = modeServers
	app.servers.filterByCountry("DE")
	app.servers.moveServer(1)
	app, _ = updateSettingsTestApp(t, app, runeKey('3'))
	app, _ = updateSettingsTestApp(t, app, runeKey('4'))
	app, _ = updateSettingsTestApp(t, app, settingsAppliedMsg{saved: true, merged: copyPreferences(cfg)})
	app, _ = updateSettingsTestApp(t, app, runeKey('3'))
	app, _ = updateSettingsTestApp(t, app, runeKey('2'))
	if app.servers.listCountry != "DE" || app.servers.mode != modeServers || app.servers.serverIdx != 1 {
		t.Fatal("lost server selection after saving settings")
	}
}

func TestServerDisplaySortAndBest(t *testing.T) {
	for _, favorites := range []bool{false, true} {
		m := NewServersModel(nil)
		m.SetSize(80, 24-navHeight)
		m.favorites = []string{"DE#C", "DE#A", "DE#B"}
		servers := []api.LogicalServer{
			{Name: "DE#A", ExitCountry: "DE", Load: 90, Score: 2, Status: 1},
			{Name: "DE#C", ExitCountry: "DE", Load: 25, Score: 1, Status: 1},
			{Name: "DE#B", ExitCountry: "DE", Load: 10, Score: 3, Status: 1},
		}
		m.SetServers(servers)
		if favorites {
			m.showFavorites(true)
		} else {
			m, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter}, nil)
		}
		check := func(want string) {
			t.Helper()
			var got string
			for _, s := range m.filtered {
				got += strings.TrimPrefix(s.Name, "DE#")
			}
			if got != want {
				t.Fatalf("favorites=%v, got %q, want %q", favorites, got, want)
			}
			if m.filtered[m.serverIdx].Name != "DE#B" {
				t.Fatal("changed the highlighted server")
			}
			for _, key := range []rune{'q', 'Q'} {
				_, cmd := m.Update(runeKey(key), nil)
				if cmd == nil || cmd().(ConnectRequestMsg).Server.Name != "DE#C" {
					t.Fatalf("%c followed display order", key)
				}
			}
		}
		check("BCA")
		m, _ = m.Update(runeKey('n'), nil)
		check("ABC")
		m, _ = m.Update(runeKey('r'), nil)
		check("CBA")
		m, _ = m.Update(runeKey('N'), nil)
		check("CAB")
		m, _ = m.Update(runeKey('r'), nil)
		check("CAB")
		m, _ = m.Update(runeKey('n'), nil)
		check("ACB")
		m.SetServers(servers)
		check("ACB")
		m, _ = m.Update(runeKey('r'), nil)
		check("BCA")
		if servers[0].Name != "DE#A" || servers[1].Name != "DE#C" {
			t.Fatal("display sorting mutated the source list")
		}
	}
}

func TestCountryDisplaySortAndBest(t *testing.T) {
	i18n.SetLanguage("en")
	t.Cleanup(func() { i18n.SetLanguage(i18n.Fallback) })
	m := NewServersModel(nil)
	m.SetSize(80, 24-navHeight)
	m.SetServers([]api.LogicalServer{
		{Name: "DE#1", ExitCountry: "DE", Score: 1, Load: 80, Status: 1},
		{Name: "FR#1", ExitCountry: "FR", Score: 2, Load: 20, Status: 1},
		{Name: "DE#2", ExitCountry: "DE", Score: 3, Load: 10, Status: 1},
	})
	if m.grid[0].country != "DE" || m.grid[0].server.Name != "DE#1" {
		t.Fatal("countries should use the lowest load without changing best")
	}
	m, _ = m.Update(runeKey('n'), nil)
	if m.grid[0].country != "FR" {
		t.Fatal("expected France before Germany")
	}
	m, _ = m.Update(runeKey('r'), nil)
	if m.grid[0].country != "DE" {
		t.Fatal("expected Germany before France")
	}
	m, _ = m.Update(runeKey('n'), nil)
	m, _ = m.Update(runeKey('r'), nil)
	if m.grid[0].country != "DE" || m.grid[m.gridCursor].country != "DE" {
		t.Fatal("reversed Best or changed selected country")
	}
}

func TestSortWithinSearchAndBestTies(t *testing.T) {
	m := NewServersModel(nil)
	m.SetSize(80, 24-navHeight)
	servers := []api.LogicalServer{
		{Name: "FR#1", City: "Normandy", ExitCountry: "FR", Load: 50, Score: 1, Status: 1},
		{Name: "FR#2", City: "Normandy", ExitCountry: "FR", Load: 20, Score: 1, Status: 1},
		{Name: "FR#3", City: "Paris", ExitCountry: "FR", Load: 5, Score: 0, Status: 1},
	}
	m.SetServers(servers)
	m, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter}, nil)
	for _, key := range "/nor" {
		m, _ = m.Update(runeKey(key), nil)
	}
	if m.search.Value() != "nor" || m.sortBy != sortLoad || m.descending {
		t.Fatal("search text was consumed as sorting shortcuts")
	}
	m, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter}, nil)
	m, _ = m.Update(runeKey('n'), nil)
	if len(m.filtered) != 2 || m.filtered[0].Name != "FR#1" {
		t.Fatal("name sorting lost search subset")
	}
	m, _ = m.Update(runeKey('n'), nil)
	m, _ = m.Update(runeKey('R'), nil)
	m.SetServers(servers)
	if m.descending || len(m.filtered) != 2 || m.filtered[0].Name != "FR#2" {
		t.Fatal("Best must keep lower load first at equal scores and ignore reverse")
	}
	_, cmd := m.Update(runeKey('q'), nil)
	if cmd == nil || cmd().(ConnectRequestMsg).Server.Name != "FR#2" {
		t.Fatal("quick connect escaped the search results")
	}
}

func TestLocalizedCountryOrder(t *testing.T) {
	t.Cleanup(func() { i18n.SetLanguage(i18n.Fallback) })
	for _, tc := range []struct{ lang, want string }{
		{"de", "EG DE FR AT ZA US CY"},
		{"fr", "ZA DE AT CY EG US FR"},
	} {
		i18n.SetLanguage(tc.lang)
		m := NewServersModel(nil)
		var servers []api.LogicalServer
		for _, code := range []string{"AT", "DE", "EG", "US", "ZA", "CY", "FR"} {
			servers = append(servers, api.LogicalServer{Name: code + "#1", ExitCountry: code, Status: 1, Load: 20})
		}
		m.SetServers(servers)
		assertOrder := func(reverse bool) {
			t.Helper()
			var got []string
			for _, g := range m.grid {
				if reverse {
					got = append([]string{g.country}, got...)
				} else {
					got = append(got, g.country)
				}
			}
			if strings.Join(got, " ") != tc.want {
				t.Errorf("%s mode %d reverse=%v: %v, want %s", tc.lang, m.sortBy, reverse, got, tc.want)
			}
		}
		assertOrder(false)
		m.changeSort(false)
		assertOrder(false)
		m.changeSort(true)
		assertOrder(true)
	}
}

func TestGridSearchReturn(t *testing.T) {
	i18n.SetLanguage("en")
	t.Cleanup(func() { i18n.SetLanguage(i18n.Fallback) })
	for _, back := range []tea.KeyType{tea.KeyEsc, tea.KeyBackspace} {
		m := NewServersModel(nil)
		m.SetSize(80, 24-navHeight)
		m.SetServers([]api.LogicalServer{
			{Name: "DE#1", ExitCountry: "DE", Status: 1, Load: 10},
			{Name: "FR#1", ExitCountry: "FR", Status: 1, Load: 50},
			{Name: "US#1", ExitCountry: "US", Status: 1, Load: 90},
		})
		for _, key := range "/fra" {
			m, _ = m.Update(runeKey(key), nil)
		}
		enter := tea.KeyMsg{Type: tea.KeyEnter}
		m, _ = m.Update(enter, nil)
		if len(m.grid) != 1 || m.grid[0].country != "FR" {
			t.Fatal("expected filtered grid")
		}
		m, _ = m.Update(enter, nil)
		if len(m.filtered) != 1 || m.filtered[0].Name != "FR#1" {
			t.Fatal("grid query leaked into server search")
		}
		m, _ = m.Update(tea.KeyMsg{Type: back}, nil)
		if m.mode != modeGrid || len(m.grid) != 3 || m.grid[m.gridCursor].country != "FR" || m.search.Value() != "" {
			t.Errorf("%v returned to %d cards at %d with query %q", back, len(m.grid), m.gridCursor, m.search.Value())
		}
	}
}

func TestServerGridFitsStandardTerminal(t *testing.T) {
	t.Cleanup(func() { i18n.SetLanguage(i18n.Fallback) })
	for _, lang := range []string{"de", "fr", "en"} {
		i18n.SetLanguage(lang)
		m := NewServersModel(nil)
		m.SetSize(80, 24-navHeight)
		m.lastCountry = "DE"
		m.SetServers([]api.LogicalServer{{Name: "DE#1", ExitCountry: "DE", Status: 1}})
		for range 3 {
			screen := lipgloss.JoinVertical(lipgloss.Left, RenderNav(80, ViewServers, ""), m.View())
			if w, h := lipgloss.Size(screen); w > 80 || h > 24 || m.gridCols != 3 {
				t.Errorf("%s grid rendered %dx%d with %d columns", lang, w, h, m.gridCols)
			}
			m.changeSort(false)
		}
	}
}
