package daemon

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"pvpnex/internal/api"
	"pvpnex/internal/config"
	"pvpnex/internal/ipc"
	"syscall"
	"testing"
	"time"
)

func TestPreferenceMerge(t *testing.T) {
	dst := config.DefaultConfig()
	dst.Server.History = []string{"latest"}
	dst.Connection.KillSwitch = false
	before := config.DefaultConfig()
	update := ipc.SettingsUpdate{Scope: "preferences", Before: before, Values: *before}
	update.Values.Connection.AutoConnect = !before.Connection.AutoConnect
	if err := mergeSettings(dst, update); err != nil || dst.Connection.KillSwitch || dst.Connection.AutoConnect == before.Connection.AutoConnect || dst.Server.History[0] != "latest" {
		t.Fatal(err)
	}
}
func TestDisconnectCancelsBeforeWaiting(t *testing.T) {
	d := New(config.DefaultConfig(), nil, nil)
	defer d.cancel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d.attemptCancel = cancel
	d.connectMu.Lock()
	done := make(chan *ipc.Response, 1)
	go func() { done <- d.cmdDisconnect() }()
	select {
	case <-ctx.Done():
		d.connectMu.Unlock()
	case <-time.After(time.Second):
		d.connectMu.Unlock()
		t.Fatal("blocked behind connect")
	}
	if !(<-done).OK {
		t.Fatal("disconnect failed")
	}
}

func TestSocketParentUnchanged(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0777); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Stat(dir)
	if _, _, err := prepareSocketDir(dir); err == nil {
		t.Fatal("accepted shared directory")
	}
	after, err := os.Stat(dir)
	if err != nil || after.Mode() != before.Mode() || after.Sys().(*syscall.Stat_t).Gid != before.Sys().(*syscall.Stat_t).Gid || after.Sys().(*syscall.Stat_t).Uid != before.Sys().(*syscall.Stat_t).Uid {
		t.Fatal("modified shared directory")
	}
	if os.Geteuid() == 0 {
		if err := os.Chmod(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if _, _, err := prepareSocketDir(dir + "/private"); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(dir+"/private", dir+"/alias"); err != nil {
			t.Fatal(err)
		}
		if _, _, err := prepareSocketDir(dir + "/alias"); err == nil {
			t.Fatal("accepted symlink")
		}
	}
}

func TestSettingsReadAndProtocol(t *testing.T) {
	d := New(config.DefaultConfig(), nil, nil)
	r := d.handleCommand(&ipc.Request{Command: "settings"}, nil)
	if !r.OK || len(r.Data) == 0 {
		t.Fatal(r)
	}
	r = d.cmdConnect(ipc.MarshalData(ipc.ConnectParams{Protocol: "invalid"}))
	if r.OK || r.Error != "invalid protocol" {
		t.Fatal(r)
	}
}

func TestFavoriteMergeAndStartupTargets(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.LastServer = "FR#2"
	cfg.Server.LastCountry = "FR"
	cfg.Server.History = []string{"FR#2"}
	for _, op := range []struct{ action, name string }{{"add", "FR#1"}, {"add", "FR#2"}, {"add", "fr#2"}, {"remove", "FR#1"}, {"toggle", "FR#3"}, {"toggle", "FR#3"}} {
		if err := mergeSettings(cfg, ipc.SettingsUpdate{Scope: "favorite-" + op.action, Favorite: op.name}); err != nil {
			t.Fatal(err)
		}
	}
	if len(cfg.Server.Favorites) != 1 || !cfg.Server.IsFavorite("FR#2") || len(cfg.Server.History) != 1 {
		t.Fatal(cfg.Server)
	}
	online := []api.PhysicalServer{{Status: 1}}
	servers := []api.LogicalServer{
		{Name: "FR#1", ExitCountry: "FR", Status: 1, Score: 1, Servers: online},
		{Name: "FR#2", ExitCountry: "FR", Status: 1, Score: 2, Servers: online},
	}
	if got := selectStartupServer(servers, cfg, 0); got == nil || got.Name != "FR#1" {
		t.Fatal("wrong best server")
	}
	cfg.Server.FilterP2P = true
	if api.FindQuickServer(servers, savedServerFilter(cfg), 0) != nil {
		t.Fatal("manual best dropped the P2P filter")
	}
	other := api.LogicalServer{Name: "DE#1", ExitCountry: "DE", Status: 1, Features: api.ServerFeatureP2P, Servers: online}
	if got := api.FindQuickServer(append(servers, other), savedServerFilter(cfg), 0); got == nil || got.Name != other.Name {
		t.Fatal("manual best did not look beyond the last country")
	}
	if selectStartupServer(servers, cfg, 0) == nil {
		t.Fatal("startup best lost optional filter fallback")
	}
	cfg.Server.FilterP2P = false
	cfg.Connection.AutoConnectLast = true
	if got := selectStartupServer(servers, cfg, 0); got == nil || got.Name != "FR#2" {
		t.Fatal("wrong last server")
	}
	for _, bad := range []api.LogicalServer{{Name: "FR#2", Status: 0}, {Name: "FR#2", Status: 1, Tier: 2, Servers: online}, {Name: "FR#2", Status: 1}} {
		if selectStartupServer([]api.LogicalServer{servers[0], bad}, cfg, 0) != nil {
			t.Fatal("unavailable last server must not fall back")
		}
	}
	cfg.Features.PortForwarding = true
	if selectStartupServer(servers, cfg, 2) != nil {
		t.Fatal("bypassed P2P requirement")
	}
}

func TestUnavailableConnectTargets(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.FilterP2P = true
	d := New(cfg, api.NewClient(&api.Session{UID: "fixture", AccessToken: "fixture"}), nil)
	defer d.cancel()
	d.vpnInfo = &api.VPNInfoResponse{}
	d.serverList = []api.LogicalServer{{Name: "FR#1", Status: 1, Servers: []api.PhysicalServer{{Status: 1}}}}
	for target, want := range map[string]string{
		"best": "No available server matches the current filters. Try changing the filters.",
		"last": lastUnavailable, "last-connected": lastUnavailable,
		"FR#2": "server not found: FR#2",
	} {
		if r := d.cmdConnect(ipc.MarshalData(ipc.ConnectParams{Server: target})); r.OK || r.Error != want {
			t.Errorf("%s returned %q, want %q", target, r.Error, want)
		}
	}
}

func TestFavoriteLimitAndCompactRead(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.LastCountry = "DE"
	cfg.Server.History = []string{"hidden"}
	for i := 0; i < maxFavorites; i++ {
		cfg.Server.Favorites = append(cfg.Server.Favorites, fmt.Sprintf("DE#%d", i+1))
	}
	add := ipc.SettingsUpdate{Scope: "favorite-add", Favorite: "FR#1"}
	if err := mergeSettings(cfg, add); err == nil {
		t.Fatal("limit not enforced")
	}
	if err := mergeSettings(cfg, ipc.SettingsUpdate{Scope: "favorite-add", Favorite: "de#1"}); err != nil {
		t.Fatal(err)
	}
	if err := mergeSettings(cfg, ipc.SettingsUpdate{Scope: "favorite-remove", Favorite: "de#1"}); err != nil {
		t.Fatal(err)
	}
	if err := mergeSettings(cfg, add); err != nil {
		t.Fatal(err)
	}
	d := New(cfg, nil, nil)
	defer d.cancel()
	r := d.handleCommand(&ipc.Request{Command: "favorites"}, nil)
	var fields map[string]json.RawMessage
	var data ipc.FavoritesData
	if !r.OK || json.Unmarshal(r.Data, &fields) != nil || len(fields) != 2 || json.Unmarshal(r.Data, &data) != nil ||
		data.LastCountry != "DE" || len(data.Favorites) != maxFavorites || data.Favorites[maxFavorites-1] != "FR#1" {
		t.Fatal("unexpected favorites response")
	}
}
