package daemon

import (
	"context"
	"os"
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
