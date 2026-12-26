package daemon

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"pvpnex/internal/api"
	"pvpnex/internal/config"
	"pvpnex/internal/ipc"
)

func savedDaemon(t *testing.T, handler http.HandlerFunc) (*Daemon, string) {
	t.Helper()
	srv := httptest.NewServer(handler)
	path := filepath.Join(t.TempDir(), "session.enc")
	store, err := api.NewSessionStore(path)
	if err != nil {
		t.Fatal(err)
	}
	session := api.Session{UID: "u", AccessToken: "access", RefreshToken: "refresh", LoginEmail: "local@example.invalid"}
	if err := store.Save(&session); err != nil {
		t.Fatal(err)
	}
	client := api.NewClient(&session)
	client.SetBaseURL(srv.URL)
	cfg := config.DefaultConfig()
	cfg.Connection.KillSwitch = false
	d := New(cfg, client, store)
	d.serverList = []api.LogicalServer{{Name: "cached"}}
	t.Cleanup(func() { d.cancel(); srv.Close() })
	return d, path
}
func sessionStatus(t *testing.T, d *Daemon) string {
	t.Helper()
	var data ipc.StatusData
	if err := json.Unmarshal(d.cmdStatus().Data, &data); err != nil {
		t.Fatal(err)
	}
	return data.State
}
func TestUnverifiedCacheCannotAuthorize(t *testing.T) {
	d, _ := savedDaemon(t, http.NotFound)
	if got := sessionStatus(t, d); got != "session_pending" {
		t.Errorf("before validation: %s", got)
	}
	if d.cmdServers().OK {
		t.Error("server cache exposed before authentication")
	}
}
func TestRevokedSessionDoesNotReturnOnRestart(t *testing.T) {
	d, path := savedDaemon(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/auth/refresh" {
			w.WriteHeader(422)
			w.Write([]byte(`{"Code":10013}`))
			return
		}
		w.WriteHeader(401)
	})
	d.noteInitResult(d.initSession())
	if d.client.IsAuthenticated() || sessionStatus(t, d) != "not_authenticated" || len(d.serverList) != 0 {
		t.Error("revoked state retained")
	}
	for _, p := range []string{path, filepath.Join(filepath.Dir(path), "session.key")} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Error("credential retained", filepath.Base(p))
		}
	}
}
func TestRefreshOutageRetainsSavedSession(t *testing.T) {
	d, _ := savedDaemon(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/auth/refresh" {
			w.WriteHeader(503)
			return
		}
		w.WriteHeader(401)
	})
	d.noteInitResult(d.initSession())
	if !d.store.Exists() || !d.client.IsAuthenticated() || sessionStatus(t, d) != "session_offline" {
		t.Error("transient refresh failure mishandled")
	}
}

func TestLiveRevocationAndStaleWorker(t *testing.T) {
	d, _ := savedDaemon(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	})
	d.vpnInfo = &api.VPNInfoResponse{Code: 1000}
	old := d.client.SessionEpoch()
	d.client.RestoreSession(d.client.GetSession())
	d.expireSession(old)
	if !d.verified() || !d.store.Exists() {
		t.Fatal("late rejection removed replacement session")
	}
	d.checkSession()
	if d.verified() || d.store.Exists() || d.vpnInfo != nil || d.sessionNotice != "revoked" {
		t.Fatal("revocation did not clear account")
	}
	if !d.cmdLogout().OK {
		t.Fatal("logout with no session must be idempotent")
	}
}

func TestValidSessionSurvivesOutageAndDuplicateLogin(t *testing.T) {
	d, _ := savedDaemon(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	})
	d.vpnInfo = &api.VPNInfoResponse{Code: 1000}
	d.checkSession()
	if !d.verified() || !d.store.Exists() {
		t.Fatal("rate limit removed saved session")
	}
	if d.cmdLogin(json.RawMessage("{}"), nil).OK || !d.verified() {
		t.Fatal("duplicate login changed active session")
	}
}

func TestMalformedRefreshCannotReplaceTokens(t *testing.T) {
	d, _ := savedDaemon(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/auth/refresh" {
			w.Write([]byte(`{"Code":1000,"AccessToken":"incomplete"}`))
			return
		}
		w.WriteHeader(401)
	})
	d.noteInitResult(d.initSession())
	if d.client.GetSession().AccessToken != "access" || !d.store.Exists() || d.verified() {
		t.Fatal("malformed response overwrote tokens")
	}
}

func TestPendingFactorBoundToPeerAndAttempt(t *testing.T) {
	d := New(config.DefaultConfig(), api.NewClient(nil), nil)
	defer d.cancel()
	a, b := &ipc.Conn{}, &ipc.Conn{}
	d.bindFactor(a, "test")
	first := d.pending
	if d.cmdLogin(json.RawMessage(`{"username":"test","two_fa":"123456"}`), b).OK || d.pending != first {
		t.Fatal("foreign peer consumed pending login")
	}
	d.releaseFactor(b, nil)
	if d.pending != first {
		t.Fatal("unrelated disconnect cleared pending login")
	}
	d.dropFactor()
	d.bindFactor(a, "test")
	d.releaseFactor(a, first)
	if d.pending == nil {
		t.Fatal("old timeout cleared replacement login")
	}
	d.releaseFactor(a, nil)
	if d.pending != nil {
		t.Fatal("pending login survived peer close")
	}
}

func waitForSessionCheckIdle(t *testing.T, d *Daemon) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for d.sessionCheckQueued.Load() {
		if time.Now().After(deadline) {
			t.Fatal("session verification did not finish")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestOpeningStatusChecksOnce(t *testing.T) {
	var hits atomic.Int32
	d, _ := savedDaemon(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Write([]byte(`{"Code":1000,"VPN":{"PlanName":"free"}}`))
	})
	d.vpnInfo = &api.VPNInfoResponse{Code: 1000}
	for range 3 {
		d.handleCommand(&ipc.Request{Command: "status", Params: json.RawMessage(`{"verify_session":true}`)}, nil)
		d.cmdStatus()
	}
	waitForSessionCheckIdle(t, d)
	if hits.Load() != 1 {
		t.Fatal("unexpected API checks", hits.Load())
	}
	// A later opening status inside the 30-second window runs the scheduling
	// path again but must not issue another API request.
	d.handleCommand(&ipc.Request{Command: "status", Params: json.RawMessage(`{"verify_session":true}`)}, nil)
	waitForSessionCheckIdle(t, d)
	if hits.Load() != 1 {
		t.Fatal("unexpected repeated API check", hits.Load())
	}
}

func TestOpeningStatusReturnsBeforeSessionCheckCompletes(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var startOnce, releaseOnce sync.Once
	releaseCheck := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseCheck()

	d, _ := savedDaemon(t, func(w http.ResponseWriter, r *http.Request) {
		startOnce.Do(func() { close(started) })
		<-release
		w.Write([]byte(`{"Code":1000,"VPN":{"PlanName":"free"}}`))
	})
	d.vpnInfo = &api.VPNInfoResponse{Code: 1000}

	responses := make(chan *ipc.Response, 1)
	go func() {
		responses <- d.handleCommand(&ipc.Request{Command: "status", Params: json.RawMessage(`{"verify_session":true}`)}, nil)
	}()

	var resp *ipc.Response
	select {
	case resp = <-responses:
	case <-time.After(500 * time.Millisecond):
		releaseCheck()
		t.Fatal("status blocked on session verification")
	}
	if resp == nil || !resp.OK {
		t.Fatalf("status failed: %+v", resp)
	}
	var data ipc.StatusData
	if err := json.Unmarshal(resp.Data, &data); err != nil {
		t.Fatal(err)
	}
	if data.State != "Disconnected" || data.Username != "local@example.invalid" {
		t.Fatalf("status did not return the local account snapshot: %+v", data)
	}

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		releaseCheck()
		t.Fatal("session verification did not start")
	}
	if !d.sessionCheckQueued.Load() {
		t.Fatal("session verification finished while the server was blocked")
	}
	releaseCheck()
	waitForSessionCheckIdle(t, d)
}
