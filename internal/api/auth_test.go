package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestValid2FACode(t *testing.T) {
	valid := []string{"000000", "123456", "999999"}
	for _, c := range valid {
		if !Valid2FACode(c) {
			t.Errorf("Valid2FACode(%q) = false, want true", c)
		}
	}
	invalid := []string{
		"", "12345", "1234567",
		"12345a", " 123456", "123 456",
		"JBSWY3DPEHPK3PXP", // long-term TOTP secret must be rejected
		"123456\n",
	}
	for _, c := range invalid {
		if Valid2FACode(c) {
			t.Errorf("Valid2FACode(%q) = true, want false", c)
		}
	}
}

func TestSubmit2FA_PromotesPendingOnlyOnSuccess(t *testing.T) {
	var gotAuth, gotUID string
	fail := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotUID = r.Header.Get("x-pm-uid")
		if fail {
			w.WriteHeader(http.StatusBadRequest)
			w.Write([]byte(`{"Code":8002,"Error":"invalid code"}`))
			return
		}
		w.Write([]byte(`{"Code":1000}`))
	}))
	defer srv.Close()

	c := NewClient(&Session{UID: "old", AccessToken: "old-access", RefreshToken: "old-refresh", LoginEmail: "old@example.com"})
	c.SetBaseURL(srv.URL)
	c.setPendingLogin("new", "new-access", "new-refresh", "new@example.com")

	// Failed 2FA must leave the previous active session completely intact.
	fail = true
	if err := c.Submit2FA(context.Background(), "123456"); err == nil {
		t.Fatal("expected 2FA failure")
	}
	if got := c.GetSession(); got.UID != "old" || got.AccessToken != "old-access" || got.LoginEmail != "old@example.com" {
		t.Errorf("failed 2FA changed active session: %+v", got)
	}
	if c.IsAuthenticated() == false {
		t.Error("previous active session became unauthenticated after failed 2FA")
	}

	// Successful 2FA uses pending credentials and then promotes them.
	fail = false
	if err := c.Submit2FA(context.Background(), "654321"); err != nil {
		t.Fatalf("Submit2FA: %v", err)
	}
	if gotAuth != "Bearer new-access" || gotUID != "new" {
		t.Errorf("2FA request auth header=%q uid=%q, want pending new credentials", gotAuth, gotUID)
	}
	got := c.GetSession()
	if got.UID != "new" || got.AccessToken != "new-access" || got.RefreshToken != "new-refresh" || got.LoginEmail != "new@example.com" {
		t.Errorf("active session not promoted: %+v", got)
	}
	c.mu.RLock()
	pending := c.pendingLogin
	c.mu.RUnlock()
	if pending != nil {
		t.Error("pending login not cleared after successful promotion")
	}
}

func TestSubmit2FA_NoPendingKeepsActiveSession(t *testing.T) {
	c := NewClient(&Session{UID: "old", AccessToken: "old-access"})
	if err := c.Submit2FA(context.Background(), "123456"); err == nil {
		t.Fatal("expected error without pending login")
	}
	if got := c.GetSession(); got.UID != "old" || got.AccessToken != "old-access" {
		t.Errorf("active session changed without pending login: %+v", got)
	}
}

func TestRefreshCannotRestoreLoggedOutSession(t *testing.T) {
	c := NewClient(&Session{UID: "first", AccessToken: "access", RefreshToken: "refresh", LoginEmail: "test@example.invalid"})
	persisted := false
	c.OnTokenRefresh = func(_, _, _ string) { persisted = true }
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Logout completes while the earlier refresh is still in flight.
		c.SetSession("", "", "")
		w.Write([]byte(`{"Code":1000,"AccessToken":"late","RefreshToken":"stale"}`))
	}))
	defer srv.Close()
	c.SetBaseURL(srv.URL)
	_ = c.refreshTokens(context.Background(), "access")
	if persisted || c.IsAuthenticated() || c.LoginEmail() != "" {
		t.Fatal("late refresh or old identity survived logout")
	}
}
