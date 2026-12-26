package api

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestLogoutChecksProtonResponse(t *testing.T) {
	for _, code := range []int{1000, 0, 1001} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/auth/v4" || r.Method != "DELETE" || r.Header.Get("x-pm-uid") != "user" || r.Header.Get("Authorization") != "Bearer fake" {
				t.Error("incorrect logout request")
			}
			fmt.Fprintf(w, `{"Code":%d}`, code)
		}))
		c := NewClient(&Session{UID: "user", AccessToken: "fake", RefreshToken: "local"})
		c.SetBaseURL(srv.URL)
		err := c.Logout(context.Background())
		srv.Close()
		if (err == nil) != (code == 1000) || c.IsAuthenticated() || c.GetSession().RefreshToken != "" {
			t.Fatal(code, err)
		}
	}
}

func TestLogoutRefreshesExpiredAccessOnce(t *testing.T) {
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch n.Add(1) {
		case 1:
			if r.Method != "DELETE" || r.URL.Path != "/auth/v4" {
				t.Error("logout expected")
			}
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"Code":401}`)
		case 2:
			if r.Method != "POST" || r.URL.Path != "/auth/refresh" {
				t.Error("refresh expected")
			}
			fmt.Fprint(w, `{"Code":1000,"AccessToken":"renewed","RefreshToken":"rotated"}`)
		case 3:
			if r.Method != "DELETE" || r.URL.Path != "/auth/v4" || r.Header.Get("Authorization") != "Bearer renewed" {
				t.Error("retry expected")
			}
			fmt.Fprint(w, `{"Code":1000}`)
		default:
			t.Error("unexpected request")
		}
	}))
	defer srv.Close()
	c := NewClient(&Session{UID: "user", AccessToken: "expired", RefreshToken: "local"})
	c.SetBaseURL(srv.URL)
	if err := c.Logout(context.Background()); err != nil || n.Load() != 3 || c.IsAuthenticated() || c.GetSession().RefreshToken != "" {
		t.Fatal(n.Load(), err)
	}
}
