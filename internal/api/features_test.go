package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestFeaturePolicy(t *testing.T) {
	s := &LogicalServer{Features: ServerFeatureP2P}
	pf := CertificateFeatures{RandomNAT: true, PortForwarding: true}
	off := false
	if pf.Check(1, s, FeatureFlags{}) != nil || pf.Check(1, &LogicalServer{}, FeatureFlags{}) == nil || pf.Check(0, s, FeatureFlags{}) == nil || pf.Check(1, s, FeatureFlags{PortForwarding: &off}) == nil {
		t.Fatal("invalid P2P policy")
	}
	pf.RandomNAT = false
	if pf.Check(1, s, FeatureFlags{}) == nil {
		t.Fatal("accepted conflicting settings")
	}
	pf.PortForwarding = false
	if pf.Check(0, s, FeatureFlags{}) == nil || pf.Check(1, s, FeatureFlags{ModerateNAT: &off}) == nil {
		t.Fatal("accepted restricted NAT")
	}
}
func TestFeatureRollout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/vpn/v2/clientconfig" {
			t.Error(r.URL.Path)
		}
		w.Write([]byte(`{"Code":1000,"FeatureFlags":{"VpnAccelerator":false,"PortForwarding":false}}`))
	}))
	defer srv.Close()
	client := NewClient(&Session{UID: "u", AccessToken: "a", RefreshToken: "r"})
	client.SetBaseURL(srv.URL)
	s := &LogicalServer{Features: ServerFeatureP2P}
	f := CertificateFeatures{RandomNAT: true, SplitTCP: true}
	v, err := client.ResolveFeatures(context.Background(), f, 1, s)
	if err != nil || v.SplitTCP {
		t.Fatal(v, err)
	}
	f.PortForwarding = true
	if _, err = client.ResolveFeatures(context.Background(), f, 1, s); err == nil {
		t.Fatal("ignored PF flag")
	}
}
