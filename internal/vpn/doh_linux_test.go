package vpn

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

type dohTransport func(*http.Request) (*http.Response, error)

func (f dohTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestDoHRequestIsAnonymousAndFixed(t *testing.T) {
	const response = `{"Status":0,"Question":[{"name":"vpn-api.proton.me.","type":1}],"Answer":[{"name":"other","type":1,"data":"9.9.9.9"},{"name":"vpn-api.proton.me","type":5,"data":"alias.proton.me."},{"name":"alias.proton.me","type":1,"data":"185.159.159.148"}]}`
	for _, code := range []int{200, 301, 302, 307, 308, 429, 503} {
		calls := 0
		ips, err := queryAPIAddress(context.Background(), dohTransport(func(r *http.Request) (*http.Response, error) {
			calls++
			if r.URL.String() != "https://1.1.1.1/dns-query?name=vpn-api.proton.me&type=A" || r.Method != "GET" || r.Body != nil || len(r.Header) != 1 || r.Header.Get("Accept") != "application/dns-json" {
				t.Fatal("unexpected DoH request")
			}
			return &http.Response{StatusCode: code, Header: http.Header{"Content-Type": {"application/dns-json"}, "Location": {"https://invalid.example/"}}, Body: io.NopCloser(strings.NewReader(response))}, nil
		}))
		if calls != 1 || (code == 200) != (err == nil) {
			t.Fatalf("HTTP %d: calls=%d err=%v", code, calls, err)
		}
		if err == nil && (len(ips) != 1 || ips[0].String() != "185.159.159.148") {
			t.Fatal(ips)
		}
	}
}

func TestDoHRejectsUnrelatedAndUnsafeAnswers(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "0.0.0.0", "10.2.0.1", "1.1.1.1", "9.9.9.9", "100.64.0.2", "::1", "169.254.42.1", "not-an-ip", "224.0.0.1"} {
		body := fmt.Sprintf(`{"Status":0,"Question":[{"name":"vpn-api.proton.me","type":1}],"Answer":[{"name":"vpn-api.proton.me","type":1,"data":"%s"}]}`, ip)
		if _, e := parseAPIAddresses([]byte(body), "vpn-api.proton.me"); e == nil {
			t.Error(ip)
		}
	}
	for _, part := range []string{`"Status":3`, `"Status":0,"TC":true`, `"other":0`, `"Status":0,"Answer":[{"name":"other","type":1,"data":"9.9.9.9"}]`, `"Status":0,"Answer":[{"name":"vpn-api.proton.me","type":5,"data":"vpn-api.proton.me"}]`} {
		if _, e := parseAPIAddresses([]byte(`{"Question":[{"name":"vpn-api.proton.me","type":1}],`+part+"}"), "vpn-api.proton.me"); e == nil {
			t.Fatal(part)
		}
	}
}

func TestDoHGrantIsTemporary(t *testing.T) {
	s := dohGrantScript()
	for _, part := range []string{"timeout 12s", "meta skuid 0 meta mark 28758", "ip daddr @pvpnex_doh tcp dport 443 accept", "{ 1.1.1.1, 9.9.9.9 }"} {
		if !strings.Contains(s, part) {
			t.Error(part)
		}
	}
	p := FirewallPolicy{APIIPs: []net.IP{net.ParseIP("185.159.159.148")}}
	for _, rules := range []string{buildReplaceScriptForPolicy(p), buildPrebootRulesForPolicy(p)} {
		if strings.Contains(rules, "9.9.9.9") || strings.Contains(rules, "1.1.1.1") || strings.Contains(rules, "pvpnex_doh") || strings.Contains(strings.ReplaceAll(rules, "dport 53 drop", ""), "dport 53 ") {
			t.Fatal("bootstrap exception persisted")
		}
	}
}

func TestBootstrapOrderAndFailure(t *testing.T) {
	for _, success := range []int{1, 2, 0} {
		calls := 0
		ips, err := bootstrapWith(context.Background(), func(ctx context.Context, second bool) ([]net.IP, error) {
			calls++
			if second != (calls == 2) {
				t.Fatal("wrong resolver order")
			}
			if calls == success {
				return []net.IP{net.ParseIP("192.0.2.4")}, nil
			}
			return nil, context.DeadlineExceeded
		})
		if (success == 0 && (err == nil || len(ips) != 0 || calls != 2)) || (success != 0 && (err != nil || calls != success || len(ips) != 1)) {
			t.Fatal(success, ips, err, calls)
		}
	}
}

func TestQuad9Wire(t *testing.T) {
	for _, variant := range []string{"ok", "redirect", "truncated", "wrong question", "private", "malformed"} {
		calls := 0
		ips, err := queryQuad9(context.Background(), dohTransport(func(r *http.Request) (*http.Response, error) {
			calls++
			if r.URL.String() != "https://dns.quad9.net/dns-query" || r.Method != "POST" || len(r.Header) != 2 || r.Header.Get("Content-Type") != "application/dns-message" || r.Header.Get("Accept") != "application/dns-message" {
				t.Fatal("unexpected Quad9 request")
			}
			b, _ := io.ReadAll(r.Body)
			var m dnsmessage.Message
			if m.Unpack(b) != nil || len(m.Questions) != 1 || m.Questions[0].Name.String() != "vpn-api.proton.me." || m.Questions[0].Type != dnsmessage.TypeA {
				t.Fatal("wrong question")
			}
			m.Response = true
			a := [4]byte{192, 0, 2, 3}
			code := 200
			switch variant {
			case "redirect":
				code = 302
			case "truncated":
				m.Truncated = true
			case "wrong question":
				m.Questions[0].Type = dnsmessage.TypeAAAA
			case "private":
				a[0] = 10
			}
			m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Class: dnsmessage.ClassINET}, Body: &dnsmessage.AResource{A: a}}}
			wire, e := m.Pack()
			if e != nil {
				t.Fatal(e)
			}
			if variant == "malformed" {
				wire = wire[:3]
			}
			return &http.Response{StatusCode: code, Header: http.Header{"Content-Type": {"application/dns-message"}}, Body: io.NopCloser(strings.NewReader(string(wire)))}, nil
		}))
		if calls != 1 || (variant == "ok") != (err == nil) || (err == nil && (len(ips) != 1 || ips[0].String() != "192.0.2.3")) {
			t.Fatal(variant, ips, err)
		}
	}
}
