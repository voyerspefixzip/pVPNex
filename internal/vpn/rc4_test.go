package vpn

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"pvpnex/internal/api"

	"github.com/vishvananda/netlink"
)

func TestAgentCAAndRenewal(t *testing.T) {
	root, remaining := pem.Decode([]byte(ProtonVPNRootCA))
	cross, _ := pem.Decode(remaining)
	if root == nil || cross == nil {
		t.Fatal("missing CA")
	}
	ca, err := x509.ParseCertificate(root.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	inter, err := x509.ParseCertificate(cross.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if ca.CheckSignatureFrom(ca) != nil || inter.CheckSignatureFrom(ca) != nil {
		t.Fatal("invalid CA chain")
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	if _, err := inter.Verify(x509.VerifyOptions{Roots: pool, CurrentTime: time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		t.Fatal(err)
	}
	if time.Until(inter.NotAfter) < 90*24*time.Hour {
		t.Fatal("refresh Local Agent CA bundle")
	}
	now := time.Now()
	cert := &api.CertificateResponse{RefreshTime: now.Unix(), ExpirationTime: now.Add(time.Hour).Unix()}
	if !renewalDue(cert, now) || renewalDue(cert, now.Add(-time.Minute)) {
		t.Fatal("refresh boundary")
	}
	cert.RefreshTime = 0
	if !renewalDue(cert, now.Add(46*time.Minute)) {
		t.Fatal("expiry safety margin")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if (&LocalAgent{}).waitConnected(ctx, time.Hour) != context.Canceled {
		t.Fatal("cancellation not honored")
	}
}

func TestNetNSPolicyMatch(t *testing.T) {
	if os.Getenv("PVPNEX_NETNS_TEST") != "1" || os.Geteuid() != 0 {
		t.Skip("isolated netns only")
	}
	p := FirewallPolicy{ServerIP: net.ParseIP("192.0.2.3"), Protocol: "smart", AllowDHCPv6: true, LANResolved: true, LANRules: []LANRule{{Interface: "edge0", CIDR: "192.168.3.0/24"}}, APIIPs: []net.IP{net.ParseIP("192.0.2.4")}}
	script := buildReplaceScriptForPolicy(p)
	for _, change := range []string{"", "interface", "port", "prefix", "verdict", "dns"} {
		s := script
		switch change {
		case "interface":
			s = strings.Replace(s, "pvpnex0", "other0", 1)
		case "port":
			s = strings.Replace(s, "51820", "51821", 1)
		case "prefix":
			s = strings.Replace(s, "192.168.3.0/24", "192.168.0.0/16", 1)
		case "dns":
			s = strings.Replace(s, "udp dport 53 drop", "udp dport 54 drop", 1)
		case "verdict":
			s = strings.Replace(s, "udp dport 51820", "udp sport 51820", 1)
		}
		if out, err := runNFTTransaction(s); err != nil {
			t.Fatal(err, string(out))
		}
		if err := VerifyKillSwitchPolicy(p); (err == nil) != (change == "") {
			t.Fatalf("%s: %v", change, err)
		}
	}
}
func TestNetNSForeignRoutesSurvive(t *testing.T) {
	if os.Getenv("PVPNEX_NETNS_TEST") != "1" || os.Geteuid() != 0 {
		t.Skip("isolated netns only")
	}
	ip := func(args string) string {
		t.Helper()
		b, err := exec.Command("ip", strings.Fields(args)...).CombinedOutput()
		if err != nil {
			t.Fatal(err, string(b))
		}
		return string(b)
	}
	ip("link add other0 type dummy")
	ip("link set other0 up")
	ip("route add default dev other0 table 51820")
	ip("rule add priority 40000 fwmark 51820 table 51820")
	ip("rule add priority 40001 table 51820")
	cleanupRules()
	cleanupRoutes()
	if !strings.Contains(ip("route show table 51820"), "other0") || strings.Count(ip("rule show"), "lookup 51820") != 2 {
		t.Fatal("foreign state lost")
	}
	r := netlink.NewRule()
	r.Table = RouteTable
	r.Priority = routeBasePriority
	r.Mark = FWMark
	r.Invert = true
	if ruleIsOurs(r) {
		t.Fatal("unmarked rule")
	}
	r.Protocol = pvpnexProtocol
	if !ruleIsOurs(r) {
		t.Fatal("own rule")
	}
}

func TestNetNSDeletedWireGuard(t *testing.T) {
	if os.Geteuid() != 0 || os.Getenv("PVPNEX_NETNS_TEST") != "1" {
		t.Skip("isolated netns required")
	}
	link := &netlink.Wireguard{LinkAttrs: netlink.LinkAttrs{Name: "wg_removed"}}
	if err := netlink.LinkAdd(link); err != nil {
		t.Fatal(err)
	}
	wg, err := NewWireGuardManager()
	if err != nil {
		t.Fatal(err)
	}
	wg.link, wg.ifIndex = link, link.Index
	if err := netlink.LinkDel(link); err != nil {
		t.Fatal(err)
	}
	c := NewConnection(nil, nil)
	c.wg = wg
	c.lastServer = &api.LogicalServer{Name: "test"}
	c.info.State = StateReconnecting
	// The retry loop observes cancellation only after teardown succeeds.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c.doReconnect(ctx, false)
	if c.State() != StateReconnecting || c.wg != nil {
		t.Fatal("missing link prevented entry into retry loop")
	}
}

func TestDNSBeforeLAN(t *testing.T) {
	p := FirewallPolicy{LANResolved: true, LANRules: []LANRule{{Interface: "edge0", CIDR: "192.168.3.0/24"}}}
	for _, rules := range []string{buildRulesForPolicy(p), buildPrebootRulesForPolicy(p)} {
		for _, chain := range strings.Split(rules, "chain ")[1:] {
			for _, rule := range []string{"udp dport 53 drop", "tcp dport 53 drop", "udp dport 853 drop", "tcp dport 853 drop"} {
				i := strings.Index(chain, rule)
				lan := strings.Index(chain, "192.168.3.0/24 accept")
				if i < 0 || (lan >= 0 && lan < i) || strings.Index(chain, "oifname \"pvpnex0\" accept") > i {
					t.Fatal(rule, chain)
				}
			}
		}
	}
}

func TestNetNSDisableRetryDuringRouteWait(t *testing.T) {
	if os.Geteuid() != 0 || os.Getenv("PVPNEX_NETNS_TEST") != "1" || hasDefaultRoute() {
		t.Skip("isolated netns without a default route required")
	}
	for _, renewal := range []bool{false, true} {
		c := NewConnection(nil, nil)
		c.lastServer = &api.LogicalServer{Name: "test"}
		c.info.State = StateReconnecting
		c.EnableReconnect(true)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		done := make(chan struct{})
		go func() {
			defer close(done)
			c.doReconnect(ctx, renewal)
		}()
		for {
			c.mu.RLock()
			waiting := c.retryCancel != nil
			c.mu.RUnlock()
			if waiting {
				break
			}
			if ctx.Err() != nil {
				t.Fatal("retry never started")
			}
			time.Sleep(time.Millisecond)
		}
		// Simulate a rapid disable/enable before the worker can take mu.
		c.mu.Lock()
		c.retryCancel()
		c.mu.Unlock()
		select {
		case <-done:
			t.Fatal("retry stopped despite enabled preference")
		case <-time.After(20 * time.Millisecond):
		}
		c.EnableReconnect(false)
		select {
		case <-done:
			if c.State() != StateError || ctx.Err() != nil {
				t.Fatal("retry did not stop independently of the monitor")
			}
		case <-ctx.Done():
			t.Fatal("disabling retry did not interrupt the route wait")
		}
	}
}
