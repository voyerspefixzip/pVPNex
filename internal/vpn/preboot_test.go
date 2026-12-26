package vpn

import (
	"net"
	"strings"
	"testing"
)

// The preboot ruleset is loaded by the early-boot oneshot systemd unit
// BEFORE any network interface is brought up. It is rendered from the same
// FirewallPolicy generator as runtime rules, so both are checked here.

func TestBuildPrebootRules_DefaultPolicyIsDrop(t *testing.T) {
	rules := buildPrebootRules(net.ParseIP("1.2.3.4"), []net.IP{net.ParseIP("5.6.7.8")})
	if strings.Count(rules, "policy drop") < 2 {
		t.Errorf("preboot ruleset must have drop policy on output and forward:\n%s", rules)
	}
	if !strings.Contains(rules, "        drop\n") {
		t.Errorf("preboot ruleset has no explicit trailing drop:\n%s", rules)
	}
}

func TestBuildPrebootRules_ContainsTableAndForward(t *testing.T) {
	rules := buildPrebootRules(net.ParseIP("1.2.3.4"), nil)
	if !strings.Contains(rules, "table inet "+tableName) {
		t.Errorf("preboot ruleset missing table %q:\n%s", tableName, rules)
	}
	if !strings.Contains(rules, "chain forward {") ||
		!strings.Contains(rules, "type filter hook forward priority filter; policy drop;") {
		t.Errorf("preboot ruleset missing forward chain:\n%s", rules)
	}
}

func TestBuildPrebootRules_ExcludesPreviousAPIIPs(t *testing.T) {
	apiIPs := []net.IP{
		net.ParseIP("185.159.159.148"),
		net.ParseIP("185.159.158.10"),
	}
	rules := buildPrebootRules(net.ParseIP("1.2.3.4"), apiIPs)
	for _, ip := range apiIPs {
		wanted := ip.String()
		if strings.Contains(rules, wanted) {
			t.Errorf("preboot ruleset retained previous API IP %q:\n%s", wanted, rules)
		}
	}
}

func TestBuildPrebootRules_BakesInServerEndpointPorts(t *testing.T) {
	rules := buildPrebootRules(net.ParseIP("203.0.113.42"), nil)
	if !strings.Contains(rules, "ip daddr 203.0.113.42 udp dport 51820 accept") {
		t.Errorf("preboot ruleset missing pinned WireGuard endpoint:\n%s", rules)
	}
	if !strings.Contains(rules, "ip daddr 203.0.113.42 tcp dport 443 accept") {
		t.Errorf("preboot ruleset missing pinned Stealth endpoint:\n%s", rules)
	}
	if strings.Contains(rules, "ip daddr 203.0.113.42 accept") {
		t.Errorf("preboot ruleset allows server IP on all ports:\n%s", rules)
	}
}

func TestBuildPrebootRules_NoSetReference(t *testing.T) {
	rules := buildPrebootRules(net.ParseIP("1.2.3.4"), []net.IP{net.ParseIP("5.6.7.8")})
	if strings.Contains(rules, "@"+reconnectSet) {
		t.Errorf("preboot ruleset references runtime-only set %q:\n%s", reconnectSet, rules)
	}
}

func TestBuildPrebootRules_DefaultDeniesLANAndScopesDHCP(t *testing.T) {
	rules := buildPrebootRules(net.ParseIP("1.2.3.4"), nil)
	required := []string{
		`oifname "lo" accept`,
		`oifname "pvpnex0" accept`,
		`oifname != "pvpnex0" meta nfproto ipv4 udp sport 68 udp dport 67 ip daddr 255.255.255.255 accept`,
	}
	for _, r := range required {
		if !strings.Contains(rules, r) {
			t.Errorf("preboot ruleset missing %q:\n%s", r, rules)
		}
	}
	for _, forbidden := range []string{
		"ip daddr 10.0.0.0/8 accept",
		"ip daddr 172.16.0.0/12 accept",
		"ip daddr 192.168.0.0/16 accept",
		"udp dport { 67, 68 } accept",
		"udp dport { 546, 547 } accept",
	} {
		if strings.Contains(rules, forbidden) {
			t.Errorf("preboot ruleset contains broad allow %q:\n%s", forbidden, rules)
		}
	}

	policy := FirewallPolicy{
		ServerIP:    net.ParseIP("1.2.3.4"),
		Protocol:    "stealth",
		StealthPort: 8443,
		AllowedLAN:  []string{"192.168.1.0/24"},
		AllowDHCPv6: true,
	}
	policy.LANResolved = true
	policy.LANRules = []LANRule{{Interface: "eth0", CIDR: "192.168.1.0/24"}}
	explicit := buildPrebootRulesForPolicy(policy)
	if strings.Contains(explicit, "192.168.1.0/24") {
		t.Fatal("preboot reused a previous network grant")
	}
	for _, want := range []string{
		`oifname != "pvpnex0" meta nfproto ipv6 udp sport 546 udp dport 547 ip6 daddr { fe80::/10, ff02::1:2 } accept`,
		"ip daddr 1.2.3.4 tcp dport 8443 accept",
	} {
		if !strings.Contains(explicit, want) {
			t.Errorf("explicit preboot policy missing %q:\n%s", want, explicit)
		}
	}
}

func TestBuildPrebootRules_UsesOifname(t *testing.T) {
	rules := buildPrebootRules(net.ParseIP("1.2.3.4"), nil)
	for _, line := range strings.Split(rules, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.Contains(line, "oif \"") && !strings.Contains(line, "oifname") {
			t.Errorf("preboot ruleset uses oif (fails at preboot if iface missing): %q\n%s", line, rules)
		}
	}
}

func TestBuildPrebootRules_NoBroadDNSOrEstablished(t *testing.T) {
	rules := buildPrebootRules(net.ParseIP("1.2.3.4"), nil)
	for _, line := range strings.Split(rules, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.Contains(line, "dport 53 accept") {
			t.Errorf("preboot ruleset has unscoped DNS allow: %q\n%s", line, rules)
		}
		if strings.Contains(line, "ct state established") && !strings.Contains(line, `iifname "`) {
			t.Errorf("preboot ruleset has unscoped ct state established allow: %q\n%s", line, rules)
		}
	}
}
