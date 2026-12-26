package vpn

import (
	"net"
	"strings"
	"testing"
)

// The kill switch is a thin wrapper around `nft -f -`. We can't (and shouldn't)
// shell out to nft in a unit test, but we can verify that the policy generator
// produces a ruleset that drops by default and only allows the narrowly scoped
// traffic we intend to allow.

func TestBuildRules_ContainsServerIPAndPort(t *testing.T) {
	ip := net.ParseIP("203.0.113.42")
	rules := buildRules(ip)
	want := "ip daddr 203.0.113.42 udp dport 51820 accept"
	if !strings.Contains(rules, want) {
		t.Errorf("ruleset does not allow WireGuard server endpoint %q:\n%s", want, rules)
	}
	if strings.Contains(rules, "ip daddr 203.0.113.42 accept") {
		t.Errorf("ruleset still allows the server IP on every protocol/port:\n%s", rules)
	}
}

func TestBuildRules_ContainsInterfaceName(t *testing.T) {
	rules := buildRules(net.ParseIP("1.2.3.4"))
	wanted := `oifname "` + InterfaceName + `" accept`
	if !strings.Contains(rules, wanted) {
		t.Errorf("ruleset does not allow VPN interface %q:\n%s", InterfaceName, rules)
	}
}

func TestBuildRules_ContainsTableAndSet(t *testing.T) {
	rules := buildRules(net.ParseIP("1.2.3.4"))
	if !strings.Contains(rules, "table inet "+tableName) {
		t.Errorf("ruleset missing table %q:\n%s", tableName, rules)
	}
	if !strings.Contains(rules, "set "+reconnectSet+" {") {
		t.Errorf("ruleset missing reconnect set %q:\n%s", reconnectSet, rules)
	}
	if !strings.Contains(rules, "ip daddr @"+reconnectSet+" tcp dport 443 accept") {
		t.Errorf("ruleset does not reference reconnect set on the API port only:\n%s", rules)
	}
}

func TestBuildRules_DefaultPolicyIsDrop(t *testing.T) {
	rules := buildRules(net.ParseIP("1.2.3.4"))
	if !strings.Contains(rules, "policy drop") {
		t.Errorf("chain policy is not drop:\n%s", rules)
	}
	if !strings.Contains(rules, "        drop\n") {
		t.Errorf("explicit trailing drop missing:\n%s", rules)
	}
}

func TestBuildRules_AllowsLoopback(t *testing.T) {
	rules := buildRules(net.ParseIP("1.2.3.4"))
	if !strings.Contains(rules, `oifname "lo" accept`) {
		t.Errorf("ruleset does not allow loopback:\n%s", rules)
	}
}

func TestBuildRules_DefaultDeniesLAN(t *testing.T) {
	rules := buildRules(net.ParseIP("1.2.3.4"))
	for _, cidr := range []string{
		"ip daddr 10.0.0.0/8 accept",
		"ip daddr 172.16.0.0/12 accept",
		"ip daddr 192.168.0.0/16 accept",
	} {
		if strings.Contains(rules, cidr) {
			t.Errorf("default ruleset still contains broad LAN allow %q:\n%s", cidr, rules)
		}
	}
}

func TestBuildRules_AllowedLANIsExplicitAndFiltered(t *testing.T) {
	policy := FirewallPolicy{
		ServerIP:    net.ParseIP("203.0.113.42"),
		Protocol:    "wireguard",
		StealthPort: 443,
		APIPort:     443,
		AllowedLAN:  []string{"192.168.1.0/24", "fd00::/8", "not-a-cidr", "192.168.1.0/24"},
	}
	rules := buildRulesForPolicy(policy)
	if !strings.Contains(rules, "ip daddr 192.168.1.0/24 accept") {
		t.Errorf("explicitly allowed LAN CIDR missing:\n%s", rules)
	}
	if strings.Count(rules, "ip daddr 192.168.1.0/24 accept") != 2 {
		// once in output, once in forward; deduplicated
		t.Errorf("allowed LAN CIDR not deduplicated or missing in one chain:\n%s", rules)
	}
	for _, bad := range []string{"fd00::/8", "not-a-cidr", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"} {
		if strings.Contains(rules, "ip daddr "+bad+" accept") {
			t.Errorf("ruleset contains invalid or non-allowlisted LAN CIDR %q:\n%s", bad, rules)
		}
	}
}

func TestBuildRules_DHCPIsScoped(t *testing.T) {
	rules := buildRules(net.ParseIP("1.2.3.4"))
	if !strings.Contains(rules, `oifname != "pvpnex0" meta nfproto ipv4 udp sport 68 udp dport 67 ip daddr 255.255.255.255 accept`) {
		t.Errorf("ruleset does not allow scoped DHCPv4:\n%s", rules)
	}
	for _, broad := range []string{"udp dport { 67, 68 } accept", "udp dport { 546, 547 } accept", "dport 67 accept\n        drop"} {
		if strings.Contains(rules, broad) {
			t.Errorf("ruleset contains broad DHCP allow %q:\n%s", broad, rules)
		}
	}
	if strings.Contains(rules, "ip6 daddr fe80::/10") {
		t.Errorf("DHCPv6 must be opt-in and absent by default:\n%s", rules)
	}

	policy := FirewallPolicy{ServerIP: net.ParseIP("1.2.3.4"), Protocol: "wireguard", AllowDHCPv6: true}
	rules6 := buildRulesForPolicy(policy)
	want6 := `oifname != "pvpnex0" meta nfproto ipv6 udp sport 546 udp dport 547 ip6 daddr { fe80::/10, ff02::1:2 } accept`
	if !strings.Contains(rules6, want6) {
		t.Errorf("AllowDHCPv6 did not add scoped DHCPv6 rule:\n%s", rules6)
	}
}

func TestBuildRules_NoBroadDNSAllow(t *testing.T) {
	rules := buildRules(net.ParseIP("1.2.3.4"))
	for _, line := range strings.Split(rules, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.Contains(line, "dport 53 accept") {
			t.Errorf("ruleset contains unscoped DNS allow %q:\n%s", line, rules)
		}
	}
}

func TestBuildRules_NoBroadEstablishedAllow(t *testing.T) {
	rules := buildRules(net.ParseIP("1.2.3.4"))
	outStart := strings.Index(rules, "chain output {")
	outEnd := strings.Index(rules[outStart:], "chain forward {")
	if outStart < 0 || outEnd < 0 {
		t.Fatalf("chains missing:\n%s", rules)
	}
	outBody := rules[outStart : outStart+outEnd]
	for _, line := range strings.Split(outBody, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.Contains(trimmed, "ct state established") {
			t.Errorf("output chain contains ct state established accept %q:\n%s", trimmed, outBody)
		}
	}
	// Forward may only use established/related for return traffic entering
	// from the tunnel or an approved LAN interface.
	fwdBody := rules[outStart+outEnd:]
	for _, line := range strings.Split(fwdBody, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || !strings.Contains(trimmed, "ct state established") {
			continue
		}
		if !strings.Contains(trimmed, `iifname "`+InterfaceName+`"`) && !strings.Contains(trimmed, `iifname "`) {
			t.Errorf("forward chain contains unscoped established accept %q", trimmed)
		}
	}
}

func TestBuildRules_ResolvedLANScopedByInterfaceAndReturn(t *testing.T) {
	policy := FirewallPolicy{
		Protocol:    "wireguard",
		APIPort:     443,
		LANResolved: true,
		LANRules:    []LANRule{{Interface: "eth0", CIDR: "192.168.1.0/24"}},
	}
	rules := buildRulesForPolicy(policy)
	for _, want := range []string{
		`oifname "eth0" ip daddr 192.168.1.0/24 accept`,
		`iifname "eth0" ip saddr 192.168.1.0/24 ct state established,related accept`,
		`iifname "pvpnex0" ct state established,related accept`,
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("resolved LAN policy missing %q:\n%s", want, rules)
		}
	}
	if strings.Count(rules, `oifname "eth0" ip daddr 192.168.1.0/24 accept`) != 2 {
		t.Errorf("expected interface-scoped LAN egress in output and forward:\n%s", rules)
	}
	if strings.Contains(rules, "ip daddr 192.168.1.0/24 accept") &&
		!strings.Contains(rules, `ifname "eth0" ip daddr 192.168.1.0/24 accept`) {
		t.Errorf("LAN rule missing interface scope:\n%s", rules)
	}
}

func TestBuildRules_ProtocolAndPortRestrictions(t *testing.T) {
	base := FirewallPolicy{
		ServerIP:    net.ParseIP("203.0.113.42"),
		APIIPs:      []net.IP{net.ParseIP("185.159.159.148")},
		StealthPort: 8443,
		APIPort:     9443,
	}

	wg := buildRulesForPolicy(func() FirewallPolicy { p := base; p.Protocol = "wireguard"; return p }())
	if !strings.Contains(wg, "ip daddr 203.0.113.42 udp dport 51820 accept") {
		t.Errorf("WireGuard policy missing UDP 51820 allow:\n%s", wg)
	}
	if strings.Contains(wg, "ip daddr 203.0.113.42 tcp dport 8443 accept") {
		t.Errorf("WireGuard policy allows Stealth TCP port:\n%s", wg)
	}
	if !strings.Contains(wg, "ip daddr @pvpnex_reconnect tcp dport 9443 accept") {
		t.Errorf("policy does not restrict API to configured TCP port:\n%s", wg)
	}

	st := buildRulesForPolicy(func() FirewallPolicy { p := base; p.Protocol = "stealth"; return p }())
	if !strings.Contains(st, "ip daddr 203.0.113.42 tcp dport 8443 accept") {
		t.Errorf("Stealth policy missing custom TCP port allow:\n%s", st)
	}
	if strings.Contains(st, "ip daddr 203.0.113.42 udp dport 51820 accept") {
		t.Errorf("Stealth policy allows WireGuard UDP port:\n%s", st)
	}

	smart := buildRulesForPolicy(func() FirewallPolicy { p := base; p.Protocol = "smart"; return p }())
	if !strings.Contains(smart, "ip daddr 203.0.113.42 udp dport 51820 accept") ||
		!strings.Contains(smart, "ip daddr 203.0.113.42 tcp dport 8443 accept") {
		t.Errorf("Smart policy must allow both protocol ports:\n%s", smart)
	}
}

func TestBuildRules_IPv6NoLeak(t *testing.T) {
	for _, p := range []FirewallPolicy{
		{ServerIP: net.ParseIP("1.2.3.4"), Protocol: "wireguard"},
		{ServerIP: net.ParseIP("1.2.3.4"), Protocol: "wireguard", AllowDHCPv6: true},
	} {
		rules := buildRulesForPolicy(p)
		forbidden := []string{
			"ip6 daddr ::/0 accept",
			"ip6 nexthdr tcp accept",
			"ip6 daddr 2000::/3 accept",
		}
		for _, f := range forbidden {
			if strings.Contains(rules, f) {
				t.Errorf("ruleset contains suspicious v6 accept %q:\n%s", f, rules)
			}
		}
	}
}

func TestBuildRules_HasForwardChain(t *testing.T) {
	rules := buildRules(net.ParseIP("1.2.3.4"))
	if !strings.Contains(rules, "chain forward {") {
		t.Errorf("ruleset missing forward chain:\n%s", rules)
	}
	if !strings.Contains(rules, "type filter hook forward priority filter; policy drop;") {
		t.Errorf("forward chain missing or wrong hook/policy:\n%s", rules)
	}
}

func TestBuildRules_ForwardChainMinimal(t *testing.T) {
	policy := FirewallPolicy{
		ServerIP:   net.ParseIP("203.0.113.42"),
		APIIPs:     []net.IP{net.ParseIP("185.159.159.148")},
		Protocol:   "wireguard",
		AllowedLAN: []string{"192.168.1.0/24"},
	}
	rules := buildRulesForPolicy(policy)
	fwdStart := strings.Index(rules, "chain forward {")
	if fwdStart < 0 {
		t.Fatalf("forward chain not present:\n%s", rules)
	}
	end := strings.Index(rules[fwdStart:], "\n    }")
	if end < 0 {
		t.Fatalf("forward chain not terminated:\n%s", rules[fwdStart:])
	}
	fwdBody := rules[fwdStart : fwdStart+end]

	for _, required := range []string{
		`oifname "` + InterfaceName + `" accept`,
		`iifname "` + InterfaceName + `" ct state established,related accept`,
		`ip daddr 192.168.1.0/24 accept`,
		"drop",
	} {
		if !strings.Contains(fwdBody, required) {
			t.Errorf("forward chain missing %q:\n%s", required, fwdBody)
		}
	}
	for _, forbidden := range []string{
		"203.0.113.42",
		"@" + reconnectSet,
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"udp dport",
	} {
		if strings.Contains(strings.NewReplacer("udp dport 53 drop", "", "udp dport 853 drop", "").Replace(fwdBody), forbidden) {
			t.Errorf("forward chain contains forbidden broad/direct exception %q:\n%s", forbidden, fwdBody)
		}
	}
}

func TestBuildRules_StableAcrossServerIPs(t *testing.T) {
	a := buildRules(net.ParseIP("10.11.12.13"))
	b := buildRules(net.ParseIP("203.0.113.254"))

	stripServerLine := func(s string) string {
		var out []string
		for _, line := range strings.Split(s, "\n") {
			if strings.Contains(line, "ip daddr 10.11.12.13") ||
				strings.Contains(line, "ip daddr 203.0.113.254") {
				continue
			}
			out = append(out, line)
		}
		return strings.Join(out, "\n")
	}
	if stripServerLine(a) != stripServerLine(b) {
		t.Errorf("ruleset structure differs between server IPs (only the\nserver-IP line should vary)")
	}
}

func TestBuildReplaceScript_AtomicTableSwapSeedsAPIIPs(t *testing.T) {
	script := buildReplaceScript(
		net.ParseIP("203.0.113.42"),
		[]net.IP{net.ParseIP("185.159.159.148"), net.ParseIP("2001:db8::1"), net.ParseIP("185.159.159.148")},
	)

	addIdx := strings.Index(script, "add table inet "+tableName)
	delIdx := strings.Index(script, "delete table inet "+tableName)
	defIdx := strings.Index(script, "table inet "+tableName+" {")
	if addIdx < 0 || delIdx < 0 || defIdx < 0 {
		t.Fatalf("replace script missing add/delete/definition:\n%s", script)
	}
	if !(addIdx < delIdx && delIdx < defIdx) {
		t.Errorf("replace script ordering is not add -> delete -> define:\n%s", script)
	}
	if strings.Count(script, "delete table") != 1 {
		t.Errorf("replace script has more than one delete table command:\n%s", script)
	}
	if !strings.Contains(script, "elements = { 185.159.159.148 }") {
		t.Errorf("replace script does not seed deduplicated IPv4 API IPs in the set:\n%s", script)
	}
	if strings.Contains(script, "2001:db8::1") {
		t.Errorf("replace script seeded an IPv6 address into the ipv4_addr set:\n%s", script)
	}
	if strings.Index(script, "set "+reconnectSet) > strings.Index(script, "ip daddr @"+reconnectSet) {
		t.Errorf("connect set referenced before definition:\n%s", script)
	}
}

func TestBuildReplaceScript_NoAPIIPsStillValid(t *testing.T) {
	script := buildReplaceScriptForPolicy(FirewallPolicy{Protocol: "smart"})
	if strings.Contains(script, "elements = {") {
		t.Errorf("empty API list should not emit an empty elements clause:\n%s", script)
	}
	if strings.Contains(script, "ip daddr  accept") {
		t.Errorf("nil server IP produced a malformed rule:\n%s", script)
	}
	if strings.Contains(script, "ip daddr @") && !strings.Contains(script, "tcp dport 443") {
		t.Errorf("API set rule missing port restriction:\n%s", script)
	}
}

func TestBuildRefreshScript_AtomicReplaceAndDedup(t *testing.T) {
	script := buildRefreshScript([]net.IP{
		net.ParseIP("185.159.159.148"),
		net.ParseIP("185.159.158.10"),
		net.ParseIP("185.159.159.148"),
	})
	flushIdx := strings.Index(script, "flush set inet "+tableName+" "+reconnectSet)
	addIdx := strings.Index(script, "add element inet "+tableName+" "+reconnectSet)
	if flushIdx < 0 || addIdx < 0 || flushIdx > addIdx {
		t.Fatalf("refresh script must flush then re-add in one script:\n%s", script)
	}
	if strings.Count(script, "185.159.159.148") != 1 {
		t.Errorf("refresh script did not deduplicate IPs:\n%s", script)
	}
	if got := buildRefreshScript(nil); got != "" {
		t.Errorf("empty refresh should be a no-op, got %q", got)
	}
}

func TestBuildRules_NoBootstrapDNS(t *testing.T) {
	policy := FirewallPolicy{ServerIP: net.ParseIP("203.0.113.42"), Protocol: "wireguard"}
	for _, rules := range []string{buildRulesForPolicy(policy), buildPrebootRulesForPolicy(policy)} {
		if strings.Contains(rules, "bootstrap_dns") || strings.Contains(strings.ReplaceAll(rules, "dport 53 drop", ""), "dport 53 ") {
			t.Fatalf("unexpected off-tunnel DNS grant:\n%s", rules)
		}
	}
}

func TestVerifyKillSwitchJSON_RequiresBothDropChains(t *testing.T) {
	valid := `{"nftables":[
		{"table":{"family":"inet","name":"pvpnex_killswitch"}},
		{"chain":{"family":"inet","table":"pvpnex_killswitch","name":"output","type":"filter","hook":"output","prio":0,"policy":"drop"}},
		{"chain":{"family":"inet","table":"pvpnex_killswitch","name":"forward","type":"filter","hook":"forward","prio":0,"policy":"drop"}}
	]}`
	if err := verifyKillSwitchJSON([]byte(valid)); err != nil {
		t.Fatalf("valid table rejected: %v", err)
	}

	badCases := map[string]string{
		"missing forward": `{"nftables":[
			{"chain":{"family":"inet","table":"pvpnex_killswitch","name":"output","type":"filter","hook":"output","policy":"drop"}}
		]}`,
		"output accept": `{"nftables":[
			{"chain":{"family":"inet","table":"pvpnex_killswitch","name":"output","type":"filter","hook":"output","policy":"accept"}},
			{"chain":{"family":"inet","table":"pvpnex_killswitch","name":"forward","type":"filter","hook":"forward","policy":"drop"}}
		]}`,
		"forward accept": `{"nftables":[
			{"chain":{"family":"inet","table":"pvpnex_killswitch","name":"output","type":"filter","hook":"output","policy":"drop"}},
			{"chain":{"family":"inet","table":"pvpnex_killswitch","name":"forward","type":"filter","hook":"forward","policy":"accept"}}
		]}`,
		"wrong hook": `{"nftables":[
			{"chain":{"family":"inet","table":"pvpnex_killswitch","name":"output","type":"filter","hook":"input","policy":"drop"}},
			{"chain":{"family":"inet","table":"pvpnex_killswitch","name":"forward","type":"filter","hook":"forward","policy":"drop"}}
		]}`,
		"wrong table": `{"nftables":[
			{"chain":{"family":"inet","table":"other","name":"output","type":"filter","hook":"output","policy":"drop"}},
			{"chain":{"family":"inet","table":"other","name":"forward","type":"filter","hook":"forward","policy":"drop"}}
		]}`,
	}
	for name, payload := range badCases {
		if err := verifyKillSwitchJSON([]byte(payload)); err == nil {
			t.Errorf("%s: expected verification error", name)
		}
	}
	if err := verifyKillSwitchJSON([]byte("not json")); err == nil {
		t.Error("invalid JSON accepted")
	}
}

func TestVerifyKillSwitchJSONPolicy_ChecksRulesSetAndPriority(t *testing.T) {
	policy := FirewallPolicy{
		Protocol: "wireguard",
		APIPort:  443,
		APIIPs:   []net.IP{net.ParseIP("185.159.159.148")},
	}
	rule := func(chain string, accept bool, conditional bool) string {
		if accept {
			if conditional {
				return `{"rule":{"family":"inet","table":"pvpnex_killswitch","chain":"` + chain + `","handle":1,"expr":[{"match":{}},{"accept":null}]}}`
			}
			return `{"rule":{"family":"inet","table":"pvpnex_killswitch","chain":"` + chain + `","handle":1,"expr":[{"accept":null}]}}`
		}
		return `{"rule":{"family":"inet","table":"pvpnex_killswitch","chain":"` + chain + `","handle":2,"expr":[{"drop":null}]}}`
	}
	build := func(outputAccepts, forwardAccepts int, includeUnconditional bool) string {
		parts := []string{
			`{"table":{"family":"inet","name":"pvpnex_killswitch"}}`,
			`{"set":{"family":"inet","table":"pvpnex_killswitch","name":"pvpnex_reconnect","type":"ipv4_addr","elem":[{"elem":{"val":"185.159.159.148"}}]}}`,
			`{"chain":{"family":"inet","table":"pvpnex_killswitch","name":"output","type":"filter","hook":"output","prio":0,"policy":"drop"}}`,
			`{"chain":{"family":"inet","table":"pvpnex_killswitch","name":"forward","type":"filter","hook":"forward","prio":0,"policy":"drop"}}`,
		}
		for i := 0; i < outputAccepts; i++ {
			parts = append(parts, rule("output", true, !(includeUnconditional && i == 0)))
		}
		for range 5 {
			parts = append(parts, rule("output", false, false))
		}
		for i := 0; i < forwardAccepts; i++ {
			parts = append(parts, rule("forward", true, true))
		}
		for range 5 {
			parts = append(parts, rule("forward", false, false))
		}
		return `{"nftables":[` + strings.Join(parts, ",") + `]}`
	}

	valid := build(4, 2, false)
	if verifyKillSwitchJSONPolicy([]byte(valid), policy) == nil {
		t.Fatal("empty match accepted as a policy")
	}
	if err := verifyKillSwitchJSONStructure([]byte(valid), policy); err != nil {
		t.Fatalf("valid policy rejected: %v", err)
	}
	if err := verifyKillSwitchJSONStructure([]byte(build(3, 2, false)), policy); err == nil {
		t.Error("wrong output rule count accepted")
	}
	if err := verifyKillSwitchJSONStructure([]byte(build(4, 3, false)), policy); err == nil {
		t.Error("wrong forward rule count accepted")
	}
	if err := verifyKillSwitchJSONStructure([]byte(build(4, 2, true)), policy); err == nil {
		t.Error("unconditional accept rule accepted")
	}
	counterOnly := strings.Replace(valid, `{"match":{}}`, `{"counter":null}`, 1)
	if err := verifyKillSwitchJSONStructure([]byte(counterOnly), policy); err == nil {
		t.Fatal("counter was mistaken for an accept condition")
	}
	wrongIP := FirewallPolicy{Protocol: "wireguard", APIPort: 443, APIIPs: []net.IP{net.ParseIP("203.0.113.9")}}
	if err := verifyKillSwitchJSONStructure([]byte(valid), wrongIP); err == nil {
		t.Error("wrong API IP in reconnect set accepted")
	}
	badPrio := strings.Replace(valid, `"name":"output","type":"filter","hook":"output","prio":0`, `"name":"output","type":"filter","hook":"output","prio":10`, 1)
	if err := verifyKillSwitchJSONStructure([]byte(badPrio), policy); err == nil {
		t.Error("wrong chain priority accepted")
	}
}

func TestBuildDeleteScript_IdempotentWhenTableMissing(t *testing.T) {
	script := buildDeleteScript()
	if !strings.Contains(script, "add table inet "+tableName) ||
		!strings.Contains(script, "delete table inet "+tableName) {
		t.Errorf("delete script must add-then-delete so a missing table is not an error:\n%s", script)
	}
}
