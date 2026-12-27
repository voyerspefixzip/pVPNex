package vpn

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/url"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	tableName    = "pvpnex_killswitch"
	reconnectSet = "pvpnex_reconnect" // named set of pre-resolved Proton API IPs

	// nftCommandTimeout bounds a single nft transaction. nft is local kernel
	// work, so a long stall means something is badly wrong; fail the
	// operation instead of hanging the connect / reconnect path forever.
	nftCommandTimeout = 10 * time.Second

	// wireGuardPort is the only UDP destination allowed to a VPN server.
	wireGuardPort = 51820
	// stealthDefaultPort is the TCP port used by Stealth when the client
	// config does not provide a server-specific port.
	stealthDefaultPort = 443
	// apiDefaultPort is used when the API base URL has no explicit port.
	apiDefaultPort = 443
)

// LANRule is one concrete, currently directly-connected route approved for
// LAN access, including the physical interface it must leave through.
type LANRule struct {
	Interface string `json:"interface"`
	CIDR      string `json:"cidr"`
}

// FirewallPolicy is the complete input to the nftables policy generator.
// Both the preboot ruleset and the runtime ruleset are rendered from this
// same structure so they cannot drift apart.
type FirewallPolicy struct {
	ServerIP    net.IP
	APIIPs      []net.IP
	Protocol    string // "wireguard", "stealth", "smart" (both), or "" (both)
	StealthPort int    // TCP port for Stealth (0 -> 443)
	APIPort     int    // TCP port for Proton API (0 -> 443)
	AllowedLAN  []string
	AllowDHCPv6 bool

	// LANResolved records that LANRules were generated from actual directly
	// connected non-tunnel routes matching AllowedLAN. When false, AllowedLAN
	// is used only for pure policy-generator tests.
	LANResolved bool      `json:"lan_resolved,omitempty"`
	LANRules    []LANRule `json:"lan_rules,omitempty"`
}

// KillSwitch manages nftables rules that block all non-VPN traffic.
type KillSwitch struct {
	mu      sync.Mutex
	enabled bool
	// lastPolicy is retained so the persisted preboot ruleset can be
	// rewritten after API IP refreshes without the caller having to keep a
	// second copy of the firewall configuration.
	lastPolicy FirewallPolicy
}

// NewKillSwitch creates a kill switch manager.
func NewKillSwitch() (*KillSwitch, error) {
	// Verify nft is available
	if _, err := exec.LookPath("nft"); err != nil {
		return nil, fmt.Errorf("nft not found: %w (is nftables installed?)", err)
	}
	return &KillSwitch{}, nil
}

// runNFTTransaction hands script to `nft -f -`. Commands in one script are
// applied by nftables as a single atomic transaction: either every command
// succeeds or the kernel keeps the previous ruleset.
func runNFTTransaction(script string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), nftCommandTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("%w", err)
	}
	return out, nil
}

// uniqueIPv4 returns the deduplicated IPv4 strings from ips in input order.
// The reconnect set is ipv4_addr only; IPv6 or malformed entries are skipped.
func uniqueIPv4(ips []net.IP) []string {
	seen := make(map[string]struct{}, len(ips))
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		v4 := ip.To4()
		if v4 == nil {
			continue
		}
		s := v4.String()
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

// normalizedLANCIDRs canonicalizes private and link-local prefixes only.
func normalizedLANCIDRs(cidrs []string) []string {
	seen := make(map[string]struct{}, len(cidrs))
	out := make([]string, 0, len(cidrs))
	for _, raw := range cidrs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		_, network, err := net.ParseCIDR(raw)
		if err != nil || !privatePrefix(network) {
			continue
		}
		s := network.String()
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func (p FirewallPolicy) normalized() FirewallPolicy {
	p.StealthPort = normalizePort(p.StealthPort, stealthDefaultPort)
	p.APIPort = normalizePort(p.APIPort, apiDefaultPort)
	p.AllowedLAN = normalizedLANCIDRs(p.AllowedLAN)
	return p
}

func normalizePort(port, fallback int) int {
	if port <= 0 || port > 65535 {
		return fallback
	}
	return port
}

func (p FirewallPolicy) allowsUDP() bool {
	return p.Protocol == "wireguard" || p.Protocol == "smart" || p.Protocol == ""
}

func (p FirewallPolicy) allowsTCP() bool {
	return p.Protocol == "stealth" || p.Protocol == "smart" || p.Protocol == ""
}

// runtimeServerRules renders the server endpoint rules for the output chain.
func (p FirewallPolicy) runtimeServerRules(indent string) string {
	var b strings.Builder
	if v4 := p.ServerIP.To4(); v4 != nil {
		if p.allowsUDP() {
			fmt.Fprintf(&b, "%sip daddr %s udp dport %d accept\n", indent, v4.String(), wireGuardPort)
		}
		if p.allowsTCP() {
			fmt.Fprintf(&b, "%sip daddr %s tcp dport %d accept\n", indent, v4.String(), p.StealthPort)
		}
	}
	return b.String()
}

// bakedServerRules renders the same server rules for the preboot file, where
// the reconnect set cannot be referenced.
func (p FirewallPolicy) bakedServerRules(indent string) string {
	return p.runtimeServerRules(indent)
}

func (p FirewallPolicy) runtimeAPIRules(indent string) string {
	return fmt.Sprintf("%sip daddr @%s tcp dport %d accept\n", indent, reconnectSet, p.APIPort)
}

func (p FirewallPolicy) lanRules(indent string) string {
	var b strings.Builder
	if p.LANResolved {
		for _, r := range p.LANRules {
			if r.Interface != "" {
				fmt.Fprintf(&b, "%soifname %q %s daddr %s accept\n", indent, r.Interface, lanFamily(r.CIDR), r.CIDR)
			} else {
				fmt.Fprintf(&b, "%s%s daddr %s accept\n", indent, lanFamily(r.CIDR), r.CIDR)
			}
		}
		return b.String()
	}
	for _, cidr := range p.AllowedLAN {
		fmt.Fprintf(&b, "%s%s daddr %s accept\n", indent, lanFamily(cidr), cidr)
	}
	return b.String()
}

// forwardLANRules emits egress-to-approved-LAN rules plus the matching
// conntrack-limited return path from that LAN interface back to forwarded
// clients. Return traffic is only accepted when it belongs to an existing
// connection and arrives on the approved physical interface from the
// approved subnet.
func (p FirewallPolicy) forwardLANRules(indent string) string {
	var b strings.Builder
	if p.LANResolved {
		for _, r := range p.LANRules {
			if r.Interface == "" {
				fmt.Fprintf(&b, "%s%s daddr %s accept\n", indent, lanFamily(r.CIDR), r.CIDR)
				continue
			}
			fmt.Fprintf(&b, "%soifname %q %s daddr %s accept\n", indent, r.Interface, lanFamily(r.CIDR), r.CIDR)
			fmt.Fprintf(&b, "%siifname %q %s saddr %s ct state established,related accept\n", indent, r.Interface, lanFamily(r.CIDR), r.CIDR)
		}
		return b.String()
	}
	return p.lanRules(indent)
}

func (p FirewallPolicy) dhcpRules(indent string) string {
	var b strings.Builder
	b.WriteString(p.discoveryRules(indent))
	// DHCPv4 client-to-server messages only: IPv4, non-tunnel egress,
	// source port 68 -> destination port 67, limited to broadcast.
	// Replies arrive on the input path and are not filtered by this table.
	fmt.Fprintf(&b, "%soifname != \"%s\" meta nfproto ipv4 udp sport 68 udp dport 67 ip daddr 255.255.255.255 accept\n", indent, InterfaceName)
	if p.AllowDHCPv6 {
		// DHCPv6 is opt-in: non-tunnel egress, client source 546 -> server
		// destination 547, limited to link-local servers and the all-DHCP
		// servers multicast address used for initial Solicit messages.
		fmt.Fprintf(&b, "%soifname != \"%s\" meta nfproto ipv6 udp sport 546 udp dport 547 ip6 daddr { fe80::/10, ff02::1:2 } accept\n", indent, InterfaceName)
	}
	return b.String()
}

func (p FirewallPolicy) runtimeLANRules(indent string) string { return p.lanRules(indent) }

// buildReplaceScript creates an nft script that atomically replaces the whole
// pvpnex_killswitch table, including both chains and the seeded reconnect set.
//
// "add table" first makes the following "delete table" succeed whether the
// table existed or not. All three operations plus the new table definition
// live in one nft transaction, so no packet can observe a state where the old
// table has been removed and the new one is not yet active. If any part of
// the script is rejected, nft aborts the transaction and the previous policy
// stays in force.
func buildReplaceScript(serverIP net.IP, apiIPs []net.IP) string {
	return buildReplaceScriptForPolicy(FirewallPolicy{
		ServerIP:    serverIP,
		APIIPs:      apiIPs,
		Protocol:    "wireguard",
		StealthPort: stealthDefaultPort,
		APIPort:     apiDefaultPort,
	})
}

func buildReplaceScriptForPolicy(p FirewallPolicy) string {
	p = p.normalized()
	var b strings.Builder
	fmt.Fprintf(&b, "# Atomic replacement of the pVPNex kill switch table.\n")
	fmt.Fprintf(&b, "add table inet %s\n", tableName)
	fmt.Fprintf(&b, "delete table inet %s\n", tableName)
	b.WriteString(buildRulesForPolicy(p))
	return b.String()
}

// buildDeleteScript removes the table without failing when it does not exist
// yet. The two commands are one transaction as well.
func buildDeleteScript() string {
	return fmt.Sprintf("add table inet %s\ndelete table inet %s\n", tableName, tableName)
}

const deleteUpgradeGuard = `add table inet pvpnex_upgrade
delete table inet pvpnex_upgrade
`

// GuardUpgrade runs in the host network namespace before stopping an older
// daemon. Its non-strict teardown can delete the entire normal table.
func GuardUpgrade() error {
	const script = deleteUpgradeGuard + `add table inet pvpnex_upgrade
add chain inet pvpnex_upgrade output { type filter hook output priority -10; policy drop; }
add chain inet pvpnex_upgrade forward { type filter hook forward priority -10; policy drop; }
add rule inet pvpnex_upgrade output oifname lo accept
`
	if out, err := runNFTTransaction(script); err != nil {
		return fmt.Errorf("install upgrade protection: %w: %s", err, out)
	}
	return nil
}

// FinishUpgrade runs only in the replacement daemon, before bootstrap.
func FinishUpgrade() error {
	if out, err := runNFTTransaction(deleteUpgradeGuard); err != nil {
		return fmt.Errorf("release upgrade protection: %w: %s", err, out)
	}
	return nil
}

// buildRefreshScript atomically replaces the reconnect set contents. Flushing
// and re-adding in the same transaction prevents both stale addresses being
// kept forever and a temporary empty set breaking reconnect API access.
func buildRefreshScript(ips []net.IP) string {
	addrs := uniqueIPv4(ips)
	if len(addrs) == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "flush set inet %s %s\n", tableName, reconnectSet)
	fmt.Fprintf(&b, "add element inet %s %s { %s }\n", tableName, reconnectSet, strings.Join(addrs, ", "))
	return b.String()
}

// EnablePolicy activates the kill switch using the full firewall policy. The
// replacement is atomic: the old table is never deleted outside the
// transaction, and a failed nft apply leaves the previous policy active.
func (ks *KillSwitch) EnablePolicy(policy FirewallPolicy) error {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	return ks.enablePolicyLocked(policy)
}

// resolveFirewallLANGrants converts the configured allowed_lan CIDR list
// into concrete rules for routes that are actually present and directly
// connected on a non-tunnel interface right now. This keeps nftables aligned
// with the routing snapshot after network changes and prevents allowing a
// destination merely because it appears in config.
func resolveFirewallLANGrants(policy FirewallPolicy) FirewallPolicy {
	policy.LANRules = nil
	policy.LANResolved = true
	routes, err := directLANRoutes(parseAllowedLANCIDRs(policy.AllowedLAN))
	if err != nil {
		log.Printf("kill switch: %v (LAN blocked)", err)
		return policy
	}
	seen := make(map[LANRule]bool)
	for _, r := range routes {
		rule := LANRule{Interface: r.name, CIDR: r.route.Dst.String()}
		if !seen[rule] {
			policy.LANRules = append(policy.LANRules, rule)
			seen[rule] = true
		}
	}
	return policy
}

func (ks *KillSwitch) enablePolicyLocked(policy FirewallPolicy) error {
	firewallWriter.Lock()
	defer firewallWriter.Unlock()
	policy = resolveFirewallLANGrants(policy.normalized())

	// Persist the next boot policy before swapping the runtime table. If the
	// host loses power after this point, the preboot unit still has a marker
	// and ruleset to load. Failure here does not skip the runtime apply:
	// the active table must still be installed when possible.
	persistErr := recordPersistence(WritePrebootPolicy(policy))

	script := buildReplaceScriptForPolicy(policy)
	if out, err := runNFTTransaction(script); err != nil {
		if persistErr != nil {
			return fmt.Errorf("nft atomic apply failed (previous policy preserved): %w: %s (preboot persistence: %v)", err, strings.TrimSpace(string(out)), persistErr)
		}
		return fmt.Errorf("nft atomic apply failed (previous policy preserved): %w: %s", err, strings.TrimSpace(string(out)))
	}

	ks.enabled = true
	ks.lastPolicy = policy
	firewallWriter.active = &policy

	// The runtime table is active, but the caller must still report a
	// preboot persistence failure as an error.
	if persistErr != nil {
		return fmt.Errorf("runtime policy applied but preboot persistence failed: %w", persistErr)
	}

	return nil
}

// Enable keeps the original call shape for callers that only have a server
// IP and API IPs. It uses the minimal policy: WireGuard UDP 51820, API TCP
// 443, no LAN access unless configured through EnablePolicy.
func (ks *KillSwitch) Enable(serverIP net.IP, apiIPs []net.IP) error {
	return ks.EnablePolicy(FirewallPolicy{
		ServerIP:    serverIP,
		APIIPs:      apiIPs,
		Protocol:    "wireguard",
		StealthPort: stealthDefaultPort,
		APIPort:     apiDefaultPort,
	})
}

// WritePreboot rewrites the persisted preboot ruleset using the last policy
// and the latest API IPs.
func (ks *KillSwitch) WritePreboot() error {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	firewallWriter.Lock()
	defer firewallWriter.Unlock()
	if !ks.enabled {
		return nil
	}
	return recordPersistence(WritePrebootPolicy(ks.lastPolicy))
}

// DisableRuntime removes the runtime nftables table but keeps the persisted
// kill-switch preference/state for the next boot or daemon start. Used by
// normal tunnel teardown in non-strict mode.
func (ks *KillSwitch) DisableRuntime() error {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	firewallWriter.Lock()
	defer firewallWriter.Unlock()

	if out, err := runNFTTransaction(buildDeleteScript()); err != nil {
		return fmt.Errorf("nft delete table failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	firewallWriter.active = nil
	ks.enabled = false
	return nil
}

// Disable removes the kill switch rules and clears the persisted preboot
// state. This is called when the user explicitly disables the kill switch.
func (ks *KillSwitch) Disable() error {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	firewallWriter.Lock()
	defer firewallWriter.Unlock()

	if out, err := runNFTTransaction(buildDeleteScript()); err != nil {
		return fmt.Errorf("nft delete table failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	firewallWriter.active = nil
	ks.enabled = false

	// Clear the preboot state flag so the next reboot does not reinstate
	// the kill switch. The ruleset file is kept on disk for audit.
	if err := recordPersistence(ClearPrebootKillSwitch()); err != nil {
		return fmt.Errorf("clear preboot state: %w", err)
	}
	return nil
}

// DisableKillSwitch is the explicit unprotect operation used by the daemon
// when no live connection object exists (for example, kill switch disabled
// from settings while disconnected). It removes the runtime table and clears
// the persisted boot-time protection preference.
func DisableKillSwitch() error {
	return disableKillSwitch(buildDeleteScript())
}

func disableKillSwitch(script string) error {
	firewallWriter.Lock()
	defer firewallWriter.Unlock()
	if out, err := runNFTTransaction(script); err != nil {
		return fmt.Errorf("nft delete table failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	firewallWriter.active = nil
	if err := recordPersistence(ClearPrebootKillSwitch()); err != nil {
		return fmt.Errorf("clear preboot state: %w", err)
	}
	return nil
}

// DisableKillSwitchRuntime removes the runtime nftables table but keeps the
// persisted boot-time preference marker. Used by explicit non-strict
// disconnect/stop when there is no live Connection object holding the rules.
func DisableKillSwitchRuntime() error {
	firewallWriter.Lock()
	defer firewallWriter.Unlock()
	if out, err := runNFTTransaction(buildDeleteScript()); err != nil {
		return fmt.Errorf("nft delete table failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	firewallWriter.active = nil
	return nil
}

// ApplyStartupKillSwitch installs the policy during daemon startup, repairing
// whatever boot-time state was found (missing table, stale preboot rules, or
// policy changed since the last connect). It is fail-closed: an nft failure
// is returned to the caller instead of continuing unprotected.
func ApplyStartupKillSwitch(policy FirewallPolicy) error {
	if _, err := exec.LookPath("nft"); err != nil {
		return fmt.Errorf("nft not found: %w (kill switch is enabled; install nftables or disable killswitch)", err)
	}
	ks := &KillSwitch{}
	if err := ks.EnablePolicy(policy); err != nil {
		return err
	}
	if err := VerifyKillSwitchPolicy(ks.Policy()); err != nil {
		return fmt.Errorf("post-startup verification failed: %w", err)
	}
	return nil
}

// IsEnabled returns whether the kill switch is active.
func (ks *KillSwitch) IsEnabled() bool {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	return ks.enabled
}

// Policy returns a copy of the last successfully applied policy.
func (ks *KillSwitch) Policy() FirewallPolicy {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	p := ks.lastPolicy
	p.APIIPs = append([]net.IP(nil), p.APIIPs...)
	p.AllowedLAN = append([]string(nil), p.AllowedLAN...)
	p.LANRules = append([]LANRule(nil), p.LANRules...)
	return p
}

// Verify checks that the kill switch table is actually present in the
// running nftables ruleset. It parses `nft -j list table` and verifies each
// required chain's family/table/type/hook/policy individually instead of
// searching for a single "policy drop" string somewhere in the output.
func VerifyKillSwitch() error {
	ctx, cancel := context.WithTimeout(context.Background(), nftCommandTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "nft", "-j", "list", "table", "inet", tableName)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("kill switch table %q not loaded: %w: %s", tableName, err, strings.TrimSpace(string(output)))
	}
	if err := verifyKillSwitchJSON(output); err != nil {
		return fmt.Errorf("kill switch table %q verification failed: %w", tableName, err)
	}
	return nil
}

// VerifyKillSwitchPolicy verifies the live table against the complete
// expected policy: chain hook/type/policy/priority, reconnect set type and
// exact API IP elements, ordered matches and verdicts. It also
// rejects any unconditional accept rule in either filter chain.
func VerifyKillSwitchPolicy(policy FirewallPolicy) error {
	ctx, cancel := context.WithTimeout(context.Background(), nftCommandTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "nft", "-j", "list", "table", "inet", tableName)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("kill switch table %q not loaded: %w: %s", tableName, err, strings.TrimSpace(string(output)))
	}
	if err := verifyKillSwitchJSONPolicy(output, policy); err != nil {
		return fmt.Errorf("kill switch table %q policy verification failed: %w", tableName, err)
	}
	return nil
}

type nftChainJSON struct {
	Family string `json:"family"`
	Table  string `json:"table"`
	Name   string `json:"name"`
	Type   string `json:"type"`
	Hook   string `json:"hook"`
	Prio   int    `json:"prio"`
	Policy string `json:"policy"`
}

type nftRuleJSON struct {
	Family string                       `json:"family"`
	Table  string                       `json:"table"`
	Chain  string                       `json:"chain"`
	Handle int                          `json:"handle"`
	Expr   []map[string]json.RawMessage `json:"expr"`
}

type nftSetJSON struct {
	Family string          `json:"family"`
	Table  string          `json:"table"`
	Name   string          `json:"name"`
	Type   string          `json:"type"`
	Elem   json.RawMessage `json:"elem"`
}

type nftEntryJSON struct {
	Chain *nftChainJSON `json:"chain"`
	Rule  *nftRuleJSON  `json:"rule"`
	Set   *nftSetJSON   `json:"set"`
}

type nftListJSON struct {
	Nftables []nftEntryJSON `json:"nftables"`
}

func parseNFTList(data []byte) (nftListJSON, map[string]nftChainJSON, error) {
	var doc nftListJSON
	if err := json.Unmarshal(data, &doc); err != nil {
		return doc, nil, fmt.Errorf("parse nft JSON: %w", err)
	}
	chains := make(map[string]nftChainJSON)
	for _, e := range doc.Nftables {
		if e.Chain != nil {
			chains[e.Chain.Name] = *e.Chain
		}
	}
	for _, name := range []string{"output", "forward"} {
		ch, ok := chains[name]
		if !ok {
			return doc, nil, fmt.Errorf("chain %q missing", name)
		}
		if ch.Family != "inet" || ch.Table != tableName {
			return doc, nil, fmt.Errorf("chain %q is in %s/%s, want inet/%s", name, ch.Family, ch.Table, tableName)
		}
		if ch.Type != "filter" || ch.Hook != name {
			return doc, nil, fmt.Errorf("chain %q has type=%q hook=%q, want filter/%s", name, ch.Type, ch.Hook, name)
		}
		if ch.Prio != 0 {
			return doc, nil, fmt.Errorf("chain %q priority=%d, want 0", name, ch.Prio)
		}
		if ch.Policy != "drop" {
			return doc, nil, fmt.Errorf("chain %q policy=%q, want drop", name, ch.Policy)
		}
	}
	return doc, chains, nil
}

// verifyKillSwitchJSON validates the structural JSON emitted by
// `nft -j list table inet pvpnex_killswitch`.
func verifyKillSwitchJSON(data []byte) error {
	_, _, err := parseNFTList(data)
	return err
}

func collectJSONIPs(v interface{}, out map[string]struct{}) {
	switch x := v.(type) {
	case string:
		if ip := net.ParseIP(x); ip != nil {
			out[ip.String()] = struct{}{}
		}
	case []interface{}:
		for _, item := range x {
			collectJSONIPs(item, out)
		}
	case map[string]interface{}:
		for _, item := range x {
			collectJSONIPs(item, out)
		}
	}
}

func expectedRuleVerdicts(policy FirewallPolicy) (outAccept, outDrop, fwdAccept, fwdDrop int) {
	rules := buildRulesForPolicy(policy)
	chain := ""
	for _, line := range strings.Split(rules, "\n") {
		t := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(t, "chain output"):
			chain = "output"
			continue
		case strings.HasPrefix(t, "chain forward"):
			chain = "forward"
			continue
		case strings.HasPrefix(t, "#"), t == "":
			continue
		}
		if chain == "" {
			continue
		}
		if strings.HasSuffix(t, " accept") {
			if chain == "output" {
				outAccept++
			} else {
				fwdAccept++
			}
		} else if t == "drop" || strings.HasSuffix(t, " drop") {
			if chain == "output" {
				outDrop++
			} else {
				fwdDrop++
			}
		}
	}
	return
}

func verifyKillSwitchJSONStructure(data []byte, policy FirewallPolicy) error {
	doc, _, err := parseNFTList(data)
	if err != nil {
		return err
	}

	// Reconnect set must exist with ipv4_addr type and exactly the expected IPs.
	var set *nftSetJSON
	for i := range doc.Nftables {
		s := doc.Nftables[i].Set
		if s != nil && s.Name == reconnectSet && s.Family == "inet" && s.Table == tableName {
			set = s
			break
		}
	}
	if set == nil {
		return fmt.Errorf("set %q missing", reconnectSet)
	}
	if set.Type != "ipv4_addr" {
		return fmt.Errorf("set %q type=%q, want ipv4_addr", reconnectSet, set.Type)
	}
	expectedIPs := make(map[string]struct{})
	for _, addr := range uniqueIPv4(policy.APIIPs) {
		expectedIPs[addr] = struct{}{}
	}
	gotIPs := make(map[string]struct{})
	if len(set.Elem) > 0 {
		var raw interface{}
		if err := json.Unmarshal(set.Elem, &raw); err != nil {
			return fmt.Errorf("parse set %q elements: %w", reconnectSet, err)
		}
		collectJSONIPs(raw, gotIPs)
	}
	if len(gotIPs) != len(expectedIPs) {
		return fmt.Errorf("set %q has %d IPs, want %d", reconnectSet, len(gotIPs), len(expectedIPs))
	}
	for ip := range expectedIPs {
		if _, ok := gotIPs[ip]; !ok {
			return fmt.Errorf("set %q missing expected IP %s", reconnectSet, ip)
		}
	}

	// Rule verdicts: exact accept/drop counts per chain and no unconditional accept.
	type counts struct{ accept, drop int }
	actual := map[string]*counts{"output": {}, "forward": {}}
	for i := range doc.Nftables {
		r := doc.Nftables[i].Rule
		if r == nil || r.Family != "inet" || r.Table != tableName {
			continue
		}
		c, ok := actual[r.Chain]
		if !ok {
			return fmt.Errorf("unexpected rule in chain %q", r.Chain)
		}
		hasAccept, hasMatch := false, false
		for _, term := range r.Expr {
			if _, ok := term["match"]; ok {
				hasMatch = true
			}
			if _, ok := term["accept"]; ok {
				hasAccept = true
			}
			if _, ok := term["drop"]; ok {
				c.drop++
			}
		}
		if hasAccept {
			// An accept verdict must be paired with at least one preceding
			// match condition; a bare accept would bypass the kill switch.
			if !hasMatch {
				return fmt.Errorf("chain %q contains unconditional accept rule (handle %d)", r.Chain, r.Handle)
			}
			c.accept++
		}
	}
	wantOutAccept, wantOutDrop, wantFwdAccept, wantFwdDrop := expectedRuleVerdicts(policy)
	if actual["output"].accept != wantOutAccept || actual["output"].drop != wantOutDrop {
		return fmt.Errorf("output chain verdicts accept=%d drop=%d, want accept=%d drop=%d",
			actual["output"].accept, actual["output"].drop, wantOutAccept, wantOutDrop)
	}
	if actual["forward"].accept != wantFwdAccept || actual["forward"].drop != wantFwdDrop {
		return fmt.Errorf("forward chain verdicts accept=%d drop=%d, want accept=%d drop=%d",
			actual["forward"].accept, actual["forward"].drop, wantFwdAccept, wantFwdDrop)
	}
	return nil
}

// APIPortFromBaseURL returns the TCP port used by the Proton API URL.
func APIPortFromBaseURL(apiBaseURL string) int {
	u, err := url.Parse(apiBaseURL)
	if err != nil {
		return apiDefaultPort
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err == nil && n > 0 && n <= 65535 {
			return n
		}
	}
	return apiDefaultPort
}

// RefreshAPIIPs atomically replaces the reconnect set with the given IPs
// while the kill switch is live. Old addresses are removed so the pinhole
// does not grow without bound across reconnects and API rotations.
// Safe to call with an empty slice (no-op: keeps the existing set).
func (ks *KillSwitch) RefreshAPIIPs(ips []net.IP) error {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	firewallWriter.Lock()
	defer firewallWriter.Unlock()

	if !ks.enabled {
		return nil
	}
	script := buildRefreshScript(ips)
	if script == "" {
		return nil
	}
	if out, err := runNFTTransaction(script); err != nil {
		return fmt.Errorf("nft refresh API set failed (previous set preserved): %w: %s", err, strings.TrimSpace(string(out)))
	}
	ks.lastPolicy.APIIPs = append([]net.IP(nil), ips...)
	p := ks.lastPolicy
	firewallWriter.active = &p
	return nil
}

func buildRules(serverIP net.IP) string {
	return buildRulesForPolicy(FirewallPolicy{
		ServerIP:    serverIP,
		Protocol:    "wireguard",
		StealthPort: stealthDefaultPort,
		APIPort:     apiDefaultPort,
	})
}

func buildRulesForPolicy(p FirewallPolicy) string {
	p = p.normalized()
	setElements := ""
	if addrs := uniqueIPv4(p.APIIPs); len(addrs) > 0 {
		setElements = fmt.Sprintf("\n        elements = { %s }", strings.Join(addrs, ", "))
	}

	return fmt.Sprintf(`table inet %s {
    set %s {
        type ipv4_addr%s
    }

    chain output {
        type filter hook output priority 0; policy drop;

        # Allow loopback
        oifname "lo" accept

        # Allow traffic leaving via the VPN tunnel, including in-tunnel DNS.
        oifname "%s" accept

        # LAN access never grants direct DNS, DoT or DoQ.
        udp dport 53 drop
        tcp dport 53 drop
        udp dport 853 drop
        tcp dport 853 drop

        # Allow only the VPN endpoint protocol/port needed by the selected
        # protocol. API and VPN server exceptions are never protocol- or
        # port-unrestricted.
%s
        # Allow pre-resolved Proton API IPs on the API TCP port only.
        # Seeded in the same transaction that installs the table so reconnect
        # can still fetch a fresh certificate without DNS over the real NIC.
%s
        # LAN access is limited to configured, currently attached
        # direct CIDRs (firewall.allowed_lan).
%s
        # DHCPv4 is scoped to IPv4, non-tunnel egress, and client ports.
%s        # NOTE: deliberately no broad "ct state established,related accept".
        # In-tunnel return traffic is covered by the oifname pvpnex0 rule.

        # Drop everything else
        drop
    }

    chain forward {
        type filter hook forward priority filter; policy drop;

        # Forwarded out the VPN tunnel — normal path for container/VM internet.
        oifname "%s" accept

        # LAN access never grants direct DNS, DoT or DoQ.
        udp dport 53 drop
        tcp dport 53 drop
        udp dport 853 drop
        tcp dport 853 drop

        # Replies to forwarded container/VM connections return from the tunnel.
        iifname "%s" ct state established,related accept

        # Forwarded traffic never gets a direct exception to the VPN server or
        # Proton API: containers must use the tunnel, not the physical NIC.
%s
        drop
    }
}
`, tableName, reconnectSet, setElements, InterfaceName, p.runtimeServerRules("        "), p.runtimeAPIRules("        "), p.runtimeLANRules("        "), p.dhcpRules("        "), InterfaceName, InterfaceName, p.forwardLANRules("        "))
}

// There is one system-wide firewall. Preserve the last disk failure even
// when a failed connection discards its transient KillSwitch instance.
var persistence struct {
	sync.Mutex
	err error
}

func recordPersistence(err error) error {
	persistence.Lock()
	defer persistence.Unlock()
	persistence.err = err
	return err
}
func PersistenceError() error {
	persistence.Lock()
	defer persistence.Unlock()
	return persistence.err
}

// LANGrantsChanged compares a live snapshot with current main-table routes.
func LANGrantsChanged(policy FirewallPolicy) bool {
	return !slices.Equal(policy.LANRules, resolveFirewallLANGrants(policy).LANRules)
}

// KillSwitchTableAbsent distinguishes intentional non-strict inactivity
// from a failed nft query or an invalid table.
func KillSwitchTableAbsent() bool {
	ctx, cancel := context.WithTimeout(context.Background(), nftCommandTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "nft", "-j", "list", "tables").Output()
	var doc struct {
		Nftables []struct {
			Table *struct{ Family, Name string }
		}
	}
	if err != nil || json.Unmarshal(out, &doc) != nil || doc.Nftables == nil {
		return false
	}
	for _, entry := range doc.Nftables {
		if entry.Table != nil && entry.Table.Family == "inet" && entry.Table.Name == tableName {
			return false
		}
	}
	return true
}

// CurrentLAN resolves configured prefixes against the current network.
func (p FirewallPolicy) CurrentLAN() FirewallPolicy { return resolveFirewallLANGrants(p) }
