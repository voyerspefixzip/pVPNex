package vpn

import (
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"strings"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	routeBasePriority = 9999
)

// RouteManager handles VPN route setup and teardown using fwmark-based policy routing.
//
// How it works:
// 1. WireGuard device is configured with FwMark (set in wireguard.go)
//   - All encapsulated packets leaving WG get this mark automatically
//
// 2. ip rule: packets WITH fwmark -> use main table (normal routing to VPN server)
// 3. ip rule: packets WITHOUT fwmark -> use VPN table (route through tunnel)
// 4. VPN table has default route through pvpnex0
//
// Flow: app packet -> no mark -> VPN table -> pvpnex0 -> WG encrypts -> marks packet
//
//	-> main table -> real gateway -> VPN server
type RouteManager struct {
	link       netlink.Link
	serverIP   net.IP // WireGuard server endpoint IP (for the F-17 exception below)
	allowedLAN []*net.IPNet
	rules      []*netlink.Rule

	// OnLog, when set, forwards operator-visible problems to the UI. Set
	// it directly after construction, as the stealth manager does.
	onLog func(string)
}

// SetOnLog routes user-visible route problems to the given sink.
func (rm *RouteManager) SetOnLog(f func(string)) { rm.onLog = f }

// NewRouteManager creates a route manager for the given VPN interface.
// serverIP is the VPN server's endpoint IP; it is exempted from the
// VPN policy table so the inbound WireGuard handshake reply is delivered
// to the local socket instead of being steered into the tunnel.
// allowedLAN lists CIDRs explicitly approved for direct LAN access;
// only matching directly connected non-tunnel routes are copied into the
// VPN table. Empty means no LAN routes are copied.
func NewRouteManager(link netlink.Link, serverIP net.IP, allowedLAN ...string) *RouteManager {
	return &RouteManager{
		link:       link,
		serverIP:   serverIP,
		allowedLAN: parseAllowedLANCIDRs(allowedLAN),
	}
}

func parseAllowedLANCIDRs(cidrs []string) []*net.IPNet {
	var out []*net.IPNet
	for _, raw := range cidrs {
		ip, network, err := net.ParseCIDR(strings.TrimSpace(raw))
		if err != nil || !privatePrefix(network) {
			continue
		}
		if ip.To4() != nil {
			network.IP = network.IP.To4()
		}
		out = append(out, network)
	}
	return out
}

// SetAllowedLAN updates the approved direct-LAN CIDRs for an existing
// RouteManager and immediately reconciles the VPN routing table so removed
// permissions disappear without reconnecting.
func (rm *RouteManager) SetAllowedLAN(cidrs []string) error {
	if rm == nil {
		return nil
	}
	rm.allowedLAN = parseAllowedLANCIDRs(cidrs)
	if rm.link == nil {
		return nil
	}
	return rm.syncLANRoutes()
}

// routeMatchesAllowedLAN reports whether dst is contained in (or equal to)
// one of the explicitly approved LAN CIDRs.
func routeMatchesAllowedLAN(dst *net.IPNet, allowed []*net.IPNet) bool {
	if dst == nil {
		return false
	}
	onesDst, bits := dst.Mask.Size()
	if onesDst <= 0 || (bits != 32 && bits != 128) {
		return false
	}
	for _, allow := range allowed {
		if allow == nil || !allow.Contains(dst.IP) {
			continue
		}
		onesAllow, abits := allow.Mask.Size()
		if abits == bits && onesDst >= onesAllow {
			return true
		}
	}
	return false
}

// isLANSnapshotRoute identifies routes in the VPN table that were copied
// from the main table by syncLANRoutes. It deliberately excludes the VPN
// default, the server throw route, the unreachable backstop and the IPv6
// blackhole route, which are all managed separately.
func isLANSnapshotRoute(r *netlink.Route, tunnelIfIndex int) bool {
	if r == nil || r.Dst == nil || isDefaultRoute(r) {
		return false
	}
	if r.LinkIndex == tunnelIfIndex || r.LinkIndex <= 0 {
		return false
	}
	if r.Type != 0 && r.Type != unix.RTN_UNICAST {
		return false
	}
	return true
}

// Up sets up fwmark-based policy routing.
//
// Rule priorities are chosen so that unmarked (app) traffic NEVER
// consults the main routing table. This is the mitigation for
// TunnelVision (CVE-2024-3661) and LocalNet/TunnelCrack (pVPNex F-13 /
// F-14): if a rogue DHCP server (or any other attacker-controlled
// mechanism) injects a specific route into the main table, unmarked
// app traffic must not match it before reaching the VPN table.
//
// Order of evaluation (ascending priority):
//
//  1. 9999 — NOT fwmark → VPN_TABLE. Every unmarked packet (i.e. every
//     app packet, before WireGuard encapsulation) is steered into our
//     custom VPN table. VPN table contains only `default dev pvpnex0`
//     (and a v6 blackhole), so the packet matches /0 and goes out the
//     tunnel interface. Main is never consulted, so a rogue /1..../32
//     route in main cannot win.
//
//  2. 10000 — fwmark → main. WireGuard-encapsulated packets (marked
//     with FWMark by the kernel WireGuard module) are looked up in
//     main as normal, so they can reach the VPN server via the real
//     NIC's default gateway.
//
// The pre-v0.2.1 config used `table main suppress_prefixlength 0` at
// a lower priority than the NOT-fwmark rule, which consulted main
// FIRST for unmarked packets and only suppressed /0 matches — any
// longer prefix (a TunnelVision-injected /24 for example) won and
// routed around the tunnel. The suppress rule is no longer used.
func (rm *RouteManager) Up() error {
	// Clean up any stale rules/routes from a previous session
	if err := checkRouteOwnership(); err != nil {
		return err
	}
	if err := errors.Join(cleanupRules(), cleanupRoutes()); err != nil {
		return fmt.Errorf("clear stale routing state: %w", err)
	}

	// Priorities must be between other services (e.g., Tailscale at ~5270)
	// and the default main/default tables (32766/32767).
	const basePriority = routeBasePriority

	// Rule 1 (pri 9999): All unmarked packets use the VPN routing table.
	// This catches every app packet BEFORE main is consulted, which is
	// what closes the TunnelVision / LocalNet leak class.
	vpnRule := netlink.NewRule()
	vpnRule.Protocol = pvpnexProtocol
	vpnRule.Invert = true
	vpnRule.Mark = FWMark
	vpnRule.Table = RouteTable
	vpnRule.Priority = basePriority
	if err := netlink.RuleAdd(vpnRule); err != nil {
		return fmt.Errorf("add VPN rule: %w", err)
	}
	rm.rules = append(rm.rules, vpnRule)

	// Rule 2 (pri 10000): Fwmarked packets (WireGuard encapsulated) use
	// main table. Ensures encrypted VPN traffic reaches the server via
	// the real interface.
	fwmarkRule := netlink.NewRule()
	fwmarkRule.Protocol = pvpnexProtocol
	fwmarkRule.Mark = FWMark
	fwmarkRule.Table = 254 // main table
	fwmarkRule.Priority = basePriority + 1
	if err := netlink.RuleAdd(fwmarkRule); err != nil {
		rm.Down()
		return fmt.Errorf("add fwmark rule: %w", err)
	}
	rm.rules = append(rm.rules, fwmarkRule)

	// IPv6 — route all unmarked IPv6 into VPN table (where it hits a
	// blackhole, since Proton tunnels are v4-only). Without this, v6
	// bypasses the VPN entirely via main's v6 default route.
	v6VpnRule := netlink.NewRule()
	v6VpnRule.Protocol = pvpnexProtocol
	v6VpnRule.Family = unix.AF_INET6
	v6VpnRule.Invert = true
	v6VpnRule.Mark = FWMark
	v6VpnRule.Table = RouteTable
	v6VpnRule.Priority = basePriority
	if err := netlink.RuleAdd(v6VpnRule); err != nil {
		if !ipv6Unsupported(err) {
			// A v6-enabled kernel without the policy rule could bypass
			// the tunnel via main. Fail closed instead of continuing.
			rm.Down()
			return fmt.Errorf("add IPv6 VPN rule: %w", err)
		}
		log.Printf("routes: IPv6 policy rule skipped (kernel reports IPv6 unsupported): %v", err)
	} else {
		rm.rules = append(rm.rules, v6VpnRule)
	}

	// Add default route through VPN interface in our custom table
	_, allIPv4, _ := net.ParseCIDR("0.0.0.0/0")
	vpnRoute := &netlink.Route{Protocol: pvpnexProtocol,
		LinkIndex: rm.link.Attrs().Index,
		Dst:       allIPv4,
		Table:     RouteTable,
		Scope:     netlink.SCOPE_LINK,
	}
	if err := netlink.RouteAdd(vpnRoute); err != nil {
		rm.Down()
		return fmt.Errorf("add VPN default route: %w", err)
	}

	// F-17: throw route for the VPN server endpoint.
	//
	// Without this, a connect can complete every step and still never
	// hand shake, surfacing only as an opaque 15s Local Agent timeout
	// with rx stuck at 0.
	//
	// The kernel WireGuard module marks its outgoing encapsulated
	// packets, so they skip rule 9999 and reach the server via main.
	// The server's reply arrives unmarked. Delivery to the local
	// socket is fine on its own — the `local` table sits at rule
	// priority 0, ahead of 9999 — but strict reverse-path filtering
	// is not. fib_validate_source() resolves the packet's SOURCE (the
	// server IP) with mark 0, which matches rule 9999, lands in the
	// VPN table, and hits `default dev pvpnex0`. That is not the
	// interface the packet arrived on, so the kernel drops it.
	//
	// We cause this ourselves: sysctlHardener sets
	// net.ipv4.conf.all.rp_filter=1 at connect time (see sysctl.go).
	// The kernel takes max(conf.all, conf.<dev>), and the values are
	// NOT ordered by strictness — 0 is off, 1 is strict, 2 is loose.
	// So max(1,2)=2 stays permissive and hides the bug on distros
	// that default interfaces to 2 (Arch, via systemd's
	// 50-default.conf), while max(1,0)=1 turns a previously working
	// machine strict and breaks it.
	//
	// A `throw` route makes the VPN-table lookup for the server IP
	// abort so the next rule (main) answers, putting the reverse path
	// back on the physical NIC. Verified in netns: src_valid_mark=1
	// and `suppress_prefixlength 0` both still drop the reply; only
	// this works.
	//
	// The F-13 TunnelVision mitigation is NARROWED, not untouched: this
	// deliberately pulls one /32 off the tunnel, so unmarked host traffic
	// addressed to the entry IP now goes out the physical NIC in the
	// clear. That is the minimum-width exception that can work, it is
	// already permitted by the kill switch (see `ip daddr %s accept` in
	// buildRules), and it is confirmed by test that every other
	// destination stays on pvpnex0 even against /1 split-defaults injected
	// into main.
	if rm.serverIP != nil {
		if v4 := rm.serverIP.To4(); v4 != nil {
			throwRoute := &netlink.Route{Protocol: pvpnexProtocol,
				Dst:   &net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)},
				Table: RouteTable,
				Type:  unix.RTN_THROW,
			}
			if err := netlink.RouteAdd(throwRoute); err != nil {
				// Non-fatal: on a host with loose or disabled rp_filter
				// the tunnel works fine without this, so failing the
				// connect would be worse. But on a strict host the
				// handshake will now stall, and the whole point of F-17
				// is to stop that being invisible, so this has to reach
				// the user's log and not just the daemon's.
				msg := fmt.Sprintf("routes: server throw route add failed: %v (F-17: handshake will stall if rp_filter is strict)", err)
				log.Print(msg)
				if rm.onLog != nil {
					rm.onLog(msg)
				}
			}
		}
	}

	// F-16a backstop: install an `unreachable default` in the VPN
	// table with a high metric so it wins if and only if the real
	// `default dev pvpnex0` (metric 0) is gone. When pvpnex0 is torn
	// down — WG crash, link flap, kernel purge of a down-interface
	// route, reconnect teardown — the metric-0 pvpnex0 default
	// disappears, the metric-9999 unreachable route takes over, and
	// unmarked traffic continues to fail CLOSED inside the VPN table
	// instead of falling through to main.
	//
	// Without this backstop, the policy-routing lookup at priority
	// 9999 (`not fwmark → VPN_TABLE`) fails when VPN_TABLE has no
	// default, and Linux policy routing falls through to the next
	// matching rule. That would route unmarked traffic via main
	// (priority 32766), defeating the entire F-13 / F-14 fix the
	// moment pvpnex0 is purged — and in particular, any FORWARDED
	// traffic (Docker/Podman/KVM bridge/LXC container) would leak
	// via the real NIC because the kill switch's output-only chain
	// never inspects forwarded packets. See F-16 in vm-tests/FINDINGS.md.
	//
	// Unreachable routes carry no LinkIndex, so the kernel cannot
	// purge them on an interface-down event. This route persists
	// for the full lifetime of the VPN table.
	unreachableDefault := &netlink.Route{Protocol: pvpnexProtocol,
		Dst:      allIPv4,
		Table:    RouteTable,
		Type:     unix.RTN_UNREACHABLE,
		Priority: unreachableBackstopMetric,
	}
	if err := netlink.RouteAdd(unreachableDefault); err != nil {
		// Without this backstop, a tunnel flap can fall through to main
		// and leak forwarded traffic. Treat failure as fatal.
		rm.Down()
		return fmt.Errorf("add unreachable IPv4 default backstop: %w", err)
	}

	// Blackhole IPv6 in the VPN table — Proton tunnels are IPv4-only.
	// Without this, IPv6 DNS results (AAAA records) cause connections to
	// hang because there's no IPv6 path through the tunnel. The blackhole
	// makes IPv6 fail instantly so apps fall back to IPv4 (happy eyeballs).
	_, allIPv6, _ := net.ParseCIDR("::/0")
	v6Blackhole := &netlink.Route{Protocol: pvpnexProtocol,
		Dst:   allIPv6,
		Table: RouteTable,
		Type:  unix.RTN_BLACKHOLE,
	}
	if err := netlink.RouteAdd(v6Blackhole); err != nil {
		if !ipv6Unsupported(err) {
			rm.Down()
			return fmt.Errorf("add IPv6 blackhole route: %w", err)
		}
		log.Printf("routes: IPv6 blackhole skipped (kernel reports IPv6 unsupported): %v", err)
	}

	// Snapshot the main table's non-default routes into the VPN table.
	//
	// This is the counterpart to the TunnelVision fix: because the
	// NOT-fwmark rule at priority 9999 steers every unmarked packet
	// into the VPN table BEFORE main is consulted, the VPN table now
	// needs to contain the legitimate local-network routes that
	// previously lived only in main (LAN subnet, link-scope routes,
	// admin-added statics). Without this, pinging the LAN gateway —
	// or anything else on the local subnet — gets sent out pvpnex0 and
	// dropped, breaking "let LAN devices still reach each other while
	// the VPN is up" (which is a baseline user expectation).
	//
	// The snapshot happens ONCE at connect time. Routes added to main
	// AFTER connect (e.g., a rogue DHCP option 121 injected mid-
	// session) are deliberately NOT copied into the VPN table — they
	// stay invisible to unmarked traffic, which is the whole point of
	// the F-13 fix.
	//
	// Default routes (/0) are excluded from the snapshot because the
	// VPN table's own default route (added above) is the one we want
	// to use for internet-bound traffic.
	// Only directly connected routes inside explicitly approved LAN CIDRs
	// are copied into the VPN table; stale snapshot entries are removed.
	if err := rm.syncLANRoutes(); err != nil {
		log.Printf("routes: sync allowed LAN routes: %v (LAN access may be limited)", err)
	}

	if err := VerifyRoutePolicy(); err != nil {
		rm.Down()
		return fmt.Errorf("verify route policy: %w", err)
	}

	return nil
}

// syncLANRoutes reconciles the LAN snapshot in the VPN routing table.
// Existing snapshot routes are removed first so routes for subnets that are
// no longer approved disappear on refresh. Then only non-default, directly
// connected routes from the main table that are contained in an explicitly
// approved prefix and do not belong to the tunnel are copied.
func (rm *RouteManager) syncLANRoutes() error {
	tunnelIfIndex := rm.link.Attrs().Index

	existing, err := netlink.RouteListFiltered(netlink.FAMILY_ALL, &netlink.Route{Table: RouteTable}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return fmt.Errorf("list VPN table for LAN refresh: %w", err)
	}
	var result error
	for i := range existing {
		r := existing[i]
		if r.Protocol != pvpnexProtocol || !isLANSnapshotRoute(&r, tunnelIfIndex) {
			continue
		}
		if err := netlink.RouteDel(&r); err != nil && !errors.Is(err, unix.ESRCH) {
			result = errors.Join(result, fmt.Errorf("remove LAN route: %w", err))
		}
	}
	routes, err := directLANRoutes(rm.allowedLAN)
	if err != nil {
		return errors.Join(result, err)
	}
	for _, entry := range routes {
		r := entry.route
		if r.LinkIndex == tunnelIfIndex {
			continue
		}
		// Keep Proton DNS and the Local Agent inside the tunnel even on overlapping LANs.
		if r.Dst.Contains(net.ParseIP("10.2.0.1")) {
			ones, _ := r.Dst.Mask.Size()
			if ones == 32 {
				continue
			}
			_, host, _ := net.ParseCIDR("10.2.0.1/32")
			pin := netlink.Route{Dst: host, LinkIndex: tunnelIfIndex, Table: RouteTable, Protocol: pvpnexProtocol, Scope: netlink.SCOPE_LINK}
			if err := netlink.RouteAdd(&pin); err != nil && !errors.Is(err, unix.EEXIST) {
				result = errors.Join(result, err)
				continue
			}
		}
		cloned := netlink.Route{LinkIndex: r.LinkIndex, Dst: r.Dst, Table: RouteTable, Protocol: pvpnexProtocol, Scope: r.Scope, Priority: r.Priority}
		if err := netlink.RouteAdd(&cloned); err != nil {
			result = errors.Join(result, fmt.Errorf("copy direct LAN route: %w", err))
		}
	}
	return result
}

// RefreshLANSnapshot reconciles the approved direct LAN routes in the VPN
// table after a physical link/network change. It removes stale snapshot
// entries and re-adds only routes still present in main and still covered by
// the explicitly approved firewall.allowed_lan CIDRs.
func (rm *RouteManager) RefreshLANSnapshot() {
	if rm == nil || rm.link == nil {
		return
	}
	if err := rm.syncLANRoutes(); err != nil {
		log.Printf("routes: refresh allowed LAN routes: %v", err)
	}
}

func ipv6Unsupported(err error) bool {
	return errors.Is(err, unix.EAFNOSUPPORT) ||
		errors.Is(err, unix.EPROTONOSUPPORT) ||
		errors.Is(err, unix.EOPNOTSUPP)
}

// hostIPv6Enabled returns false only when the kernel explicitly reports IPv6
// disabled globally. Unknown/unreadable means treat IPv6 as enabled so the
// verification remains fail-closed.
func hostIPv6Enabled() bool {
	b, err := os.ReadFile("/proc/sys/net/ipv6/conf/all/disable_ipv6")
	if err != nil {
		return true
	}
	return strings.TrimSpace(string(b)) != "1"
}

func isDefaultRoute(r *netlink.Route) bool {
	if r.Dst == nil {
		return true
	}
	ones, bits := r.Dst.Mask.Size()
	return bits != 0 && ones == 0 && r.Dst.IP.IsUnspecified()
}

func hasRule(rules []netlink.Rule, family int, invert bool, table, priority int) bool {
	for _, r := range rules {
		if r.Family == family && r.Invert == invert && r.Table == table && r.Priority == priority && r.Mark == FWMark {
			return true
		}
	}
	return false
}

// VerifyRoutePolicy reads back ip rules and routes and checks that both
// address families are actually steered into the VPN table / fail-closed
// blackhole as intended. Called after routes.Up and again after connect so
// external tampering or partial setup cannot leave native IPv6 reachable.
func VerifyRoutePolicy() error {
	// IPv4 rules
	r4, err := netlink.RuleList(unix.AF_INET)
	if err != nil {
		return fmt.Errorf("list IPv4 rules: %w", err)
	}
	if !hasRule(r4, unix.AF_INET, true, RouteTable, routeBasePriority) {
		return fmt.Errorf("IPv4 policy rule (not fwmark -> table %d) missing", RouteTable)
	}
	if !hasRule(r4, unix.AF_INET, false, 254, routeBasePriority+1) {
		return fmt.Errorf("IPv4 fwmark -> main rule missing")
	}
	for _, fam := range []int{unix.AF_INET6} {
		if !hostIPv6Enabled() {
			break
		}
		r6, err := netlink.RuleList(fam)
		if err != nil {
			if ipv6Unsupported(err) {
				break
			}
			return fmt.Errorf("list IPv6 rules: %w", err)
		}
		if !hasRule(r6, fam, true, RouteTable, routeBasePriority) {
			return fmt.Errorf("IPv6 policy rule (not fwmark -> table %d) missing", RouteTable)
		}
	}

	link, err := netlink.LinkByName(InterfaceName)
	if err != nil {
		return fmt.Errorf("lookup tunnel link %s: %w", InterfaceName, err)
	}
	ifIndex := link.Attrs().Index

	v4Routes, err := netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Table: RouteTable}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return fmt.Errorf("list IPv4 VPN routes: %w", err)
	}
	haveDefault, haveBackstop := false, false
	for i := range v4Routes {
		r := &v4Routes[i]
		if isDefaultRoute(r) && r.LinkIndex == ifIndex &&
			(r.Type == 0 || r.Type == unix.RTN_UNICAST) {
			haveDefault = true
		}
		if isDefaultRoute(r) && r.Type == unix.RTN_UNREACHABLE && r.Priority == unreachableBackstopMetric {
			haveBackstop = true
		}
	}
	if !haveDefault {
		return fmt.Errorf("IPv4 VPN default route via %s missing", InterfaceName)
	}
	if !haveBackstop {
		return fmt.Errorf("IPv4 unreachable default backstop missing")
	}

	if hostIPv6Enabled() {
		v6Routes, err := netlink.RouteListFiltered(netlink.FAMILY_V6, &netlink.Route{Table: RouteTable}, netlink.RT_FILTER_TABLE)
		if err == nil {
			haveV6Blackhole := false
			for i := range v6Routes {
				r := &v6Routes[i]
				if r.Type == unix.RTN_BLACKHOLE && r.Dst != nil &&
					r.Dst.IP.Equal(net.IPv6zero) && len(r.Dst.Mask) == net.IPv6len &&
					net.IP(r.Dst.Mask).Equal(net.IPv6zero) {
					haveV6Blackhole = true
					break
				}
			}
			if !haveV6Blackhole {
				return fmt.Errorf("IPv6 blackhole route in table %d missing", RouteTable)
			}
		} else if !ipv6Unsupported(err) {
			return fmt.Errorf("list IPv6 VPN routes: %w", err)
		}
	}
	return nil
}

// Down removes all VPN routes and rules.
func (rm *RouteManager) Down() error {
	var firstErr error

	// Remove ip rules
	for _, rule := range rm.rules {
		if err := netlink.RuleDel(rule); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("delete rule: %w", err)
		}
	}
	rm.rules = nil

	// Remove every route in the VPN table (default, v6 blackhole,
	// and the F-13 LAN snapshot copies).
	return errors.Join(firstErr, cleanupRoutes())
}

func checkRouteOwnership() error {
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		rules, err := netlink.RuleList(family)
		if err != nil {
			if family == unix.AF_INET6 && ipv6Unsupported(err) {
				continue
			}
			return err
		}
		for _, r := range rules {
			if (r.Table == RouteTable || r.Mark == FWMark || r.Priority == routeBasePriority || r.Priority == routeBasePriority+1) && !ruleIsOurs(&r) {
				return fmt.Errorf("foreign routing rule at priority %d conflicts with pVPNex", r.Priority)
			}
		}
		routes, err := netlink.RouteListFiltered(family, &netlink.Route{Table: RouteTable}, netlink.RT_FILTER_TABLE)
		if err != nil {
			return err
		}
		for _, r := range routes {
			if r.Protocol != pvpnexProtocol {
				return fmt.Errorf("routing table %d occupied by another application", RouteTable)
			}
		}
	}
	return nil
}

// AuditRoutePolicy also reports higher priority policy rules without removing
// them: split routing can be intentional and belongs to the administrator.
func AuditRoutePolicy() error {
	if err := VerifyRoutePolicy(); err != nil {
		return err
	}
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		if family == unix.AF_INET6 && !hostIPv6Enabled() {
			continue
		}
		rules, err := netlink.RuleList(family)
		if err != nil {
			return err
		}
		for _, r := range rules {
			if r.Priority >= 0 && r.Priority < routeBasePriority && r.Table != unix.RT_TABLE_LOCAL {
				return fmt.Errorf("routing rule at priority %d precedes VPN policy", r.Priority)
			}
		}
	}
	return nil
}
