package vpn

import (
	"fmt"
	"net"
	"sort"
	"strings"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

type lanRoute struct {
	name  string
	route netlink.Route
}

func privatePrefix(dst *net.IPNet) bool {
	if dst == nil {
		return false
	}
	ones, bits := dst.Mask.Size()
	if ones <= 0 {
		return false
	}
	if bits == 32 {
		ip := dst.IP.To4()
		if ip == nil {
			return false
		}
		if ip.IsLinkLocalUnicast() {
			return ones >= 16
		}
		if !ip.IsPrivate() {
			return false
		}
		switch ip[0] {
		case 10:
			return ones >= 8
		case 172:
			return ones >= 12
		case 192:
			return ones >= 16
		}
		return false
	}
	return bits == 128 && dst.IP.To4() == nil && ((dst.IP.IsPrivate() && ones >= 7) || (dst.IP.IsLinkLocalUnicast() && ones >= 10))
}

// A more specific gateway route overrides a connected subnet in main.
// Keep its destinations out of both nftables and the VPN routing table.
func directPrefixes(base *net.IPNet, indirect []*net.IPNet) []*net.IPNet {
	parts := []*net.IPNet{base}
	for _, excluded := range indirect {
		if !routeMatchesAllowedLAN(excluded, []*net.IPNet{base}) {
			continue
		}
		var next []*net.IPNet
		for _, part := range parts {
			if !part.Contains(excluded.IP) && !excluded.Contains(part.IP) {
				next = append(next, part)
				continue
			}
			depth, bits := part.Mask.Size()
			end, _ := excluded.Mask.Size()
			// At each fork keep the half opposite the excluded address.
			for ; depth < end; depth++ {
				mask := net.CIDRMask(depth+1, bits)
				ip := excluded.IP.Mask(mask)
				ip[depth/8] ^= 0x80 >> (depth % 8)
				next = append(next, &net.IPNet{IP: ip, Mask: mask})
			}
		}
		// Bound rule expansion on pathological route tables. Fail closed.
		if len(next) > 256 {
			return nil
		}
		parts = next
	}
	return parts
}

// Require both a direct main route and an address on the same interface.
// A route through a gateway or an injected on-link route alone is insufficient.
func directLANRoutes(allowed []*net.IPNet) ([]lanRoute, error) {
	if len(allowed) == 0 {
		return nil, nil
	}
	routes, err := netlink.RouteListFiltered(netlink.FAMILY_ALL, &netlink.Route{Table: unix.RT_TABLE_MAIN}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return nil, fmt.Errorf("list main routes: %w", err)
	}
	var indirect []*net.IPNet
	for _, r := range routes {
		if r.Dst != nil && (r.Gw != nil || r.Via != nil || len(r.MultiPath) > 0 || r.Encap != nil || r.Type != unix.RTN_UNICAST) {
			indirect = append(indirect, r.Dst)
		}
	}
	var result []lanRoute
	for _, r := range routes {
		if !isLANSnapshotRoute(&r, 0) || r.Gw != nil || r.Via != nil || len(r.MultiPath) > 0 || r.Encap != nil || !privatePrefix(r.Dst) || !routeMatchesAllowedLAN(r.Dst, allowed) {
			continue
		}
		link, err := netlink.LinkByIndex(r.LinkIndex)
		if err != nil || link.Attrs() == nil {
			continue
		}
		a := link.Attrs()
		if a.Name == "" || a.Name == InterfaceName || a.Flags&net.FlagUp == 0 || a.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 || link.Type() == "wireguard" {
			continue
		}
		addrs, err := netlink.AddrList(link, r.Family)
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			if addr.IPNet == nil || addr.Flags&unix.IFA_F_DADFAILED != 0 {
				continue
			}
			if !routeMatchesAllowedLAN(r.Dst, []*net.IPNet{addr.IPNet}) {
				continue
			}
			for _, prefix := range directPrefixes(r.Dst, indirect) {
				direct := r
				direct.Dst = prefix
				result = append(result, lanRoute{a.Name, direct})
			}
			break
		}
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].name != result[j].name {
			return result[i].name < result[j].name
		}
		return result[i].route.Dst.String() < result[j].route.Dst.String()
	})
	return result, nil
}

func lanFamily(cidr string) string {
	if strings.Contains(cidr, ":") {
		return "ip6"
	}
	return "ip"
}

// DAD and neighbor resolution precede unicast communication. Limit multicast
// control traffic to link-local discovery with the required hop limit.
func (p FirewallPolicy) discoveryRules(indent string) string {
	for _, cidr := range p.AllowedLAN {
		if lanFamily(cidr) != "ip6" {
			continue
		}
		var b strings.Builder
		for _, rule := range []string{
			"ff02::1:ff00:0/104 icmpv6 type nd-neighbor-solicit",
			"ff02::1 icmpv6 type nd-neighbor-advert",
			"ff02::2 icmpv6 type nd-router-solicit",
		} {
			fmt.Fprintf(&b, "%soifname != %q ip6 hoplimit 255 ip6 daddr %s accept\n", indent, InterfaceName, rule)
		}
		return b.String()
	}
	return ""
}
