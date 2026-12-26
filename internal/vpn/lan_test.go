package vpn

import (
	"net"
	"os"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestPrivateLANBoundaries(t *testing.T) {
	for _, cidr := range []string{"10.0.0.0/7", "172.16.0.0/11", "192.168.0.0/15", "169.254.0.0/15", "100.64.0.0/10", "fc00::/6", "fe80::/9", "2001:db8::/64", "::ffff:192.168.0.0/112", "::/0"} {
		if len(normalizedLANCIDRs([]string{cidr})) != 0 {
			t.Errorf("unexpected exception for %s", cidr)
		}
	}
}

func TestNetNSDualLAN(t *testing.T) {
	if os.Getenv("PVPNEX_NETNS_TEST") != "1" || os.Geteuid() != 0 {
		t.Skip("requires isolated netns")
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	dummy := func(name string, cidrs ...string) netlink.Link {
		l := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}}
		must(netlink.LinkAdd(l))
		t.Cleanup(func() { netlink.LinkDel(l) })
		must(netlink.LinkSetUp(l))
		for _, cidr := range cidrs {
			a, err := netlink.ParseAddr(cidr)
			must(err)
			if a.IP.To4() == nil {
				a.Flags = unix.IFA_F_NODAD
			}
			must(netlink.AddrAdd(l, a))
		}
		return l
	}
	lan := dummy("lan0", "10.2.0.6/24", "fd23::6/64", "2001:db8::6/64")
	tun := dummy(InterfaceName, "10.2.0.2/32")
	_, via, _ := net.ParseCIDR("10.2.0.128/25")
	must(netlink.RouteAdd(&netlink.Route{Dst: via, LinkIndex: lan.Attrs().Index, Gw: net.ParseIP("10.2.0.7")}))
	rm := NewRouteManager(tun, net.ParseIP("203.0.113.8"), "10.0.0.0/8", "fc00::/7")
	must(rm.Up())
	defer rm.Down()
	check := func(ip string, want netlink.Link) {
		t.Helper()
		routes, err := netlink.RouteGet(net.ParseIP(ip))
		if want == nil {
			if err == nil && len(routes) > 0 && routes[0].Type == unix.RTN_UNICAST {
				t.Fatalf("%s reachable: %v", ip, routes)
			}
			return
		}
		if err != nil || len(routes) == 0 || routes[0].LinkIndex != want.Attrs().Index {
			t.Fatalf("%s via %v (%v), want %s", ip, routes, err, want.Attrs().Name)
		}
	}
	check("10.2.0.7", lan)
	check("10.2.0.1", tun)
	check("10.2.0.135", tun)
	check("fd23::7", lan)
	check("2001:db8::7", nil)
	must(rm.SetAllowedLAN(nil))
	check("10.2.0.7", tun)
	check("fd23::7", nil)
}
