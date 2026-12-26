package vpn

import (
	"os"
	"testing"
	"time"
)

// Only the isolated harness creates a pvpnex0 veth and a simulated gateway.
func TestNetNSLeaseWire(t *testing.T) {
	if os.Getenv("PVPNEX_NETNS_TEST") != "1" || os.Getenv("PVPNEX_TEST_GATEWAY") != "simulated" || os.Geteuid() != 0 {
		t.Skip("requires isolated gateway harness")
	}
	if err := installIngress(leases{}); err != nil {
		t.Fatal(err)
	}
	pf := newPortForwarder(newTunnelNATPMClient(), installIngress, func(s string) { t.Log(s) })
	defer pf.Stop()
	until := time.Now().Add(3 * time.Second)
	for pf.Protocols() != "TCP+UDP" && time.Now().Before(until) {
		time.Sleep(20 * time.Millisecond)
	}
	if pf.Port() != 40000 || pf.Protocols() != "TCP+UDP" {
		t.Fatal("initial leases failed")
	}
	time.Sleep(2500 * time.Millisecond)
	if pf.Port() != 40000 || pf.Protocols() != "TCP+UDP" {
		t.Fatal("renewal failed")
	}
	if err := pf.Stop(); err != nil {
		t.Fatal(err)
	}
	if pf.Port() != 0 {
		t.Fatal("mapping still visible")
	}
}
