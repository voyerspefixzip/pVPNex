package vpn

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

type fakeGateway func(string, int, int, int) (*natPMPMapping, error)

func (f fakeGateway) AddPortMapping(p string, i, e, l int) (*natPMPMapping, error) {
	return f(p, i, e, l)
}

func TestRejectLease(t *testing.T) {
	for _, bad := range []natPMPMapping{{22, 40000, 60}, {22, 22, 60}, {0, 40000, 60}, {40000, 40000, 0}, {40000, 40000, 61}, {40000, 40001, 60}} {
		deletes := 0
		pf := PortForwarder{client: fakeGateway(func(p string, i, e, l int) (*natPMPMapping, error) {
			if l == 0 {
				deletes++
				if i == 0 || i != int(bad.InternalPort) || e != int(bad.MappedExternalPort) {
					t.Fatal(i, e)
				}
				return &natPMPMapping{InternalPort: uint16(i)}, nil
			}
			return &bad, nil
		})}
		var v leases
		pf.refresh(context.Background(), &v)
		if v != (leases{}) || bad.InternalPort != 0 && deletes != 2 || bad.InternalPort == 0 && deletes != 0 {
			t.Fatal(v, deletes)
		}
	}
}

func TestTCPFallbackAndRenew(t *testing.T) {
	var v leases
	calls := 0
	fail := false
	pf := PortForwarder{client: fakeGateway(func(p string, i, e, l int) (*natPMPMapping, error) {
		if p == "udp" || fail {
			return nil, errors.New("timeout")
		}
		if calls > 0 && (i != 40500 || e != i) {
			t.Fatal("renewal lost port")
		}
		calls++
		return &natPMPMapping{40500, 40500, 20}, nil
	})}
	wait, _ := pf.refresh(context.Background(), &v)
	if wait < 9*time.Second || wait > 10*time.Second {
		t.Fatal(wait)
	}
	if p, s := v.status(time.Now()); p != 40500 || s != "TCP" {
		t.Fatal(p, s)
	}
	v[1].renew = time.Now()
	pf.refresh(context.Background(), &v)
	if calls != 2 {
		t.Fatal(calls)
	}
	fail = true
	v[1].renew = time.Now()
	for j := 0; j < 3; j++ {
		pf.refresh(context.Background(), &v)
	}
	if p, _ := v.status(time.Now()); p != 40500 {
		t.Fatal("lease hidden early")
	}
	if p, _ := v.status(v[1].expires); p != 0 {
		t.Fatal("expired lease")
	}
}

func TestOrphanRemoved(t *testing.T) {
	var v leases
	removed := false
	pf := PortForwarder{client: fakeGateway(func(p string, i, e, l int) (*natPMPMapping, error) {
		if p == "udp" {
			return &natPMPMapping{40000, 40000, 60}, nil
		}
		if l == 0 {
			removed = i == 40001 && e == 40001
			return &natPMPMapping{40001, 0, 0}, nil
		}
		return &natPMPMapping{40001, 40001, 60}, nil
	})}
	pf.refresh(context.Background(), &v)
	if _, s := v.status(time.Now()); !removed || s != "UDP" {
		t.Fatal(s, removed)
	}
}

func TestLateAddRemoved(t *testing.T) {
	started, finish := make(chan struct{}), make(chan struct{})
	removed := false
	gw := fakeGateway(func(p string, i, e, l int) (*natPMPMapping, error) {
		if l == 0 {
			removed = p == "udp" && i == 40000 && e == 40000
			return &natPMPMapping{40000, 0, 0}, nil
		}
		close(started)
		<-finish
		return &natPMPMapping{40000, 40000, 60}, nil
	})
	pf := newPortForwarder(gw, func(leases) error { t.Error("published after stop"); return nil }, nil)
	<-started
	done := make(chan struct{})
	go func() { pf.Stop(); close(done) }()
	for !pf.isStopped() {
		time.Sleep(time.Millisecond)
	}
	select {
	case <-done:
		t.Fatal("early stop")
	case <-time.After(550 * time.Millisecond):
	}
	close(finish)
	<-done
	if !removed || pf.Port() != 0 {
		t.Fatal("late grant not removed")
	}
}

func TestRecoveryFirewallScope(t *testing.T) {
	if strings.Contains(buildDeleteScript(), "pvpnex_ingress") {
		t.Fatal("ordinary kill switch changes must preserve ingress")
	}
	want := "add table inet pvpnex_killswitch\ndelete table inet pvpnex_killswitch\n" +
		"add table inet pvpnex_ingress\ndelete table inet pvpnex_ingress\n" +
		"add table inet pvpnex_upgrade\ndelete table inet pvpnex_upgrade\n"
	if got := buildRecoveryDeleteScript(); got != want {
		t.Fatalf("unexpected recovery transaction: %q", got)
	}
}

func TestNetNSRecoveryFirewall(t *testing.T) {
	if os.Getenv("PVPNEX_NETNS_TEST") != "1" || os.Geteuid() != 0 {
		t.Skip("isolated netns required")
	}
	run := func(script string) {
		t.Helper()
		if out, err := runNFTTransaction(script); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	check := func(table string, present bool) {
		t.Helper()
		out, err := exec.Command("nft", "list", "tables").CombinedOutput()
		if err != nil || strings.Contains(string(out), "table inet "+table+"\n") != present {
			t.Fatalf("expected %s present=%v: %v: %s", table, present, err, out)
		}
	}
	run("create table inet unrelated_recovery_test\n")
	t.Cleanup(func() { run("delete table inet unrelated_recovery_test\n") })
	if err := installIngress(leases{}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := GuardUpgrade(); err != nil {
			t.Fatal(err)
		}
	}
	run(buildDeleteScript())
	check("pvpnex_upgrade", true)
	if err := FinishUpgrade(); err != nil {
		t.Fatal(err)
	}
	check("pvpnex_upgrade", false)
	if err := GuardUpgrade(); err != nil {
		t.Fatal(err)
	}
	check("pvpnex_ingress", true)
	for _, setup := range []string{"", "add table inet pvpnex_killswitch\n" + ingressScript(leases{}, time.Now()), ""} {
		if setup != "" {
			run(setup)
		}
		run(buildRecoveryDeleteScript())
		check("pvpnex_upgrade", false)
		check("pvpnex_ingress", false)
		check("pvpnex_killswitch", false)
		check("unrelated_recovery_test", true)
	}
}

// The external namespace harness supplies a peer, listeners and packet probes.
func TestNetNSIngress(t *testing.T) {
	if os.Getenv("PVPNEX_NETNS_TEST") != "1" || os.Geteuid() != 0 {
		t.Skip("isolated netns required")
	}
	var grants leases
	switch os.Getenv("PVPNEX_TEST_GRANT") {
	case "tcp":
		grants[1] = portLease{port: 40000, expires: time.Now().Add(4 * time.Second)}
	case "udp":
		grants[0] = portLease{port: 40000, expires: time.Now().Add(4 * time.Second)}
	}
	if err := installIngress(grants); err != nil {
		t.Fatal(err)
	}
}

func TestFeatureSwitchRevokesBeforeUnmap(t *testing.T) {
	var open bool
	var deletes int
	gw := fakeGateway(func(proto string, i, e, l int) (*natPMPMapping, error) {
		if l == 0 {
			if open || i != 40000 || e != 40000 {
				t.Error("incorrect unmap order or target")
			}
			deletes++
		}
		return &natPMPMapping{40000, 40000, uint32(l)}, nil
	})
	pf := newPortForwarder(gw, func(l leases) error { open = l != (leases{}); return nil }, nil)
	c := NewConnection(nil, nil)
	c.info.State = StateConnected
	c.portFwd = pf
	c.monitorConnection()
	until := time.Now().Add(time.Second)
	for pf.Port() == 0 && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	if err := c.DisconnectForSwitch(); err != nil {
		t.Fatal(err)
	}
	if open || deletes != 2 || pf.Port() != 0 || c.State() != StateDisconnected {
		t.Fatal(open, deletes, pf.Port(), c.State())
	}
}
