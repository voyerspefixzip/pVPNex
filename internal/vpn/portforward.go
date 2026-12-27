package vpn

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	natPMPGateway = "10.2.0.1"
	// natPMPPort is the standard NAT-PMP UDP port (RFC 6886).
	natPMPPort = 5351
	// natPMPLocalIP is the tunnel interface address; binding the source to
	// this address plus SO_BINDTODEVICE pvpnex0 guarantees NAT-PMP traffic
	// always leaves through the tunnel and never the physical NIC.
	natPMPLocalIP = "10.2.0.2"

	natPMPLifetime = 60
	// natPMPTimeout bounds a single NAT-PMP exchange. The library's
	// default is ~128s of internal retries (9 tries with 250ms doubling),
	// which is unusable here: this runs on the connect and teardown
	// paths, where a server that simply does not answer NAT-PMP would
	// otherwise stall pVPNex for minutes.
	natPMPTimeout = 3 * time.Second

	// Retry pacing after a failure, with exponential backoff. A server
	// without port forwarding must not cost a request every few seconds
	// for the life of the session.
	natPMPRetryFloor = 15 * time.Second
	natPMPRetryMax   = 5 * time.Minute
)

// natPMPMapping is the subset of the NAT-PMP AddPortMapping response we use.
type natPMPMapping struct {
	InternalPort       uint16
	MappedExternalPort uint16
	Lifetime           uint32
}

// natPMPClient is the minimal NAT-PMP operation used by the forwarder.
type natPMPClient interface {
	AddPortMapping(protocol string, internalPort, requestedExternalPort, lifetime int) (*natPMPMapping, error)
}

// tunnelNATPMClient is a small NAT-PMP implementation that binds every UDP
// socket to the tunnel interface and tunnel source address. The previous
// dependency used net.DialUDP with no local bind, so under a missing or
// altered route the request could leave via the physical NIC.
type tunnelNATPMClient struct {
	gateway net.IP
	localIP net.IP
	iface   string
	timeout time.Duration
}

func newTunnelNATPMClient() *tunnelNATPMClient {
	return &tunnelNATPMClient{
		gateway: net.ParseIP(natPMPGateway),
		localIP: net.ParseIP(natPMPLocalIP),
		iface:   InterfaceName,
		timeout: natPMPTimeout,
	}
}

func (c *tunnelNATPMClient) dial() (net.Conn, error) {
	dialer := net.Dialer{
		Timeout:   c.timeout,
		LocalAddr: &net.UDPAddr{IP: c.localIP},
		Control: func(network, address string, rc syscall.RawConn) error {
			var bindErr error
			if err := rc.Control(func(fd uintptr) {
				bindErr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, c.iface)
			}); err != nil {
				return err
			}
			return bindErr
		},
	}
	return dialer.Dial("udp", net.JoinHostPort(c.gateway.String(), strconv.Itoa(natPMPPort)))
}

func parseNATPMPResponse(request, response []byte) (*natPMPMapping, error) {
	if len(request) != 12 {
		return nil, fmt.Errorf("invalid NAT-PMP request size")
	}
	if len(response) != 16 {
		return nil, fmt.Errorf("unexpected NAT-PMP response size %d", len(response))
	}
	if response[0] != 0 {
		return nil, fmt.Errorf("unexpected NAT-PMP version %d", response[0])
	}
	if want := request[1] | 0x80; response[1] != want {
		return nil, fmt.Errorf("unexpected NAT-PMP opcode %d (want %d)", response[1], want)
	}
	if result := binary.BigEndian.Uint16(response[2:4]); result != 0 {
		return nil, fmt.Errorf("NAT-PMP gateway error code %d", result)
	}
	return &natPMPMapping{
		InternalPort:       binary.BigEndian.Uint16(response[8:10]),
		MappedExternalPort: binary.BigEndian.Uint16(response[10:12]),
		Lifetime:           binary.BigEndian.Uint32(response[12:16]),
	}, nil
}

// AddPortMapping performs one NAT-PMP mapping request over a socket bound to
// the VPN interface, retrying within the configured timeout.
func (c *tunnelNATPMClient) AddPortMapping(protocol string, internalPort, requestedExternalPort, lifetime int) (*natPMPMapping, error) {
	var opcode byte
	switch protocol {
	case "udp":
		opcode = 1
	case "tcp":
		opcode = 2
	default:
		return nil, fmt.Errorf("unknown protocol %v", protocol)
	}

	msg := make([]byte, 12)
	msg[0] = 0 // version 0
	msg[1] = opcode
	binary.BigEndian.PutUint16(msg[4:6], uint16(internalPort))
	binary.BigEndian.PutUint16(msg[6:8], uint16(requestedExternalPort))
	binary.BigEndian.PutUint32(msg[8:12], uint32(lifetime))

	conn, err := c.dial()
	if err != nil {
		return nil, fmt.Errorf("dial NAT-PMP via %s: %w", c.iface, err)
	}
	defer conn.Close()

	timeout := c.timeout
	if lifetime == 0 {
		timeout = 500 * time.Millisecond
	}
	deadline := time.Now().Add(timeout)
	var lastErr error
	for tries := 0; time.Now().Before(deadline); tries++ {
		wait := 250 * time.Millisecond << uint(min(tries, 3))
		if lifetime != 0 && internalPort == 0 {
			if tries > 0 {
				break
			}
			wait = timeout
		}
		tryDeadline := time.Now().Add(wait)
		if tryDeadline.After(deadline) {
			tryDeadline = deadline
		}
		_ = conn.SetDeadline(tryDeadline)
		if _, err := conn.Write(msg); err != nil {
			lastErr = err
			continue
		}
		resp := make([]byte, 17)
		n, err := conn.Read(resp)
		if err != nil {
			lastErr = err
			continue
		}
		parsed, parseErr := parseNATPMPResponse(msg, resp[:n])
		if parseErr != nil {
			lastErr = parseErr
			continue
		}
		return parsed, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("timed out")
	}
	return nil, fmt.Errorf("NAT-PMP %s request: %w", protocol, lastErr)
}

// Only the worker mutates leases. Readers see the last successfully installed
// firewall snapshot and independently check each protocol's expiry.
type portLease struct {
	port           uint16
	renew, expires time.Time
}
type leases [2]portLease

var protocols = [2]string{"udp", "tcp"}

func (l leases) status(now time.Time) (uint16, string) {
	u, t := now.Before(l[0].expires), now.Before(l[1].expires)
	switch {
	case u && t:
		return l[0].port, "TCP+UDP"
	case u:
		return l[0].port, "UDP"
	case t:
		return l[1].port, "TCP"
	}
	return 0, ""
}

type PortForwarder struct {
	mu         sync.RWMutex
	active     leases
	retryAfter [2]time.Time // worker-only quarantine for an unconfirmed deletion
	stopped    bool
	client     natPMPClient
	install    func(leases) error
	cancel     context.CancelFunc
	wg         sync.WaitGroup
	stopOnce   sync.Once
	stopErr    error
	onLog      func(string)
}

func newPortForwarder(client natPMPClient, install func(leases) error, onLog func(string)) *PortForwarder {
	pf := &PortForwarder{client: client, install: install, onLog: onLog}
	ctx, cancel := context.WithCancel(context.Background())
	pf.cancel = cancel
	pf.wg.Add(1)
	go pf.run(ctx)
	return pf
}

func (pf *PortForwarder) remove(i int, internal, external uint16) {
	// A zero-port deletion would remove unrelated mappings.
	if internal == 0 {
		return
	}
	m, err := pf.client.AddPortMapping(protocols[i], int(internal), int(external), 0)
	if err != nil || m == nil || m.InternalPort != internal || m.Lifetime != 0 {
		pf.retryAfter[i] = time.Now().Add(natPMPLifetime * time.Second)
		pf.log("Port forwarding: %s removal unconfirmed, remote lease may persist", protocols[i])
	}
}

func (pf *PortForwarder) refresh(ctx context.Context, l *leases) (wait time.Duration, changed bool) {
	for i, proto := range protocols {
		if ctx.Err() != nil || pf.isStopped() {
			return
		}
		now := time.Now()
		if !now.Before(l[i].expires) {
			l[i] = portLease{}
		}
		if now.Before(l[i].renew) || now.Before(pf.retryAfter[i]) {
			continue
		}
		// The first request uses Proton's automatic allocation. Ask for the
		// actual port pair on renewal and when adding the second protocol.
		port, _ := l.status(now)
		m, err := pf.client.AddPortMapping(proto, int(port), int(port), natPMPLifetime)
		if err != nil || m == nil {
			pf.log("Port forwarding: %s request failed", proto)
			continue
		}
		p := m.InternalPort
		if p < 1024 || p != m.MappedExternalPort || (port != 0 && port != p) || m.Lifetime == 0 || m.Lifetime > natPMPLifetime {
			pf.log("Port forwarding: rejected inconsistent %s lease", proto)
			pf.remove(i, p, m.MappedExternalPort)
			if l[i].port == p {
				l[i] = portLease{}
			}
			continue
		}
		duration := time.Duration(m.Lifetime) * time.Second
		l[i] = portLease{p, now.Add(duration / 2), now.Add(duration)}
		changed = true
	}
	now := time.Now()
	wait = natPMPRetryFloor
	for i, v := range l {
		if !now.Before(v.expires) {
			l[i] = portLease{}
			continue
		}
		if v.renew.After(now) {
			wait = min(wait, v.renew.Sub(now))
		} else {
			wait = min(wait, v.expires.Sub(now)/2)
		}
	}
	return max(wait, 500*time.Millisecond), changed
}

// Serialize local revocation with publication, independently of the UDP
// worker. Stop can close ingress while an add is still awaiting a reply.
func (pf *PortForwarder) publish(l leases) error {
	pf.mu.Lock()
	defer pf.mu.Unlock()
	if pf.stopped {
		return context.Canceled
	}
	if err := pf.install(l); err != nil {
		return err
	}
	pf.active = l
	return nil
}

func (pf *PortForwarder) revoke() {
	pf.mu.Lock()
	defer pf.mu.Unlock()
	pf.stopped = true
	if pf.active != (leases{}) {
		pf.stopErr = pf.install(leases{})
		if pf.stopErr == nil {
			pf.active = leases{}
		}
	}
}

func (pf *PortForwarder) run(ctx context.Context) {
	defer pf.wg.Done()
	var current, installed leases
	defer func() {
		pf.revoke()
		for i, v := range current {
			if v.port != 0 {
				pf.remove(i, v.port, v.port)
			}
		}
	}()
	backoff := natPMPRetryFloor
	for ctx.Err() == nil {
		wait, changed := pf.refresh(ctx, &current)
		if ctx.Err() != nil || pf.isStopped() {
			return
		}
		if installed != current {
			if err := pf.publish(current); err != nil {
				if err == context.Canceled {
					return
				}
				pf.log("Port forwarding firewall update failed: %v", err)
				return
			}
			previous, proto := installed.status(time.Now())
			installed = current

			p, label := current.status(time.Now())
			if p != 0 && (p != previous || label != proto) {
				pf.log("Port forwarded: %d (%s)", p, label)
			}
		}
		if !changed && current == (leases{}) {
			wait = backoff
			backoff = min(backoff*2, natPMPRetryMax)
		} else {
			backoff = natPMPRetryFloor
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (pf *PortForwarder) log(format string, args ...any) {
	if pf.onLog != nil {
		pf.onLog(fmt.Sprintf(format, args...))
	}
}
func (pf *PortForwarder) status() (uint16, string) {
	pf.mu.RLock()
	defer pf.mu.RUnlock()
	if pf.stopped {
		return 0, ""
	}
	return pf.active.status(time.Now())
}
func (pf *PortForwarder) Port() uint16      { p, _ := pf.status(); return p }
func (pf *PortForwarder) Protocols() string { _, proto := pf.status(); return proto }
func (pf *PortForwarder) isStopped() bool   { pf.mu.RLock(); defer pf.mu.RUnlock(); return pf.stopped }
func (pf *PortForwarder) Stop() error {
	pf.stopOnce.Do(func() {
		pf.cancel()
		pf.revoke()
		pf.wg.Wait()
	})
	return pf.stopErr
}
