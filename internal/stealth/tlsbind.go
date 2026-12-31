package stealth

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/conn"
)

// TLSBind implements conn.Bind for WireGuard-over-TLS (Stealth protocol).
//
// Matches Proton's StdNetBindTcp lazy-connect pattern:
// - Open() just marks the bind as ready, doesn't connect
// - The actual TCP+TLS connection is established on first Send/Receive
// - TunSafe framing wraps WG packets in the TLS stream
type TLSBind struct {
	// Open and Close serialize the lifetime of a bind. Close must be able
	// to cancel a dial or handshake while the worker holds mu.
	lifecycle sync.Mutex
	ctx       context.Context
	cancel    context.CancelFunc

	mu       sync.Mutex
	tcpConn  *net.TCPConn
	tlsConn  *tls.Conn
	endpoint *TLSEndpoint
	closed   bool
	fwmark   uint32

	serverAddr string
	sni        string
	writer     *FrameWriter
	reader     *FrameReader
}

// NewTLSBind creates a new TLS-based WireGuard bind.
func NewTLSBind(serverIP string, port int, sni string) *TLSBind {
	ctx, cancel := context.WithCancel(context.Background())
	return &TLSBind{
		ctx:        ctx,
		cancel:     cancel,
		serverAddr: fmt.Sprintf("%s:%d", serverIP, port),
		sni:        sni,
	}
}

// Open puts the bind into listening state. Connection is established lazily.
func (b *TLSBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.lifecycle.Lock()
	defer b.lifecycle.Unlock()
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.closed || b.ctx == nil {
		b.ctx, b.cancel = context.WithCancel(context.Background())
	}
	b.closed = false
	return []conn.ReceiveFunc{b.makeReceiveFunc(b.ctx)}, port, nil
}

// frames returns a consistent set of framing objects for one TLS stream.
func (b *TLSBind) frames(ctx context.Context) (*FrameReader, *FrameWriter, *TLSEndpoint, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	// A receiver returned by a previous Open must never use a new stream.
	if b.closed || ctx.Err() != nil {
		return nil, nil, nil, net.ErrClosed
	}
	_, err := b.getConnLocked()
	return b.reader, b.writer, b.endpoint, err
}

func (b *TLSBind) getConnLocked() (*tls.Conn, error) {
	// Establish TCP if needed
	if b.tcpConn == nil {
		if err := b.dialTCP(); err != nil {
			return nil, err
		}
	}

	// Upgrade to TLS if needed
	if b.tlsConn == nil {
		if err := b.upgradeTLS(); err != nil {
			b.closeLocked()
			return nil, err
		}
	}

	return b.tlsConn, nil
}

func (b *TLSBind) dialTCP() error {
	dialer := &net.Dialer{
		Timeout: 10 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			if b.fwmark == 0 {
				return nil
			}
			var setsockoptErr error
			err := c.Control(func(fd uintptr) {
				setsockoptErr = syscall.SetsockoptInt(
					int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, int(b.fwmark),
				)
			})
			if err != nil {
				return err
			}
			return setsockoptErr
		},
	}

	netConn, err := dialer.DialContext(b.ctx, "tcp", b.serverAddr)
	if err != nil {
		return fmt.Errorf("TCP dial %s: %w", b.serverAddr, err)
	}

	tcp := netConn.(*net.TCPConn)
	tcp.SetLinger(0)
	tcp.SetNoDelay(true)
	tcp.SetKeepAlive(true)
	b.tcpConn = tcp
	return nil
}

func (b *TLSBind) upgradeTLS() error {
	tlsConf := &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         b.sni,
	}

	tlsConn := tls.Client(b.tcpConn, tlsConf)
	tlsConn.SetDeadline(time.Now().Add(10 * time.Second))
	err := tlsConn.HandshakeContext(b.ctx)
	tlsConn.SetDeadline(time.Time{}) // clear deadline
	if err != nil {
		tlsConn.Close()
		return fmt.Errorf("TLS handshake %s: %w", b.serverAddr, err)
	}

	// Match the post-handshake delay without delaying shutdown.
	select {
	case <-b.ctx.Done():
		return b.ctx.Err()
	case <-time.After(100 * time.Millisecond):
	}
	b.tlsConn = tlsConn
	b.writer = NewFrameWriter(tlsConn)
	b.reader = NewFrameReader(tlsConn)

	addr, _ := netip.ParseAddrPort(b.serverAddr)
	b.endpoint = &TLSEndpoint{addr: addr}

	return nil
}

func (b *TLSBind) makeReceiveFunc(ctx context.Context) conn.ReceiveFunc {
	return func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		for {
			reader, _, endpoint, err := b.frames(ctx)
			if err == net.ErrClosed {
				return 0, err
			}
			if err == nil {
				n, readErr := reader.ReadPacket(packets[0])
				if readErr == nil {
					sizes[0] = n
					eps[0] = endpoint
					return 1, nil
				}
				b.mu.Lock()
				if b.reader == reader {
					b.closeLocked()
				}
				b.mu.Unlock()
			}
			// Keep WireGuard's receiver alive across transport errors.
			select {
			case <-ctx.Done():
				return 0, net.ErrClosed
			case <-time.After(500 * time.Millisecond):
			}
		}
	}
}

// Close tears down the TLS and TCP connections.
func (b *TLSBind) Close() error {
	b.lifecycle.Lock()
	defer b.lifecycle.Unlock()
	if b.cancel != nil {
		b.cancel()
	}
	b.mu.Lock()
	defer b.mu.Unlock()

	b.closed = true
	return b.closeLocked()
}

func (b *TLSBind) closeLocked() error {
	var err error
	if b.tlsConn != nil {
		err = b.tlsConn.Close()
		b.tlsConn = nil
	}
	if b.tcpConn != nil {
		err = b.tcpConn.Close()
		b.tcpConn = nil
	}
	b.writer = nil
	b.reader = nil
	return err
}

// SetMark stores the fwmark for SO_MARK on the TCP socket.
func (b *TLSBind) SetMark(mark uint32) error {
	b.mu.Lock()
	b.fwmark = mark
	b.mu.Unlock()
	return nil
}

// Send writes WireGuard packets via TunSafe framing over the TLS connection.
func (b *TLSBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	_, writer, _, err := b.frames(context.Background())
	if err != nil {
		return err
	}

	for _, buf := range bufs {
		if err := writer.WritePacket(buf); err != nil {
			b.mu.Lock()
			if b.writer == writer {
				b.closeLocked()
			}
			b.mu.Unlock()
			return err
		}
	}
	return nil
}

// ParseEndpoint parses a string endpoint.
func (b *TLSBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	addr, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	b.mu.Lock()
	ep := &TLSEndpoint{addr: addr}
	b.endpoint = ep
	b.mu.Unlock()
	return ep, nil
}

// BatchSize returns 1 since TCP is a sequential stream.
func (b *TLSBind) BatchSize() int {
	return 1
}

// TLSEndpoint implements conn.Endpoint for the TLS connection.
type TLSEndpoint struct {
	addr netip.AddrPort
}

func (e *TLSEndpoint) ClearSrc()           {}
func (e *TLSEndpoint) SrcToString() string { return "" }
func (e *TLSEndpoint) DstToString() string { return e.addr.String() }
func (e *TLSEndpoint) DstIP() netip.Addr   { return e.addr.Addr() }
func (e *TLSEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }

func (e *TLSEndpoint) DstToBytes() []byte {
	b, _ := e.addr.MarshalBinary()
	return b
}
