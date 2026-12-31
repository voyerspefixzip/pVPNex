package stealth

import (
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"
)

func TestCloseDuringSend(t *testing.T) {
	for range 100 {
		client, peer := net.Pipe()
		b := &TLSBind{tcpConn: &net.TCPConn{}, tlsConn: tls.Client(client, &tls.Config{ServerName: "localhost"}), writer: NewFrameWriter(io.Discard)}
		done := make(chan struct{})
		go func() { defer close(done); _ = b.Send([][]byte{{1}}, nil) }()
		_ = b.Close()
		<-done
		_ = peer.Close()
		if b.Send(nil, nil) != net.ErrClosed {
			t.Fatal("send after close")
		}
	}
}

func TestConcurrentManagerStatusAndClose(t *testing.T) {
	m := NewStealthManager()
	m.bind = NewTLSBind("127.0.0.1", 1, "localhost")
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 50 {
			_, _, _, _ = m.Stats()
			_ = m.Down()
		}
	}()
	for range 50 {
		_ = m.Close()
	}
	<-done
}

func TestDialFailureDoesNotCloseBind(t *testing.T) {
	b := NewTLSBind("127.0.0.1", -1, "localhost")
	for range 2 {
		if err := b.Send(nil, nil); err == nil || err == net.ErrClosed {
			t.Fatalf("dial: %v", err)
		}
	}
	_ = b.Close()
	if b.Send(nil, nil) != net.ErrClosed {
		t.Fatal("explicit close lost")
	}
}

func TestCloseInterruptsStalledHandshake(t *testing.T) {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	_ = listener.SetDeadline(time.Now().Add(3 * time.Second))
	b := NewTLSBind("127.0.0.1", listener.Addr().(*net.TCPAddr).Port, "localhost")
	defer b.Close()
	recv, _, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	stopped := make(chan error, 1)
	go func() {
		_, err := recv[0]([][]byte{make([]byte, 2048)}, nil, nil)
		stopped <- err
	}()
	peer, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	_ = peer.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := peer.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	// Never answer the ClientHello. Closing must not wait for the TLS deadline.
	closed := make(chan struct{})
	go func() { _ = b.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("close blocked behind TLS handshake")
	}
	select {
	case err := <-stopped:
		if err != net.ErrClosed {
			t.Fatalf("receive: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("receiver still running")
	}
}

func TestOldReceiverCannotUseReopenedBind(t *testing.T) {
	b := NewTLSBind("127.0.0.1", -1, "localhost")
	first, _, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	_ = b.Close()
	if _, _, err := b.Open(0); err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if b.ctx.Err() != nil {
		t.Fatal("new bind inherited cancellation")
	}
	done := make(chan error, 1)
	go func() {
		_, err := first[0](nil, nil, nil)
		done <- err
	}()
	select {
	case err := <-done:
		if err != net.ErrClosed {
			t.Fatal("old receiver reached the new bind")
		}
	case <-time.After(time.Second):
		t.Fatal("old receiver did not exit")
	}
}
