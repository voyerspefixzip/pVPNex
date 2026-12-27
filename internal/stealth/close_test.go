package stealth

import (
	"crypto/tls"
	"io"
	"net"
	"testing"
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
