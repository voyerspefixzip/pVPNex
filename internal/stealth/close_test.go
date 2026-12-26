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
