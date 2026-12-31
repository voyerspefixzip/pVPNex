package vpn

import (
	"context"
	"fmt"
	"net"
	"syscall"
	"time"

	"pvpnex/internal/api"

	"golang.org/x/sys/unix"
)

// ResolveAPIHosts refreshes the API address only over the authenticated
// tunnel. Binding the socket prevents a route fallback during teardown.
func ResolveAPIHosts(baseURL string) ([]net.IP, error) {
	return resolveAPIHosts(context.Background(), baseURL)
}

func resolveAPIHosts(parent context.Context, baseURL string) ([]net.IP, error) {
	if baseURL != api.DefaultBaseURL {
		return nil, fmt.Errorf("unexpected API origin")
	}
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	dialer := net.Dialer{Control: func(_, _ string, raw syscall.RawConn) error {
		var bindErr error
		if err := raw.Control(func(fd uintptr) {
			bindErr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, InterfaceName)
		}); err != nil {
			return err
		}
		return bindErr
	}}
	resolver := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, network, "10.2.0.1:53")
	}}
	ips, err := resolver.LookupIP(ctx, "ip4", "vpn-api.proton.me.")
	if err != nil {
		return nil, err
	}
	for _, ip := range ips {
		if ip.To4() == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() {
			return nil, fmt.Errorf("non-public API address")
		}
	}
	return ips, nil
}
