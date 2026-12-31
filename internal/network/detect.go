package network

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sync/singleflight"
)

// DetectBackend auto-detects the active network stack and returns
// the appropriate DNS backend.
//
// Detection order:
// 1. NetworkManager (D-Bus: org.freedesktop.NetworkManager)
// 2. systemd-resolved (D-Bus: org.freedesktop.resolve1)
// 3. Direct /etc/resolv.conf manipulation (fallback)
func DetectBackend() (DNSBackend, error) {
	conn, err := systemBus()
	if errors.Is(err, context.DeadlineExceeded) {
		return nil, err
	}
	if err != nil {
		return detectDirect()
	}
	names, err := serviceNames(conn)
	if err != nil {
		return nil, fmt.Errorf("detect DNS manager: %w", err)
	}
	resolved := slices.Contains(names, "org.freedesktop.resolve1")
	if slices.Contains(names, "org.freedesktop.NetworkManager") {
		return &NMBackend{conn: conn, resolved: resolved}, nil
	}
	if resolved {
		return &ResolvedBackend{conn: conn}, nil
	}
	return detectDirect()
}

// Reject known conflicts before any certificate request. SetDNS repeats
// these checks against the actual file just before installing the resolver.
func detectDirect() (DNSBackend, error) {
	b := NewDirectBackend()
	current, err := b.current()
	if err != nil {
		return nil, err
	}
	if owner := resolverManager(string(current)); owner != "" {
		return nil, fmt.Errorf("DNS controlled by %s, configure a supported resolver before connecting", owner)
	}
	return b, nil
}

const busTimeout = 3 * time.Second

var busOpening singleflight.Group

// SystemBus owns a shared connection and has no context parameter. Bound
// the wait and share any stalled handshake rather than stacking dialers.
func systemBus() (*dbus.Conn, error) {
	ch := busOpening.DoChan("system", func() (any, error) { return dbus.SystemBus() })
	select {
	case result := <-ch:
		if result.Err != nil {
			return nil, result.Err
		}
		return result.Val.(*dbus.Conn), nil
	case <-time.After(busTimeout):
		return nil, fmt.Errorf("system D-Bus: %w", context.DeadlineExceeded)
	}
}

func busCall(obj dbus.BusObject, method string, args ...any) *dbus.Call {
	ctx, cancel := context.WithTimeout(context.Background(), busTimeout)
	defer cancel()
	return obj.CallWithContext(ctx, method, 0, args...)
}

func serviceNames(conn *dbus.Conn) ([]string, error) {
	obj := conn.Object("org.freedesktop.DBus", "/org/freedesktop/DBus")
	var names []string
	err := busCall(obj, "org.freedesktop.DBus.ListNames").Store(&names)
	return names, err
}
