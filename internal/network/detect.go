package network

import (
	"fmt"

	"github.com/godbus/dbus/v5"
)

// DetectBackend auto-detects the active network stack and returns
// the appropriate DNS backend.
//
// Detection order:
// 1. NetworkManager (D-Bus: org.freedesktop.NetworkManager)
// 2. systemd-resolved (D-Bus: org.freedesktop.resolve1)
// 3. Direct /etc/resolv.conf manipulation (fallback)
func DetectBackend() (DNSBackend, error) {
	conn, err := dbus.SystemBus()
	if err != nil {
		// No D-Bus at all — use direct fallback
		return detectDirect()
	}
	// Do NOT close conn — dbus.SystemBus() returns a shared singleton

	// Check NetworkManager
	if isServiceActive(conn, "org.freedesktop.NetworkManager") {
		return NewNMBackend()
	}

	// Check systemd-resolved
	if isServiceActive(conn, "org.freedesktop.resolve1") {
		return NewResolvedBackend()
	}

	// Fallback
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

// isServiceActive checks if a D-Bus service is available and responding.
func isServiceActive(conn *dbus.Conn, service string) bool {
	obj := conn.Object("org.freedesktop.DBus", "/org/freedesktop/DBus")
	var names []string
	err := obj.Call("org.freedesktop.DBus.ListNames", 0).Store(&names)
	if err != nil {
		return false
	}
	for _, name := range names {
		if name == service {
			return true
		}
	}
	return false
}
