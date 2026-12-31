package network

import (
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"

	"github.com/godbus/dbus/v5"
)

// NMBackend manages DNS via NetworkManager's D-Bus API.
// When systemd-resolved is also running, DNS is set via resolved (preferred).
// Otherwise uses NM's conf.d global DNS override.
type NMBackend struct {
	conn      *dbus.Conn
	resolved  bool
	usedConfD bool // whether we wrote a conf.d snippet
}

func NewNMBackend() (*NMBackend, error) {
	conn, err := systemBus()
	if err != nil {
		return nil, fmt.Errorf("connect to system D-Bus: %w", err)
	}
	names, err := serviceNames(conn)
	if err != nil {
		return nil, err
	}
	resolved := slices.Contains(names, "org.freedesktop.resolve1")
	return &NMBackend{conn: conn, resolved: resolved}, nil
}

func (b *NMBackend) Name() string {
	if b.resolved {
		return "NetworkManager (via systemd-resolved)"
	}
	return "NetworkManager (D-Bus)"
}

func (b *NMBackend) SetDNS(ifIndex int, servers []net.IP) error {
	if b.resolved {
		return (&ResolvedBackend{conn: b.conn}).SetDNS(ifIndex, servers)
	}
	return b.setDNSViaConfD(servers)
}

func (b *NMBackend) RevertDNS(ifIndex int) error {
	if b.resolved {
		return (&ResolvedBackend{conn: b.conn}).RevertDNS(ifIndex)
	}
	// Always try conf.d revert — the file may exist from a previous
	// daemon instance even if usedConfD is false (in-memory state lost).
	return b.revertConfD()
}

func (b *NMBackend) setDNSViaConfD(servers []net.IP) error {
	if owner := resolvConfOwner(); owner != "" && owner != "NetworkManager" {
		return fmt.Errorf("DNS controlled by %s", owner)
	}
	if old, err := os.ReadFile(nmPath); err == nil && string(old) != nmGenerated {
		return fmt.Errorf("unexpected existing pVPNex DNS file")
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}
	conf := "[global-dns-domain-*]\nservers="
	for i, ip := range servers {
		if i > 0 {
			conf += ","
		}
		conf += ip.String()
	}
	conf += "\n"

	if conf != nmGenerated {
		return fmt.Errorf("unexpected VPN DNS")
	}
	if err := writeFileAtomic(nmPath, []byte(conf), 0644); err != nil {
		return fmt.Errorf("write NM DNS config: %w", err)
	}
	b.usedConfD = true

	if err := b.reload(); err != nil {
		return err
	}
	return b.VerifyDNS()
}

func (b *NMBackend) VerifyDNS() error {
	if b.resolved {
		return (&ResolvedBackend{conn: b.conn}).VerifyDNS()
	}
	data, err := os.ReadFile(resolvConf)
	if err != nil {
		return err
	}
	if !onlyVPNResolver(string(data)) {
		return fmt.Errorf("NetworkManager did not install exclusive Proton DNS")
	}
	return nil
}

func (b *NMBackend) reload() error {
	nm := b.conn.Object("org.freedesktop.NetworkManager", "/org/freedesktop/NetworkManager")
	return busCall(nm, "org.freedesktop.NetworkManager.Reload", uint32(0)).Err
}

func (b *NMBackend) revertConfD() error {
	data, err := os.ReadFile(nmPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if string(data) != nmGenerated {
		return fmt.Errorf("preserving changed NetworkManager DNS file")
	}
	if err := removeIfExists(nmPath); err != nil {
		return err
	}
	b.usedConfD = false
	return b.reload()
}

const nmPath = "/etc/NetworkManager/conf.d/pvpnex-dns.conf"
const nmGenerated = "[global-dns-domain-*]\nservers=10.2.0.1\n"

func onlyVPNResolver(data string) bool {
	found := false
	for _, line := range strings.Split(data, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "nameserver" {
			continue
		}
		if len(fields) < 2 || fields[1] != "10.2.0.1" {
			return false
		}
		found = true
	}
	return found
}

// RestoreDNSFiles checks both durable backends even if detection changed.
func RestoreDNSFiles() error {
	directErr := NewDirectBackend().RevertDNS(0)
	if _, err := os.Stat(nmPath); os.IsNotExist(err) {
		return directErr
	}
	nm, err := NewNMBackend()
	if err == nil {
		err = nm.revertConfD()
	}
	return errors.Join(directErr, err)
}
