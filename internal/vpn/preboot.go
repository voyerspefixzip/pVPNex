package vpn

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
)

// Pre-boot kill switch persistence.
//
// The runtime kill switch (KillSwitch.Enable) is installed by pvpnexd after
// the daemon starts — too late to catch the boot-window leak documented in
// pre-v0.2.1 finding F-3. To close that window, we persist the same drop
// policy + allow set as a file that a oneshot systemd unit loads before
// any network interface is brought up.
//
// Layout:
//   /var/lib/pvpnex/preboot.nft      — nftables ruleset file, loaded by
//                                    pvpnex-preboot-killswitch.service via
//                                    `nft -f`.
//   /var/lib/pvpnex/killswitch.state — zero-byte marker. Presence means "the
//                                    user had the kill switch enabled on
//                                    the last connect; reinstate at boot".
//
// Both files live in /var/lib so they persist across reboots (unlike /run)
// and are writable only by the daemon (which runs as root).

const (
	prebootDir       = "/var/lib/pvpnex"
	prebootRulesPath = "/var/lib/pvpnex/preboot.nft"
	prebootStatePath = "/var/lib/pvpnex/killswitch.state"
	// Diagnostic snapshot only. Never use this file to authorize an endpoint.
	apiIPsPath = "/var/lib/pvpnex/api-ips.txt"
	// policyStatePath stores the last firewall policy so startup can
	// reconcile the live nftables table with the persisted boot policy.
	policyStatePath = "/var/lib/pvpnex/killswitch-policy.json"
)

// WritePrebootKillSwitch persists the current kill switch state so that
// an early-boot systemd oneshot can reinstate the same drop policy before
// the network comes up on the next boot. serverIP is the last-connected
// VPN endpoint; apiIPs are the pre-resolved Proton API addresses.
//
// This function is best-effort: if it fails (eg. /var/lib not writable,
// or /var/lib/pvpnex can't be created), it logs via the returned error but
// the runtime kill switch still works. Callers should surface the error
// via the daemon log, not abort the connect.
func WritePrebootKillSwitch(serverIP net.IP, apiIPs []net.IP) error {
	return WritePrebootPolicy(FirewallPolicy{
		ServerIP:    serverIP,
		APIIPs:      apiIPs,
		Protocol:    "wireguard",
		StealthPort: stealthDefaultPort,
		APIPort:     apiDefaultPort,
	})
}

// WritePrebootPolicy persists the current firewall policy so the early-boot
// oneshot can reinstate it before any network interface comes up.
func WritePrebootPolicy(policy FirewallPolicy) error {
	if err := os.MkdirAll(prebootDir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", prebootDir, err)
	}

	policy = policy.normalized()
	rules := buildPrebootRulesForPolicy(policy)
	if err := writeFileAtomic(prebootRulesPath, []byte(rules), 0o600); err != nil {
		return fmt.Errorf("write %s: %w", prebootRulesPath, err)
	}

	// Diagnostic snapshot only. Never read as a bootstrap source.
	var apiBuf strings.Builder
	apiBuf.WriteString("# pVPNex API firewall snapshot. Not a source of bootstrap addresses.\n")
	for _, addr := range uniqueIPv4(policy.APIIPs) {
		apiBuf.WriteString(addr)
		apiBuf.WriteByte('\n')
	}
	if err := writeFileAtomic(apiIPsPath, []byte(apiBuf.String()), 0o600); err != nil {
		return fmt.Errorf("write %s: %w", apiIPsPath, err)
	}

	// Persist the full policy so the daemon can compare/reapply it on
	// startup without having to reverse-engineer the nftables text.
	policyJSON, err := json.Marshal(policy)
	if err != nil {
		return fmt.Errorf("marshal firewall policy: %w", err)
	}
	if err := writeFileAtomic(policyStatePath, policyJSON, 0o600); err != nil {
		return fmt.Errorf("write %s: %w", policyStatePath, err)
	}

	// Touch the state flag to mark the kill switch as "should be on at boot".
	f, err := os.OpenFile(prebootStatePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("create %s: %w", prebootStatePath, err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return fmt.Errorf("sync %s: %w", prebootStatePath, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close %s: %w", prebootStatePath, err)
	}

	// Sync the parent directory so the rename and the state-flag creation
	// are actually committed to stable storage. Without this, a sudden
	// power-off can lose the directory entries even though the file data
	// itself was fsynced by writeFileAtomic.
	if err := fsyncDir(prebootDir); err != nil {
		return fmt.Errorf("fsync %s: %w", prebootDir, err)
	}

	return nil
}

// fsyncDir opens path as a directory and calls fsync on it, so that the
// directory entries (renames and new-file creations within it) are
// durable across a power loss.
func fsyncDir(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// LoadPersistedFirewallPolicy reads the policy written by the last
// WritePrebootPolicy call. Used at daemon startup to reconcile actual rules
// with the persisted policy.
func LoadPersistedFirewallPolicy() (FirewallPolicy, error) {
	var p FirewallPolicy
	data, err := os.ReadFile(policyStatePath)
	if err != nil {
		return p, err
	}
	if err := json.Unmarshal(data, &p); err != nil {
		return FirewallPolicy{}, fmt.Errorf("parse %s: %w", policyStatePath, err)
	}
	return p.normalized(), nil
}

// ClearPrebootKillSwitch removes the state flag so the early-boot unit
// skips on the next reboot. The ruleset file is left in place for debug
// inspection — it's harmless without the flag.
func ClearPrebootKillSwitch() error {
	if err := os.Remove(prebootStatePath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove %s: %w", prebootStatePath, err)
	}
	if err := fsyncDir(prebootDir); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("sync marker removal: %w", err)
	}
	return nil
}

// writeFileAtomic writes data to path via a tempfile + rename, so that a
// crash mid-write never leaves a half-written ruleset that nft would
// refuse to parse.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".preboot.nft.tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() {
		// Cleanup if rename didn't happen
		os.Remove(tmpPath)
	}()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}

// buildPrebootRules builds the nftables ruleset loaded by the oneshot
// systemd unit at boot, before any network interface comes up. It
// deliberately MIRRORS the runtime ruleset (buildRules) so there is no
// gap in policy between pre-boot and runtime — pvpnexd replaces this table
// with its live version once it has started and connected.
//
// Critical differences from buildRules:
//   - API addresses and LAN rules must be established anew after boot.
//   - The last-connected VPN server endpoint remains scoped to its ports.
//   - `oif "pvpnex0" accept` is kept so that if pvpnexd brings the tunnel up
//     later, tunnel traffic is accepted without re-loading the table.
func buildPrebootRules(serverIP net.IP, apiIPs []net.IP) string {
	return buildPrebootRulesForPolicy(FirewallPolicy{
		ServerIP:    serverIP,
		APIIPs:      apiIPs,
		Protocol:    "smart",
		StealthPort: stealthDefaultPort,
		APIPort:     apiDefaultPort,
	})
}

// buildPrebootRulesForPolicy renders the same policy as the runtime table,
// but bakes only server IPs directly into the chains because the preboot
// unit runs before pvpnexd can populate a named set. Both the output and
// forward chains are present from boot so container/VM traffic is covered
// before the daemon starts.
func buildPrebootRulesForPolicy(p FirewallPolicy) string {
	p = p.normalized()
	// The previous boot's interface name and subnet do not establish
	// that the host is still attached to the same LAN.
	p.LANResolved = true
	p.LANRules = nil

	serverBlock := "        # (no pinned VPN server IP)\n"
	if baked := p.bakedServerRules("        "); baked != "" {
		serverBlock = "        # Last-connected VPN server endpoint\n" + baked
	}

	return fmt.Sprintf(`# pVPNex pre-boot kill switch ruleset.
# Generated by pvpnexd from the same policy as the runtime table; loaded by
# pvpnex-preboot-killswitch.service before any network interface comes up.
# pvpnexd replaces this table with its runtime version when the daemon
# starts. DO NOT edit by hand — changes will be overwritten.
#
# "oifname" is used instead of "oif" because this file is loaded before the
# pvpnex0 tunnel exists and "oif" resolves to an interface index at load time.

table inet %s {
    chain output {
        type filter hook output priority 0; policy drop;

        # Loopback — always allowed
        oifname "lo" accept

        # Tunnel — matches once pvpnexd has brought pvpnex0 up.
        oifname "%s" accept

        # LAN access never grants direct DNS, DoT or DoQ.
        udp dport 53 drop
        tcp dport 53 drop
        udp dport 853 drop
        tcp dport 853 drop

%s
        # No cached API or LAN grants before startup reconciliation.
%s
        # DHCPv4 is scoped to IPv4, non-tunnel egress, and client ports.
%s
        drop
    }

    chain forward {
        type filter hook forward priority filter; policy drop;

        oifname "%s" accept

        # LAN access never grants direct DNS, DoT or DoQ.
        udp dport 53 drop
        tcp dport 53 drop
        udp dport 853 drop
        tcp dport 853 drop
        iifname "%s" ct state established,related accept

%s
        drop
    }
}
`, tableName, InterfaceName, serverBlock, p.lanRules("        "), p.dhcpRules("        "), InterfaceName, InterfaceName, p.forwardLANRules("        "))
}
