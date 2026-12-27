package vpn

import (
	"errors"
	"fmt"
	"log"
	"os"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"pvpnex/internal/network"
)

// CleanupIfNoTunnel checks if pvpnex0 is still alive. If it is (kernel WG),
// the VPN is working fine without us — leave it alone. If pvpnex0 is gone
// (stealth userspace WG died with the process), clean up leftover rules.
func CleanupIfNoTunnel() {
	if _, err := netlink.LinkByName(InterfaceName); err == nil {
		// Interface exists — kernel WG VPN is still running, don't touch it
		return
	}
	// Interface is gone but rules may linger — clean up
	ForceCleanup()
}

// ForceCleanup removes leftover VPN tunnel state (interface, routes, rules,
// DNS, sysctl backup). It deliberately does NOT delete the kill-switch
// nftables table: startup reconciliation atomically replaces it, and deleting
// first would open an unprotected window if the state flag was lost or stale.
// When the user has disabled the kill switch, the daemon explicitly removes
// the table via DisableKillSwitch before running cleanup.
func ForceCleanup() {
	if err := RestoreNetwork(); err != nil {
		log.Printf("Network cleanup: %v", err)
	}
}

// RecoverNetwork is explicit console recovery with the daemon stopped
// and the network lock held. DNS conflicts must not prevent manual unlock.
func RecoverNetwork() error {
	return releaseFirewallAfterRestore(RestoreNetwork())
}

// RecoverForRemoval retains protection when the package manager must
// abort removal and retry after a network restoration conflict.
func RecoverForRemoval() error {
	if err := RestoreNetwork(); err != nil {
		return fmt.Errorf("network restoration failed, retaining firewall: %w", err)
	}
	return releaseFirewallAfterRestore(nil)
}

func releaseFirewallAfterRestore(restoreErr error) error {
	// Require positive confirmation that the tunnel is gone before removing
	// all protections in one nft transaction.
	_, err := netlink.LinkByName(InterfaceName)
	if err == nil {
		return errors.Join(restoreErr, fmt.Errorf("%s still exists, retaining firewall", InterfaceName))
	}
	if !errors.As(err, new(netlink.LinkNotFoundError)) {
		return errors.Join(restoreErr, fmt.Errorf("verify tunnel removal: %w", err))
	}
	return errors.Join(restoreErr, disableKillSwitch(buildRecoveryDeleteScript()))
}

// RestoreNetwork also works after a crash, without daemon memory.
func RestoreNetwork() error {
	result := RestoreSysctlState()
	result = errors.Join(result, network.RestoreDNSFiles())
	// Remove pvpnex0 interface if it still exists
	if link, err := netlink.LinkByName(InterfaceName); err == nil {
		switch link.Type() {
		case "wireguard", "tuntap", "tun":
			result = errors.Join(result, netlink.LinkDel(link))
		default:
			result = errors.Join(result, fmt.Errorf("unexpected %s interface named %s", link.Type(), InterfaceName))
		}
	} else if !errors.As(err, new(netlink.LinkNotFoundError)) {
		result = errors.Join(result, err)
	}
	return errors.Join(result, cleanupRules(), cleanupRoutes())
}

// PrebootStateExists reports whether the persistent kill-switch preference
// flag is present on disk. Startup cleanup uses it to avoid tearing down a
// table the preboot unit loaded or that the daemon should reconcile.
func PrebootStateExists() bool {
	_, err := os.Stat(prebootStatePath)
	return err == nil
}

func cleanupRules() error {
	var result error
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		rules, err := netlink.RuleList(family)
		if err != nil {
			if family != unix.AF_INET6 || !ipv6Unsupported(err) {
				result = errors.Join(result, err)
			}
			continue
		}
		for _, r := range rules {
			if ruleIsOurs(&r) {
				result = errors.Join(result, netlink.RuleDel(&r))
			}
		}
	}
	return result
}

// Legacy 51820 state cannot safely be distinguished from wg-quick.
const pvpnexProtocol = 197

func ruleIsOurs(r *netlink.Rule) bool {
	return r.Protocol == pvpnexProtocol && r.Mark == FWMark &&
		((r.Invert && r.Table == RouteTable && r.Priority == routeBasePriority) ||
			(!r.Invert && r.Table == 254 && r.Priority == routeBasePriority+1))
}

func cleanupRoutes() error {
	var result error
	// Since the TunnelVision fix (F-13) the VPN table contains more
	// than just the default route — a snapshot of main-table LAN
	// routes gets copied in at connect time so local network access
	// still works. Enumerate and delete everything in the table
	// rather than hard-coding a known list.
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		routes, err := netlink.RouteListFiltered(family, &netlink.Route{Table: RouteTable}, netlink.RT_FILTER_TABLE)
		if err != nil {
			if family != unix.AF_INET6 || !ipv6Unsupported(err) {
				result = errors.Join(result, err)
			}
			continue
		}
		for _, r := range routes {
			if r.Protocol != pvpnexProtocol {
				continue
			}
			rr := r
			result = errors.Join(result, netlink.RouteDel(&rr))
		}
	}
	return result
}
