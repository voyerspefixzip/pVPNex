package vpn

import (
	"fmt"
	"strings"
	"time"
)

// Adding before deleting also works when the table is already absent.
const deleteIngressScript = `add table inet pvpnex_ingress
delete table inet pvpnex_ingress
`

func buildRecoveryDeleteScript() string {
	return buildDeleteScript() + deleteIngressScript + deleteUpgradeGuard
}

// Separate from the optional outbound kill switch. This table has no
// effect on management traffic arriving on LAN interfaces.
// Remote-initiated flows stay in the original direction on ingress even
// after establishment. Only replies to outbound flows skip the lease sets.
func ingressScript(l leases, now time.Time) string {
	var b strings.Builder
	b.WriteString(deleteIngressScript + `table inet pvpnex_ingress {
`)
	for i, proto := range protocols {
		fmt.Fprintf(&b, " set %s_ports { type inet_service; flags timeout;", proto)
		if ms := l[i].expires.Sub(now).Milliseconds(); ms > 0 && l[i].port >= 1024 {
			fmt.Fprintf(&b, " elements = { %d timeout %dms };", l[i].port, ms)
		}
		b.WriteString(" }\n")
	}
	fmt.Fprintf(&b, ` chain input {
  type filter hook input priority -10; policy accept;
  iifname != %q return
  ct state established ct direction reply accept
  ct state related meta l4proto { icmp, ipv6-icmp } accept
  ct status dnat drop
  ip daddr %s ct state { new, established } tcp dport @tcp_ports accept
  ip daddr %s ct state { new, established } udp dport @udp_ports accept
  drop
 }
 chain forward {
  type filter hook forward priority -10; policy accept;
  iifname != %q return
  ct state established ct direction reply accept
  ct state related meta l4proto { icmp, ipv6-icmp } accept
  drop
 }
}
`, InterfaceName, natPMPLocalIP, natPMPLocalIP, InterfaceName)
	return b.String()
}

func installIngress(l leases) error {
	if out, err := runNFTTransaction(ingressScript(l, time.Now())); err != nil {
		return fmt.Errorf("tunnel ingress firewall: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
