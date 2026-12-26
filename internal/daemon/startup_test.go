package daemon

import (
	"testing"

	"pvpnex/internal/api"
	"pvpnex/internal/config"
)

func TestStandalonePolicyFollowsClientPins(t *testing.T) {
	c := api.NewClient(nil)
	d := New(config.DefaultConfig(), c, nil)
	defer d.cancel()
	if len(d.startupFirewallPolicy().APIIPs) != 0 {
		t.Fatal("startup must wait for DoH")
	}
	for _, addr := range []string{"192.0.2.3", "192.0.2.4"} {
		c.SetPinnedAPIIPs([]string{addr})
		p := d.startupFirewallPolicy()
		if len(p.APIIPs) != 1 || p.APIIPs[0].String() != addr || p.APIPort != 443 {
			t.Fatal("firewall and API client disagree")
		}
	}
}
