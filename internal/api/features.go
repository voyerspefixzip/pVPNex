package api

import (
	"context"
	"fmt"
	"time"
)

// A missing rollout flag conveys no entitlement information. A negative
// response is authoritative, even on a paid plan.
func (f CertificateFeatures) Check(tier int, server *LogicalServer, flags FeatureFlags) error {
	switch {
	case f.PortForwarding && !f.RandomNAT:
		return fmt.Errorf("port forwarding conflicts with Moderate NAT")
	case (f.PortForwarding || !f.RandomNAT) && tier <= 0:
		return fmt.Errorf("port forwarding and Moderate NAT require a paid plan")
	case f.PortForwarding && server != nil && !server.IsP2P():
		return fmt.Errorf("port forwarding requires a P2P server")
	case f.PortForwarding && flags.PortForwarding != nil && !*flags.PortForwarding:
		return fmt.Errorf("port forwarding was disabled by Proton")
	case !f.RandomNAT && flags.ModerateNAT != nil && !*flags.ModerateNAT:
		return fmt.Errorf("moderate NAT was disabled by Proton")
	}
	return nil
}

// Resolve requested flags before requesting a certificate so Local Agent
// receives exactly the same settings. Accelerator is an optional preference.
func (c *Client) ResolveFeatures(ctx context.Context, f CertificateFeatures, tier int, server *LogicalServer) (CertificateFeatures, error) {
	if err := f.Check(tier, server, FeatureFlags{}); err != nil {
		return f, err
	}
	if !f.PortForwarding && f.RandomNAT && !f.SplitTCP {
		return f, nil
	}
	check, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cfg, err := c.GetClientConfig(check)
	if err != nil {
		if f.PortForwarding || !f.RandomNAT || IsAuthError(err) || ctx.Err() != nil {
			return f, fmt.Errorf("check Proton features: %w", err)
		}
		return f, nil
	}
	flags := cfg.FeatureFlags
	if flags.VpnAccelerator != nil && !*flags.VpnAccelerator {
		f.SplitTCP = false
	}
	return f, f.Check(tier, server, flags)
}
