package daemon

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"strings"
	"time"

	"pvpnex/internal/vpn"
)

const killSwitchWatchInterval = 10 * time.Second

// startupFirewallPolicy builds the policy for startup reconciliation and
// for enabling the kill switch while no tunnel is connected. Persisted
// endpoint details are kept, while user-editable options come from the
// freshly loaded config.
func (d *Daemon) startupFirewallPolicy() vpn.FirewallPolicy {
	p := vpn.FirewallPolicy{}
	if vpn.PrebootStateExists() {
		if loaded, err := vpn.LoadPersistedFirewallPolicy(); err == nil {
			p = loaded
		}
	}
	// Never trust legacy system-DNS caches for the first connection.
	p.APIIPs = nil
	if d.client != nil {
		for _, addr := range d.client.PinnedAPIIPs() {
			if ip := net.ParseIP(addr); ip.To4() != nil {
				p.APIIPs = append(p.APIIPs, ip)
			}
		}
	}
	cfg := d.configSnapshot()
	p.Protocol = cfg.Connection.Protocol
	if p.StealthPort <= 0 {
		p.StealthPort = 443
	}
	p.AllowedLAN = cfg.Firewall.LANPrefixes()
	p.AllowDHCPv6 = cfg.Firewall.AllowDHCPv6
	if d.client != nil {
		p.APIPort = vpn.APIPortFromBaseURL(d.client.BaseURL())
	}
	return p.CurrentLAN()
}

// reconcileStartupKillSwitch checks the actual nftables table against the
// persistent preference and repairs any difference with an atomic apply.
func (d *Daemon) reconcileStartupKillSwitch() error {
	if !d.cfg.Connection.KillSwitch {
		if err := vpn.FinishUpgrade(); err != nil {
			return err
		}
		d.refreshBootstrap(false)
		return nil
	}
	hadMarker := vpn.PrebootStateExists()
	tableOK := vpn.VerifyKillSwitch() == nil
	if hadMarker != tableOK {
		log.Printf("Kill switch startup state mismatch: preference marker=%v live table=%v; reconciling", hadMarker, tableOK)
	}
	policy := d.startupFirewallPolicy()
	if err := vpn.ApplyStartupKillSwitch(policy); err != nil {
		return fmt.Errorf("kill switch startup reconciliation failed: %w", err)
	}
	if err := vpn.FinishUpgrade(); err != nil {
		return err
	}
	// Protect the entire lookup window, including a crash on first run.
	// Reapply even on errors to remove the transient DoH set immediately.
	d.refreshBootstrap(true)
	if err := vpn.ApplyStartupKillSwitch(d.startupFirewallPolicy()); err != nil {
		return fmt.Errorf("finalize bootstrap firewall: %w", err)
	}
	log.Printf("Kill switch active and reconciled on startup")
	return nil
}

func (d *Daemon) refreshBootstrap(protected bool) {
	d.client.SetPinnedAPIIPs(nil)
	ips, err := vpn.BootstrapAPI(d.ctx, protected)
	if err != nil {
		log.Printf("Proton API DoH bootstrap unavailable, API disabled pending retry: %v", err)
		return
	}
	addrs := make([]string, 0, len(ips))
	for _, ip := range ips {
		addrs = append(addrs, ip.String())
	}
	d.client.SetPinnedAPIIPs(addrs)
	log.Printf("Proton API bootstrap via DoH succeeded (%d addresses)", len(addrs))
}

// applyStandaloneKillSwitch handles enable/disable when no connected
// Connection object exists to receive SetKillSwitch.
func (d *Daemon) applyStandaloneKillSwitch(enabled bool) error {
	d.runtimeOff.Store(false)
	if !enabled {
		return errors.Join(vpn.DisableKillSwitch(), vpn.RestoreIdleSysctls())
	}
	return vpn.ApplyStartupKillSwitch(d.startupFirewallPolicy())
}

// finishIdleDisconnect keeps the early boot preference on an intentional disconnect.
func (d *Daemon) finishIdleDisconnect() error {
	cfg := d.configSnapshot()
	if !cfg.Connection.KillSwitch || cfg.Connection.StrictKillSwitch {
		return nil
	}
	d.runtimeOff.Store(true)
	return d.ensureIdleProtection()
}
func (d *Daemon) ensureIdleProtection() error {
	if err := vpn.EnsureBootOnly(d.startupFirewallPolicy()); err != nil {
		return err
	}
	if vpn.KillSwitchTableAbsent() {
		return nil
	}
	return vpn.DisableKillSwitchRuntime()
}

func (d *Daemon) killSwitchFailure() string {
	d.ksHealthMu.Lock()
	defer d.ksHealthMu.Unlock()
	return d.killSwitchErr
}

// recordKillSwitchResult keeps the latest enforcement failure visible to
// status even when the runtime table still verifies against an older policy.
func (d *Daemon) recordKillSwitchResult(err error) {
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	d.ksHealthMu.Lock()
	prev := d.killSwitchErr
	d.killSwitchErr = msg
	d.ksHealthMu.Unlock()
	if msg == prev {
		return
	}
	if err != nil {
		log.Printf("Kill switch enforcement failed: %v", err)
	} else if prev != "" {
		log.Printf("Kill switch enforcement recovered")
	}
}

func (d *Daemon) prebootWarning() string {
	d.ksHealthMu.Lock()
	defer d.ksHealthMu.Unlock()
	return d.prebootWarn
}

func prebootUnitStatusWarning(state string, err error) string {
	state = strings.TrimSpace(state)
	if err == nil && state == "enabled" {
		return ""
	}
	if state == "" {
		if err != nil {
			state = err.Error()
		} else {
			state = "unknown"
		}
	}
	return fmt.Sprintf("preboot kill switch unit pvpnex-preboot-killswitch.service is %s", state)
}

func checkPrebootUnit() string {
	if fi, err := os.Stat("/run/systemd/system"); err != nil || !fi.IsDir() {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "systemctl", "is-enabled", "pvpnex-preboot-killswitch.service").CombinedOutput()
	return prebootUnitStatusWarning(string(out), err)
}

func (d *Daemon) refreshPrebootWarning() {
	warn := ""
	if cfg := d.configSnapshot(); cfg != nil && cfg.Connection.KillSwitch {
		warn = checkPrebootUnit()
	}
	d.ksHealthMu.Lock()
	prev := d.prebootWarn
	d.prebootWarn = warn
	d.ksHealthMu.Unlock()
	if warn != prev {
		if warn != "" {
			log.Printf("Kill switch boot protection warning: %s", warn)
		} else if prev != "" {
			log.Printf("Kill switch boot protection restored")
		}
	}
}

func (d *Daemon) watchKillSwitch() {
	ticker := time.NewTicker(killSwitchWatchInterval)
	defer ticker.Stop()
	for ticks := 1; ; ticks++ {
		select {
		case <-d.ctx.Done():
			return
		case <-ticker.C:
			if ticks%6 == 0 {
				d.refreshPrebootWarning()
			}
			d.reconcileKillSwitch()
		}
	}
}

// Never wait on a route or handshake just to check the kernel table.
func (d *Daemon) guardTransition() {
	if err := vpn.GuardAppliedPolicy(); err != nil {
		d.recordKillSwitchResult(err)
	}
}

// reconcileKillSwitch repairs drift such as an external nftables flush, a
// missing preboot marker, or a failed apply once its cause clears. It never
// re-enables a non-strict disconnect the user intentionally performed.
func (d *Daemon) reconcileKillSwitch() {
	if d.ctx.Err() != nil {
		return
	}
	if !d.connectMu.TryLock() {
		d.guardTransition()
		return
	}
	defer d.connectMu.Unlock()
	if d.ctx.Err() != nil {
		return
	}
	cfg := d.configSnapshot()
	if cfg == nil {
		return
	}
	d.mu.RLock()
	conn := d.conn
	pending := d.attemptServer
	d.mu.RUnlock()
	if pending != nil {
		d.guardTransition()
		return
	}

	failed := d.killSwitchFailure() != ""
	if !cfg.Connection.KillSwitch {
		if !failed {
			return
		}
		if conn != nil && conn.State() == vpn.StateConnected {
			d.recordKillSwitchResult(conn.ApplyKillSwitchSettings(false, cfg.Connection.StrictKillSwitch, cfg.Firewall.LANPrefixes(), cfg.Firewall.AllowDHCPv6))
			return
		}
		if conn == nil || conn.State() == vpn.StateDisconnected || conn.State() == vpn.StateError {
			d.recordKillSwitchResult(d.applyStandaloneKillSwitch(false))
		}
		return
	}

	repair := func(reason string, apply func() error) {
		if !failed {
			log.Printf("Kill switch drift detected (%s); repairing", reason)
		}
		err := apply()
		d.recordKillSwitchResult(err)
		if err == nil && !failed {
			log.Printf("Kill switch drift repaired (%s)", reason)
		}
	}

	if conn == nil && d.runtimeOff.Load() && !cfg.Connection.StrictKillSwitch {
		d.recordKillSwitchResult(d.ensureIdleProtection())
		return
	}
	bootFailed := vpn.EnsureAppliedBoot() != nil
	reason := "enforcement retry"
	if bootFailed {
		reason = "preboot repair failed"
	}
	if conn == nil || conn.State() == vpn.StateError {
		policyErr := vpn.VerifyKillSwitchPolicy(d.startupFirewallPolicy())
		if !failed && !bootFailed && policyErr == nil {
			return
		}
		if !bootFailed && !failed {
			reason = "idle policy mismatch"
		}
		repair(reason, func() error {
			return vpn.ApplyStartupKillSwitch(d.startupFirewallPolicy())
		})
		return
	}

	switch conn.State() {
	case vpn.StateConnected:
		policyErr := vpn.VerifyKillSwitchPolicy(conn.FirewallPolicy())
		if !failed && !bootFailed && policyErr == nil {
			return
		}
		if !bootFailed && !failed {
			reason = "connected policy mismatch"
		}
		repair(reason, func() error {
			return conn.ApplyKillSwitchSettings(true, cfg.Connection.StrictKillSwitch, cfg.Firewall.LANPrefixes(), cfg.Firewall.AllowDHCPv6)
		})
	case vpn.StateConnecting, vpn.StateReconnecting, vpn.StateDisconnecting, vpn.StateDisconnected:
		d.guardTransition()
	}
}

// retryBootstrap returns true only for an attempted, unsuccessful retry.
func (d *Daemon) retryBootstrap() bool {
	if !d.connectMu.TryLock() {
		return false
	}
	defer d.connectMu.Unlock()
	d.mu.RLock()
	idle := d.conn == nil && d.attemptServer == nil
	d.mu.RUnlock()
	if !idle || d.ctx.Err() != nil || len(d.client.PinnedAPIIPs()) != 0 {
		return false
	}
	protected := d.configSnapshot().Connection.KillSwitch && !d.runtimeOff.Load()
	if protected {
		if err := vpn.ApplyStartupKillSwitch(d.startupFirewallPolicy()); err != nil {
			d.recordKillSwitchResult(err)
			return true
		}
	}
	d.refreshBootstrap(protected)
	if protected {
		d.recordKillSwitchResult(vpn.ApplyStartupKillSwitch(d.startupFirewallPolicy()))
	}
	if len(d.client.PinnedAPIIPs()) == 0 {
		return true
	}
	// Missing pins can grow the session retry delay while offline. Allow
	// the next verification now, still honoring API rate limiting.
	if d.initSessionMu.TryLock() {
		if d.client.RateLimitedFor() == 0 {
			d.noteInitResult(nil)
		}
		d.initSessionMu.Unlock()
	}
	return false
}
