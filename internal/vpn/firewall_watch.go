package vpn

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"sync"
)

// The table is shared across standalone and tunnel owners. Always take this
// lock after any per-owner lock. The watchdog never takes an owner lock here.
var firewallWriter struct {
	sync.Mutex
	active    *FirewallPolicy
	bootstrap bool
}

// Check the actual rules too. A marker alone cannot attest to the boot policy.
func prebootMatches(p FirewallPolicy) bool {
	if !PrebootStateExists() || PersistenceError() != nil {
		return false
	}
	rules, err := os.ReadFile(prebootRulesPath)
	if err != nil || string(rules) != buildPrebootRulesForPolicy(p) {
		return false
	}
	want, err := json.Marshal(p.normalized())
	if err != nil {
		return false
	}
	got, err := os.ReadFile(policyStatePath)
	return err == nil && bytes.Equal(got, want)
}

func ensureBootLocked(p FirewallPolicy) error {
	if prebootMatches(p) {
		return nil
	}
	return recordPersistence(WritePrebootPolicy(p))
}

// EnsureBootOnly repairs the next boot without changing the live table.
func EnsureBootOnly(p FirewallPolicy) error {
	firewallWriter.Lock()
	defer firewallWriter.Unlock()
	return ensureBootLocked(p)
}

// GuardAppliedPolicy can run during long connection attempts. Follow only
// the last successful transaction, never a pending or disk-supplied policy.
// A successful intentional deletion invalidates the snapshot under this lock.
func GuardAppliedPolicy() error {
	firewallWriter.Lock()
	defer firewallWriter.Unlock()
	if firewallWriter.active == nil {
		return nil
	}
	p := *firewallWriter.active
	// The bounded DoH lookup temporarily adds a marked rule. Still
	// repair a missing table or broken drop chains during the lookup.
	if firewallWriter.bootstrap && VerifyKillSwitch() == nil {
		return ensureBootLocked(p)
	}
	if VerifyKillSwitchPolicy(p) != nil {
		p = resolveFirewallLANGrants(p)
		if out, err := runNFTTransaction(buildReplaceScriptForPolicy(p)); err != nil {
			return fmt.Errorf("restore active firewall: %w: %s", err, out)
		}
		firewallWriter.active = &p
		if err := VerifyKillSwitchPolicy(p); err != nil {
			return err
		}
	}
	return ensureBootLocked(p)
}

// EnsureAppliedBoot repairs boot files from the last successful transaction.
func EnsureAppliedBoot() error {
	firewallWriter.Lock()
	defer firewallWriter.Unlock()
	if firewallWriter.active == nil {
		return fmt.Errorf("no active firewall policy")
	}
	return ensureBootLocked(*firewallWriter.active)
}
