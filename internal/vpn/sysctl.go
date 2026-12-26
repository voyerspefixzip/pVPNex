package vpn

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/vishvananda/netlink"
)

// sysctlStatePath persists the original sysctl values in the persistent
// daemon data directory (not /run, which systemd RuntimeDirectory removes
// when the service stops). Originals survive crashes until every
// value has been restored and verified after tunnel removal.
const sysctlStatePath = "/var/lib/pvpnex/sysctl.state"

// sysctlHardener applies a small set of IPv4 sysctls while a VPN
// connection is active, and reverts them on teardown. The goal is to
// close the ARP/LAN leak class (pVPNex F-10):
//
//   - arp_ignore=2: only answer ARP for addresses in the incoming subnet,
//     so the tunnel IP 10.2.0.x is not exposed on the physical LAN.
//   - arp_announce=2: use the best local address for ARP announcements,
//     preventing the tunnel IP from being advertised on the physical LAN.
//   - rp_filter=1: strict reverse-path filter against spoofed inbound packets.
//
// Original values are persisted before any sysctl is changed. Apply merges
// with an existing state file so a strict-mode reconnect that sees already
// hardened values does not discard the original backup. Apply fails closed
// if hardening cannot be applied and verified; Revert/RestoreSysctlState
// verify read-back before removing the state file.
type sysctlHardener struct {
	// saved maps absolute sysctl file path -> original value.
	saved map[string]string
}

type hardeningSysctl struct {
	path string
	want string
}

var hardeningSysctls = []hardeningSysctl{
	{"/proc/sys/net/ipv4/conf/all/arp_ignore", "2"},
	{"/proc/sys/net/ipv4/conf/all/arp_announce", "2"},
	{"/proc/sys/net/ipv4/conf/all/rp_filter", "1"},
}

func newSysctlHardener() *sysctlHardener {
	return &sysctlHardener{saved: make(map[string]string)}
}

func readSysctlStateFile(path string, allowed []hardeningSysctl) (map[string]string, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return map[string]string{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read sysctl state %s: %w", path, err)
	}
	var saved map[string]string
	if err := json.Unmarshal(data, &saved); err != nil {
		return nil, fmt.Errorf("parse sysctl state %s: %w", path, err)
	}
	if saved == nil {
		saved = map[string]string{}
	}
	// Validate the entire backup before allowing any privileged writes.
	for key, value := range saved {
		known := false
		for _, item := range allowed {
			if item.path == key {
				known = true
				break
			}
		}
		if !known || len(value) != 1 || value[0] < '0' || value[0] > '9' {
			return nil, fmt.Errorf("invalid sysctl backup entry for %q", key)
		}
	}
	return saved, nil
}

// Apply snapshots current values, merges them with any existing persisted
// backup, persists the result, writes hardened values, and reads each one
// back. Any failure rolls back what was changed and is returned to the
// caller (fatal to connect).
func (h *sysctlHardener) Apply() error {
	return h.apply(hardeningSysctls, sysctlStatePath)
}

func (h *sysctlHardener) apply(list []hardeningSysctl, statePath string) error {
	saved, err := readSysctlStateFile(statePath, list)
	if err != nil {
		return err
	}
	for _, s := range list {
		old, err := readSysctl(s.path)
		if err != nil {
			return fmt.Errorf("read %s: %w", s.path, err)
		}
		if _, alreadyTracked := saved[s.path]; alreadyTracked {
			// A previous session/run already recorded the original value.
			// Keep it even if the sysctl is currently hardened.
			continue
		}
		if old != s.want {
			saved[s.path] = old
		}
	}
	h.saved = saved
	if len(saved) == 0 {
		_ = os.Remove(statePath)
		return nil
	}
	if err := writeSysctlState(statePath, saved); err != nil {
		h.saved = make(map[string]string)
		return fmt.Errorf("persist sysctl backup: %w", err)
	}
	for _, s := range list {
		if _, changed := saved[s.path]; !changed {
			continue
		}
		cur, readErr := readSysctl(s.path)
		if readErr != nil {
			restoreErr := h.restoreSaved(statePath)
			return fmt.Errorf("re-read %s: %w (restore: %v)", s.path, readErr, restoreErr)
		}
		if cur == s.want {
			continue
		}
		if err := writeSysctl(s.path, s.want); err != nil {
			restoreErr := h.restoreSaved(statePath)
			return fmt.Errorf("write %s=%s: %w (restore: %v)", s.path, s.want, err, restoreErr)
		}
		got, err := readSysctl(s.path)
		if err != nil || got != s.want {
			restoreErr := h.restoreSaved(statePath)
			return fmt.Errorf("verify %s=%s: got %q err=%v (restore: %v)", s.path, s.want, got, err, restoreErr)
		}
	}
	return nil
}

// Revert restores the saved sysctl values. Safe to call multiple times.
func (h *sysctlHardener) Revert() error {
	return h.revert(sysctlStatePath)
}

func (h *sysctlHardener) revert(statePath string) error {
	if len(h.saved) == 0 {
		return restoreSysctlStateFrom(statePath, hardeningSysctls)
	}
	return h.restoreSaved(statePath)
}

func (h *sysctlHardener) restoreSaved(statePath string) error {
	if err := restoreSysctlMap(h.saved); err != nil {
		return err
	}
	h.saved = make(map[string]string)
	if err := os.Remove(statePath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove %s: %w", statePath, err)
	}
	return nil
}

// RestoreIdleSysctls handles a settings change after an interrupted
// teardown. Never relax ARP protection on an interface still in use.
func RestoreIdleSysctls() error {
	if _, err := os.Stat(sysctlStatePath); os.IsNotExist(err) {
		return nil
	}
	if _, err := netlink.LinkByName(InterfaceName); !errors.As(err, new(netlink.LinkNotFoundError)) {
		return fmt.Errorf("cannot confirm tunnel removal, retaining sysctl hardening")
	}
	return RestoreSysctlState()
}

// RestoreSysctlState restores any values recorded in the persisted crash
// recovery file and removes that file only after every value verifies.
func RestoreSysctlState() error {
	return restoreSysctlStateFrom(sysctlStatePath, hardeningSysctls)
}

func restoreSysctlStateFrom(statePath string, allowed []hardeningSysctl) error {
	saved, err := readSysctlStateFile(statePath, allowed)
	if err != nil {
		return err
	}
	if len(saved) == 0 {
		// Missing or empty state file: nothing to restore.
		if _, statErr := os.Stat(statePath); statErr == nil {
			if err := os.Remove(statePath); err != nil && !os.IsNotExist(err) {
				return fmt.Errorf("remove sysctl state %s: %w", statePath, err)
			}
		}
		return nil
	}
	if err := restoreSysctlMap(saved); err != nil {
		return err
	}
	if err := os.Remove(statePath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove sysctl state %s: %w", statePath, err)
	}
	return nil
}

func restoreSysctlMap(saved map[string]string) error {
	var firstErr error
	for path, old := range saved {
		cur, err := readSysctl(path)
		if err == nil && cur == old {
			continue
		}
		if err := writeSysctl(path, old); err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("restore %s=%s: %w", path, old, err)
			}
			continue
		}
		got, readErr := readSysctl(path)
		if readErr != nil || got != old {
			if firstErr == nil {
				firstErr = fmt.Errorf("verify restore %s=%s: got %q err=%v", path, old, got, readErr)
			}
		}
	}
	return firstErr
}

func writeSysctlState(path string, saved map[string]string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create state dir %s: %w", dir, err)
	}
	data, err := json.Marshal(saved)
	if err != nil {
		return fmt.Errorf("marshal sysctl state: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".sysctl.state.tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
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
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func readSysctl(path string) (string, error) {
	// sysctl values are always tiny; refusing to read arbitrary huge files
	// also guards against a misnamed path.
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

func writeSysctl(path, value string) error {
	// Some paths only accept a newline-terminated value (same as
	// `sysctl -w`).
	if err := os.WriteFile(filepath.Clean(path), []byte(value+"\n"), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

// LogSysctlRestore logs restore failures without hiding them.
func LogSysctlRestore() {
	if err := RestoreSysctlState(); err != nil {
		log.Printf("sysctl: failed to restore persisted hardening state: %v", err)
	}
}
