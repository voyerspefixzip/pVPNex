package daemon

import (
	"errors"
	"strings"
	"testing"

	"pvpnex/internal/config"
	"pvpnex/internal/ipc"
)

func TestPrebootUnitStatusWarning(t *testing.T) {
	if got := prebootUnitStatusWarning("enabled\n", nil); got != "" {
		t.Fatalf("enabled unit warned: %q", got)
	}
	if got := prebootUnitStatusWarning("disabled\n", errors.New("exit status 1")); !strings.Contains(got, "disabled") {
		t.Fatalf("disabled unit not reported: %q", got)
	}
	if got := prebootUnitStatusWarning("enabled-runtime\n", nil); !strings.Contains(got, "enabled-runtime") {
		t.Fatalf("runtime-only enablement not reported: %q", got)
	}
}

func TestRecordKillSwitchFailure(t *testing.T) {
	d := New(config.DefaultConfig(), nil, nil)
	defer d.cancel()
	if d.killSwitchFailure() != "" {
		t.Fatal("unexpected initial kill switch failure")
	}
	d.recordKillSwitchResult(errors.New("apply failed"))
	if got := d.killSwitchFailure(); got != "apply failed" {
		t.Fatalf("failure = %q", got)
	}
	d.recordKillSwitchResult(nil)
	if got := d.killSwitchFailure(); got != "" {
		t.Fatalf("failure not cleared: %q", got)
	}
}

func TestSettingsSavedErrorMarksPersistence(t *testing.T) {
	resp := settingsSavedError("settings saved but apply failed: %v", "nft failed")
	if resp.OK || !resp.Saved || resp.Error != "settings saved but apply failed: nft failed" {
		t.Fatalf("unexpected response: %+v", resp)
	}
	resp = settingsSavedFailure(errors.New("sync failed"), "settings saved but apply failed: %v", "nft failed")
	if resp.OK || !resp.Saved || resp.Error != "settings saved but apply failed: nft failed; sync failed" {
		t.Fatalf("unexpected combined response: %+v", resp)
	}
}

func TestMergeFeaturePolicy(t *testing.T) {
	cfg := config.DefaultConfig()
	patch := ipc.SettingsUpdate{Scope: "preferences", Before: config.DefaultConfig(), Values: *cfg}
	patch.Values.Features.PortForwarding = true
	patch.Values.Features.ModerateNAT = true
	if mergeSettings(cfg, patch) == nil {
		t.Fatal("accepted conflicting IPC patch")
	}
	cfg = config.DefaultConfig()
	patch.Values.Features.PortForwarding = false
	patch.Values.Features.VPNAccelerator = false
	if err := mergeSettings(cfg, patch); err != nil {
		t.Fatal(err)
	}
	f := certificateFeatures(cfg.Features)
	if f.RandomNAT || f.PortForwarding || f.SplitTCP {
		t.Fatal(f)
	}
}
