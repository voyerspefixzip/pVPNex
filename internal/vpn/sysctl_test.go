package vpn

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestRestoreSysctlStateFrom_RestoresAndRemoves(t *testing.T) {
	dir := t.TempDir()
	sysctlFile := filepath.Join(dir, "rp_filter")
	if err := os.WriteFile(sysctlFile, []byte("2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(dir, "sysctl.state")
	data, err := json.Marshal(map[string]string{sysctlFile: "0"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, data, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := restoreSysctlStateFrom(statePath, []hardeningSysctl{{path: sysctlFile}}); err != nil {
		t.Fatalf("restoreSysctlStateFrom: %v", err)
	}
	got, err := os.ReadFile(sysctlFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "0\n" {
		t.Errorf("restored value = %q, want 0", string(got))
	}
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Errorf("state file still exists after successful restore: %v", err)
	}
}

func TestSysctlHardener_PreservesOriginalAcrossReconnect(t *testing.T) {
	dir := t.TempDir()
	sysctlFile := filepath.Join(dir, "rp_filter")
	if err := os.WriteFile(sysctlFile, []byte("0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(dir, "sysctl.state")
	list := []hardeningSysctl{{path: sysctlFile, want: "2"}}

	h1 := newSysctlHardener()
	if err := h1.apply(list, statePath); err != nil {
		t.Fatalf("first apply: %v", err)
	}
	if got, _ := os.ReadFile(sysctlFile); string(got) != "2\n" {
		t.Fatalf("after first apply = %q, want 2", got)
	}

	// Simulates strict-mode reconnect: value is already hardened, but a new
	// hardener must keep the original backup from the state file.
	h2 := newSysctlHardener()
	if err := h2.apply(list, statePath); err != nil {
		t.Fatalf("second apply: %v", err)
	}
	saved, err := readSysctlStateFile(statePath, list)
	if err != nil {
		t.Fatal(err)
	}
	if saved[sysctlFile] != "0" {
		t.Errorf("original backup = %q, want 0 (strict reconnect discarded it)", saved[sysctlFile])
	}
	if err := h2.revert(statePath); err != nil {
		t.Fatalf("revert: %v", err)
	}
	if got, _ := os.ReadFile(sysctlFile); string(got) != "0\n" {
		t.Errorf("after revert = %q, want 0", got)
	}
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Errorf("state file still exists after successful revert: %v", err)
	}
}

func TestRestoreSysctlStateFrom_MissingIsNoop(t *testing.T) {
	if err := restoreSysctlStateFrom(filepath.Join(t.TempDir(), "missing"), hardeningSysctls); err != nil {
		t.Errorf("missing state file returned error: %v", err)
	}
}

func TestRestoreSysctlStateFrom_BadJSONKeepsState(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "sysctl.state")
	if err := os.WriteFile(statePath, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := restoreSysctlStateFrom(statePath, hardeningSysctls); err == nil {
		t.Fatal("expected parse error")
	}
	if _, err := os.Stat(statePath); err != nil {
		t.Errorf("state file removed despite parse failure: %v", err)
	}
}

func TestSysctlRejectsUnknownBackupBeforeWriting(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "unmanaged")
	state := filepath.Join(dir, "state")
	if err := os.WriteFile(p, []byte("1"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := writeSysctlState(state, map[string]string{p: "0"}); err != nil {
		t.Fatal(err)
	}
	if restoreSysctlStateFrom(state, hardeningSysctls) == nil {
		t.Fatal("accepted unmanaged path")
	}
	if got, err := os.ReadFile(p); err != nil || string(got) != "1" {
		t.Fatal("modified unrelated file")
	}
}
