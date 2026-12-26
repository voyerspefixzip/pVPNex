package api

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestSessionStore_RoundTripWithIndependentKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "session.enc")

	store, err := NewSessionStore(path)
	if err != nil {
		t.Fatalf("NewSessionStore: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "session.key")); !os.IsNotExist(err) {
		t.Fatal("key created before first save")
	}
	sess := &Session{UID: "u", AccessToken: "secret-access", RefreshToken: "secret-refresh", LoginEmail: "a@example.com"}
	if err := store.Save(sess); err != nil {
		t.Fatalf("Save: %v", err)
	}
	keyData, err := os.ReadFile(filepath.Join(dir, "session.key"))
	if err != nil {
		t.Fatalf("session.key not created: %v", err)
	}
	if len(keyData) != keySize {
		t.Fatalf("session key length = %d, want %d", len(keyData), keySize)
	}
	if runtime.GOOS == "linux" {
		if info, err := os.Stat(filepath.Join(dir, "session.key")); err != nil || info.Mode().Perm()&0o077 != 0 {
			t.Errorf("session.key permissions too open: %v %v", info, err)
		}
	}

	raw, _ := os.ReadFile(path)
	if bytes.Contains(raw, []byte("secret-access")) || bytes.Contains(raw, []byte("secret-refresh")) {
		t.Fatal("session file contains plaintext tokens")
	}
	if runtime.GOOS == "linux" {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm()&0o077 != 0 {
			t.Errorf("session.enc permissions too open: %v %v", info, err)
		}
	}

	reopened, err := NewSessionStore(path)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	got, err := reopened.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got == nil || got.AccessToken != sess.AccessToken || got.RefreshToken != sess.RefreshToken {
		t.Fatalf("loaded session mismatch: %+v", got)
	}
}

func TestSessionStore_KeyIsNotMachineIDDerived(t *testing.T) {
	// A copy of session.enc in another directory gets its own random key and
	// must not decrypt. Before this fix, both copies derived the same key
	// from /etc/machine-id and any user with the file could decrypt it.
	dirA := t.TempDir()
	pathA := filepath.Join(dirA, "session.enc")
	storeA, err := NewSessionStore(pathA)
	if err != nil {
		t.Fatalf("store A: %v", err)
	}
	if err := storeA.Save(&Session{UID: "u", AccessToken: "token"}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	copyData, err := os.ReadFile(pathA)
	if err != nil {
		t.Fatal(err)
	}

	dirB := t.TempDir()
	pathB := filepath.Join(dirB, "session.enc")
	if err := os.WriteFile(pathB, copyData, 0o600); err != nil {
		t.Fatal(err)
	}
	storeB, err := NewSessionStore(pathB)
	if err != nil {
		t.Fatalf("store B: %v", err)
	}
	if _, err := storeB.Load(); err == nil {
		t.Fatal("session encrypted with one key decrypted with a different key")
	}
}

func TestReauditReloginRestart(t *testing.T) {
	p := filepath.Join(t.TempDir(), "session.enc")
	s, err := NewSessionStore(p)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Save(&Session{UID: "first"}); err != nil {
		t.Fatal(err)
	}
	if err = s.Delete(); err != nil {
		t.Fatal(err)
	}
	if err = s.Save(&Session{UID: "second"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(p), "session.key")); os.IsNotExist(err) {
		t.Error("key absent after second Save")
	}
	next, err := NewSessionStore(p)
	if err != nil {
		t.Fatal(err)
	}
	got, err := next.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.UID != "second" {
		t.Error("second session not restored")
	}
}

func TestSessionStore_SaveRefusesReplacedKey(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "session.enc")
	s, err := NewSessionStore(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(); err != nil {
		t.Fatal(err)
	}
	// Another store creates a new key file; the old in-memory store must not
	// silently overwrite that key or write an unreadable session under it.
	other, err := NewSessionStore(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := other.Save(&Session{UID: "replacement"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(&Session{UID: "stale"}); err == nil {
		t.Fatal("Save with stale in-memory key succeeded")
	}
}

func TestSessionStore_DeleteRemovesKeyMaterial(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "session.enc")
	store, err := NewSessionStore(path)
	if err != nil {
		t.Fatalf("NewSessionStore: %v", err)
	}
	if err := store.Save(&Session{UID: "u", AccessToken: "token"}); err != nil {
		t.Fatal(err)
	}
	if err := store.Delete(); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	for _, p := range []string{path, filepath.Join(dir, "session.key")} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s still exists after Delete (err=%v)", p, err)
		}
	}
	if store.Exists() {
		t.Error("Exists() true after Delete")
	}
}

func TestServerCachePrivateOnEverySave(t *testing.T) {
	path := filepath.Join(t.TempDir(), "servers.json")
	c := NewServerCache(path)
	for range 2 {
		if err := c.Save([]LogicalServer{{Name: "test"}}); err != nil {
			t.Fatal(err)
		}
		if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0600 {
			t.Fatal(fi, err)
		}
	}
}
