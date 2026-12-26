package api

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/nacl/secretbox"
)

const (
	// Argon2id parameters for the legacy machine-id-derived key migration.
	argonTime    = 3
	argonMemory  = 64 * 1024
	argonThreads = 4
	argonKeyLen  = 32

	nonceSize = 24
	// keySize is the length of the independent random session encryption key.
	keySize = 32
	// sessionKeyName is the key filename kept next to session.enc.
	sessionKeyName = "session.key"
)

// SessionStore handles encrypted persistence of session tokens.
//
// The encryption key is an independent random 256-bit secret stored in a
// root-only 0600 key file next to the session file. It is deliberately not
// derived from /etc/machine-id: machine-id is readable by unprivileged users
// on many systems, so it cannot isolate the session from them.
type SessionStore struct {
	mu      sync.Mutex
	path    string
	keyPath string
	key     [32]byte
}

// NewSessionStore creates a session store at the given path.
func NewSessionStore(path string) (*SessionStore, error) {
	store := &SessionStore{
		path:    path,
		keyPath: filepath.Join(filepath.Dir(path), sessionKeyName),
	}
	if err := store.loadOrCreateKey(); err != nil {
		return nil, fmt.Errorf("initialize session key: %w", err)
	}
	return store, nil
}

// loadOrCreateKey reads the independent random key file, generating it on
// first use. If a pre-upgrade session encrypted with the legacy machine-id
// key exists and no key file was present yet, it is decrypted once and
// re-encrypted with the new key so upgrades do not force a re-login.
func (s *SessionStore) loadOrCreateKey() error {
	data, err := os.ReadFile(s.keyPath)
	if err == nil {
		if len(data) != keySize {
			return fmt.Errorf("session key %s has invalid length %d (want %d)", s.keyPath, len(data), keySize)
		}
		copy(s.key[:], data)
		if err := tightenSessionFile(s.keyPath); err != nil {
			return err
		}
		return nil
	}
	if !os.IsNotExist(err) {
		return fmt.Errorf("read session key: %w", err)
	}

	// Read any legacy session before generating the replacement key so a
	// failed migration never overwrites the old file with a new-format file
	// whose key is missing.
	var legacy *Session
	if _, statErr := os.Stat(s.path); statErr == nil {
		if l, legacyErr := loadLegacySession(s.path); legacyErr == nil {
			legacy = l
		}
		// A corrupt or unreadable legacy session is left for Load/Delete to
		// report/handle; it is never silently trusted.
	}

	if _, err := rand.Read(s.key[:]); err != nil {
		return fmt.Errorf("generate session key: %w", err)
	}
	// Save writes the random key before its first ciphertext. An idle
	// signed-out daemon needs no key on disk.
	if legacy != nil {
		if err := s.Save(legacy); err != nil {
			// Keep the legacy ciphertext intact and remove the new key file;
			// the next start can retry the one-time migration.
			_ = os.Remove(s.keyPath)
			return nil
		}
	}
	return nil
}

// ensureKeyFileLocked recreates the key file after Delete within the same
// process (logout followed by re-login) and refuses to overwrite a key file
// that was replaced by another process.
func (s *SessionStore) ensureKeyFileLocked() error {
	data, err := os.ReadFile(s.keyPath)
	if os.IsNotExist(err) {
		if err := os.MkdirAll(filepath.Dir(s.keyPath), 0o700); err != nil {
			return fmt.Errorf("create session dir: %w", err)
		}
		if err := atomicWriteSessionFile(s.keyPath, s.key[:]); err != nil {
			return fmt.Errorf("write session key: %w", err)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("read session key: %w", err)
	}
	if len(data) != keySize || !bytes.Equal(data, s.key[:]) {
		return fmt.Errorf("session key on disk no longer matches this store (reinitialize session store)")
	}
	return nil
}

// Save encrypts and persists the session to disk.
func (s *SessionStore) Save(session *Session) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.ensureKeyFileLocked(); err != nil {
		return err
	}
	plaintext, err := json.Marshal(session)
	if err != nil {
		return fmt.Errorf("marshal session: %w", err)
	}

	// Generate random nonce
	var nonce [nonceSize]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return fmt.Errorf("generate nonce: %w", err)
	}

	// Encrypt with NaCl secretbox (XSalsa20-Poly1305)
	encrypted := secretbox.Seal(nonce[:], plaintext, &nonce, &s.key)

	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return fmt.Errorf("create session dir: %w", err)
	}
	if err := atomicWriteSessionFile(s.path, encrypted); err != nil {
		return fmt.Errorf("write session file: %w", err)
	}
	return nil
}

// Load decrypts and reads the session from disk.
// Returns nil, nil if the file doesn't exist (not an error — just needs login).
func (s *SessionStore) Load() (*Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	data, err := os.ReadFile(s.path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read session file: %w", err)
	}
	if err := tightenSessionFile(s.path); err != nil {
		return nil, err
	}

	if len(data) < nonceSize {
		return nil, fmt.Errorf("session file too short")
	}

	// Extract nonce and ciphertext
	var nonce [nonceSize]byte
	copy(nonce[:], data[:nonceSize])
	ciphertext := data[nonceSize:]

	// Decrypt
	plaintext, ok := secretbox.Open(nil, ciphertext, &nonce, &s.key)
	if !ok {
		return nil, fmt.Errorf("decryption failed (session key changed or file corrupted)")
	}

	var session Session
	if err := json.Unmarshal(plaintext, &session); err != nil {
		return nil, fmt.Errorf("unmarshal session: %w", err)
	}

	return &session, nil
}

// Delete removes the session file and its encryption key so no recoverable
// token material remains on disk.
func (s *SessionStore) Delete() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	var firstErr error
	for _, path := range []string{s.path, s.keyPath} {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) && firstErr == nil {
			firstErr = fmt.Errorf("remove %s: %w", path, err)
		}
	}
	return firstErr
}

// Exists returns true if a session file exists.
func (s *SessionStore) Exists() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := os.Stat(s.path)
	return err == nil
}

// VerifyLegacySessionFile confirms that path decrypts with the pre-upgrade
// machine-id-derived key. Migration code calls this before removing the old
// copy from a user's home directory.
func VerifyLegacySessionFile(path string) error {
	_, err := loadLegacySession(path)
	return err
}

// atomicWriteSessionFile writes data to a root-owned 0600 file via tempfile
// and rename, fsyncing both the file and the parent directory entry.
func atomicWriteSessionFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := f.Name()
	defer func() {
		f.Close()
		os.Remove(tmpPath)
	}()

	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := secureOwner(tmpPath); err != nil {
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

// tightenSessionFile enforces 0600 and root ownership when running as root.
func tightenSessionFile(path string) error {
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("tighten %s permissions: %w", path, err)
	}
	return secureOwner(path)
}

func secureOwner(path string) error {
	if os.Getuid() != 0 {
		return nil
	}
	if err := os.Chown(path, 0, 0); err != nil {
		return fmt.Errorf("chown %s to root:root: %w", path, err)
	}
	return nil
}

// loadLegacySession decrypts a pre-upgrade session.enc that was encrypted
// with the machine-id-derived key. Only used once during migration.
func loadLegacySession(path string) (*Session, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(data) < nonceSize {
		return nil, fmt.Errorf("session file too short")
	}
	key, err := deriveLegacyKey()
	if err != nil {
		return nil, err
	}
	var nonce [nonceSize]byte
	copy(nonce[:], data[:nonceSize])
	plaintext, ok := secretbox.Open(nil, data[nonceSize:], &nonce, &key)
	if !ok {
		return nil, fmt.Errorf("legacy decryption failed")
	}
	var session Session
	if err := json.Unmarshal(plaintext, &session); err != nil {
		return nil, fmt.Errorf("unmarshal legacy session: %w", err)
	}
	return &session, nil
}

// deriveLegacyKey derives the pre-upgrade 32-byte key from /etc/machine-id.
func deriveLegacyKey() ([32]byte, error) {
	var key [32]byte
	machineID, err := os.ReadFile("/etc/machine-id")
	if err != nil {
		return key, fmt.Errorf("read /etc/machine-id: %w", err)
	}
	// Immutable legacy format identifier, including the original product name.
	salt := []byte("pvpn-session-encryption-v1")
	derived := argon2.IDKey(machineID, salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	copy(key[:], derived)
	return key, nil
}
