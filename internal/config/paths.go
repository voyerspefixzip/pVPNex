package config

import (
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
)

// SocketGroup is the Unix group that gates access to config, data,
// and the IPC socket. Both the daemon and unprivileged TUI users
// must share this group.
const SocketGroup = "pvpnex"

// configDir and dataDir hold the resolved paths. They default to the
// system locations and can be overridden in tests via setTestDirs.
var (
	configDir = "/etc/pvpnex"
	dataDir   = "/var/lib/pvpnex"
)

// ConfigDir returns the configuration directory (/etc/pvpnex).
func ConfigDir() string {
	return configDir
}

// DataDir returns the data directory (/var/lib/pvpnex).
func DataDir() string {
	return dataDir
}

// DebugPaths prints the resolved paths (for troubleshooting).
func DebugPaths() string {
	return fmt.Sprintf("config=%s data=%s session=%s", ConfigDir(), DataDir(), SessionFile())
}

// ConfigFile returns the path to the config file.
func ConfigFile() string {
	return filepath.Join(ConfigDir(), "config.toml")
}

// SessionFile returns the path to the encrypted session file.
func SessionFile() string {
	return filepath.Join(DataDir(), "session.enc")
}

// SessionKeyFile returns the path to the independent random session
// encryption key. It lives beside session.enc and is root-only 0600.
func SessionKeyFile() string {
	return filepath.Join(DataDir(), "session.key")
}

// ServerCacheFile returns the path to the cached Proton server list.
// The list is ~18k entries and several MB; caching it means a daemon
// restart does not need to refetch the single most rate-limited call
// the client makes.
func ServerCacheFile() string {
	return filepath.Join(DataDir(), "servers.json")
}

// EnsureSystemDirs creates the shared config directory and the daemon-only
// data directory, and verifies/normalizes file permissions. Must be called as
// root (typically by the daemon).
//
//   - /etc/pvpnex is root:pvpnex 0750 and config.toml is root:pvpnex 0660 so the
//     unprivileged TUI can read/edit non-secret settings.
//   - /var/lib/pvpnex is root:root 0700; session.enc, session.key and the
//     server cache are root:root 0600. Group members cannot read tokens or
//     the encryption key.
func EnsureSystemDirs() error {
	grp, err := user.LookupGroup(SocketGroup)
	if err != nil {
		return fmt.Errorf("lookup group %q: %w (create it with: groupadd -r %s)", SocketGroup, err, SocketGroup)
	}
	gid, err := strconv.Atoi(grp.Gid)
	if err != nil {
		return fmt.Errorf("parse gid %q: %w", grp.Gid, err)
	}

	defs := []struct {
		path string
		uid  int
		gid  int
		mode os.FileMode
	}{
		{ConfigDir(), 0, gid, 0o750},
		{DataDir(), 0, 0, 0o700},
	}
	for _, d := range defs {
		if err := os.MkdirAll(d.path, d.mode); err != nil {
			return fmt.Errorf("create %s: %w", d.path, err)
		}
		if err := os.Chown(d.path, d.uid, d.gid); err != nil {
			return fmt.Errorf("chown %s: %w", d.path, err)
		}
		if err := os.Chmod(d.path, d.mode); err != nil {
			return fmt.Errorf("chmod %s: %w", d.path, err)
		}
	}

	// Shared, non-secret config file.
	if _, err := os.Stat(ConfigFile()); err == nil {
		if err := os.Chown(ConfigFile(), 0, gid); err != nil {
			return fmt.Errorf("chown %s: %w", ConfigFile(), err)
		}
		if err := os.Chmod(ConfigFile(), 0o660); err != nil {
			return fmt.Errorf("chmod %s: %w", ConfigFile(), err)
		}
	}

	// Daemon-only credential/cache files: never group readable or writable.
	for _, p := range []string{SessionFile(), SessionKeyFile(), ServerCacheFile()} {
		if _, err := os.Stat(p); err == nil {
			if err := SecureSessionFile(p); err != nil {
				return err
			}
		}
	}

	return nil
}

// EnsureDirs verifies that the shared config directory exists and is
// readable. Called by the TUI (unprivileged). The data directory is
// daemon-only and is intentionally not accessed by clients.
func EnsureDirs() error {
	dir := ConfigDir()
	info, err := os.Stat(dir)
	if os.IsNotExist(err) {
		return fmt.Errorf("%s does not exist — is pvpnexd running? (sudo systemctl start pvpnexd)", dir)
	}
	if err != nil {
		return fmt.Errorf("access %s: %w — are you in the %q group?", dir, err, SocketGroup)
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	return nil
}

// SecureSessionFile enforces root:root ownership (when running as root) and
// mode 0600 on a daemon-only credential file.
func SecureSessionFile(path string) error {
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("chmod %s: %w", path, err)
	}
	if os.Getuid() == 0 {
		if err := os.Chown(path, 0, 0); err != nil {
			return fmt.Errorf("chown %s: %w", path, err)
		}
	}
	return nil
}

// FixFileOwnership sets the given non-secret config paths to root:pvpnex with
// mode 0660. Session files must use SecureSessionFile instead.
// No-op if not running as root or the pvpnex group doesn't exist.
func FixFileOwnership(paths ...string) {
	fixGroupPermissions(paths...)
}

func fixGroupPermissions(paths ...string) {
	if os.Getuid() != 0 {
		return
	}
	grp, err := user.LookupGroup(SocketGroup)
	if err != nil {
		return
	}
	gid, _ := strconv.Atoi(grp.Gid)
	for _, p := range paths {
		os.Chown(p, 0, gid)
		os.Chmod(p, 0660)
	}
}
