package config

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"

	"github.com/BurntSushi/toml"
)

// Config represents the application configuration.
type Config struct {
	Connection ConnectionConfig `toml:"connection"`
	Features   FeaturesConfig   `toml:"features"`
	Server     ServerConfig     `toml:"server"`
	DNS        DNSConfig        `toml:"dns"`
	Firewall   FirewallConfig   `toml:"firewall"`
	UI         UIConfig         `toml:"ui"`
}

// New installations allow direct RFC 1918 and IPv4 link-local routes. DHCPv6 stays opt-in.
type FirewallConfig struct {
	// AllowedLAN lists IPv4 CIDRs that may be reached directly over the
	// physical LAN while the kill switch is active. Dual mode also permits
	// direct IPv6 unique-local and link-local subnets.
	AllowedLAN   []string `toml:"allowed_lan"`
	AllowLANIPv6 bool     `toml:"allow_lan_ipv6"`
	// AllowDHCPv6 enables the scoped link-local DHCPv6 client exception.
	// Enable only on networks that actually use DHCPv6.
	AllowDHCPv6 bool `toml:"allow_dhcpv6"`
}

const (
	LANOff = iota
	LANIPv4
	LANDual
)

func privateIPv4LAN() []string {
	return []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"}
}

func (f FirewallConfig) LANMode() int {
	if len(f.AllowedLAN) == 0 {
		return LANOff
	}
	if f.AllowLANIPv6 {
		return LANDual
	}
	return LANIPv4
}

// Keep a legacy restricted IPv4 list until the operator selects a new mode.
func (f *FirewallConfig) SetLANMode(mode int) {
	f.AllowedLAN = []string{}
	f.AllowLANIPv6 = mode == LANDual
	if mode == LANIPv4 || mode == LANDual {
		f.AllowedLAN = privateIPv4LAN()
	}
}

func (f FirewallConfig) LANPrefixes() []string {
	out := append([]string(nil), f.AllowedLAN...)
	if f.LANMode() == LANDual {
		out = append(out, "fc00::/7", "fe80::/10")
	}
	return out
}

func (c *Config) validateFirewall() error {
	for _, raw := range c.Firewall.AllowedLAN {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return fmt.Errorf("firewall.allowed_lan contains an empty entry")
		}
		ip, _, err := net.ParseCIDR(raw)
		if err != nil || ip.To4() == nil {
			return fmt.Errorf("firewall.allowed_lan entry %q is not a valid IPv4 CIDR", raw)
		}
	}
	return nil
}

type UIConfig struct {
	// Language is "auto" to follow the system locale, or a language code
	// such as "en" or "de". See internal/i18n.
	Language string `toml:"language"`
}

type ConnectionConfig struct {
	Protocol    string `toml:"protocol"`     // "smart" | "wireguard" | "stealth"
	DefaultPort int    `toml:"default_port"` // 51820
	KillSwitch  bool   `toml:"killswitch"`
	// StrictKillSwitch keeps the firewall policy independent of the tunnel
	// lifecycle: it stays loaded across normal disconnects and daemon stop,
	// and is only removed when killswitch is explicitly disabled.
	StrictKillSwitch bool `toml:"strict_killswitch"`
	AutoConnect      bool `toml:"auto_connect"`
	AutoConnectLast  bool `toml:"auto_connect_last"`
	Reconnect        bool `toml:"reconnect"`
}

// AutoConnectMode preserves the legacy boolean: enabled with no target
// preference selects the best available server.
func (c ConnectionConfig) AutoConnectMode() string {
	if !c.AutoConnect {
		return "off"
	}
	if c.AutoConnectLast {
		return "last-connected"
	}
	return "best"
}

func (c *ConnectionConfig) SetAutoConnectMode(mode string) error {
	switch mode {
	case "off", "best", "last-connected":
		c.AutoConnect = mode != "off"
		c.AutoConnectLast = mode == "last-connected"
		return nil
	default:
		return fmt.Errorf("expected off, best or last-connected")
	}
}

type FeaturesConfig struct {
	NetShield      int  `toml:"netshield"` // 0=off, 1=malware, 2=malware+ads+trackers
	VPNAccelerator bool `toml:"vpn_accelerator"`
	ModerateNAT    bool `toml:"moderate_nat"`
	PortForwarding bool `toml:"port_forwarding"`
}

type ServerConfig struct {
	Favorites        []string `toml:"favorites"`
	DefaultCountry   string   `toml:"default_country"`
	PreferP2P        bool     `toml:"prefer_p2p"`
	PreferSecureCore bool     `toml:"prefer_secure_core"`
	LastServer       string   `toml:"last_server"`
	LastCountry      string   `toml:"last_country"`
	History          []string `toml:"history"` // Last 10 connected server names
	// Persisted filter state
	FilterTor        bool `toml:"filter_tor"`
	FilterStreaming  bool `toml:"filter_streaming"`
	FilterSecureCore bool `toml:"filter_secure_core"`
	FilterP2P        bool `toml:"filter_p2p"`
}

// AddHistory adds a server to the connection history (most recent first, max 10).
func (c *Config) AddHistory(serverName string) {
	// Remove duplicate if exists
	filtered := make([]string, 0, len(c.Server.History))
	for _, h := range c.Server.History {
		if h != serverName {
			filtered = append(filtered, h)
		}
	}
	// Prepend
	c.Server.History = append([]string{serverName}, filtered...)
	if len(c.Server.History) > 10 {
		c.Server.History = c.Server.History[:10]
	}
}

type DNSConfig struct {
	CustomDNS []string `toml:"custom_dns"`
}

// DefaultConfig returns the default configuration.
func DefaultConfig() *Config {
	return &Config{
		Connection: ConnectionConfig{
			Protocol:         "smart",
			DefaultPort:      51820,
			KillSwitch:       true,
			StrictKillSwitch: true,
			AutoConnect:      false,
			Reconnect:        true,
		},
		Features: FeaturesConfig{
			NetShield:      0,
			VPNAccelerator: true,
			ModerateNAT:    false,
			PortForwarding: false,
		},
		Firewall: FirewallConfig{AllowedLAN: privateIPv4LAN()},
		Server:   ServerConfig{},
		DNS:      DNSConfig{},
		UI:       UIConfig{Language: "auto"},
	}
}

// EnsureInitialConfig publishes complete defaults without overwriting an
// existing installation. Only root can create files in the config directory.
func EnsureInitialConfig() error {
	if _, err := os.Lstat(ConfigFile()); !os.IsNotExist(err) {
		return err
	}
	f, err := os.CreateTemp(ConfigDir(), ".initial-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := toml.NewEncoder(f).Encode(DefaultConfig()); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	FixFileOwnership(f.Name())
	if err := os.Link(f.Name(), ConfigFile()); err != nil && !os.IsExist(err) {
		return err
	}
	return nil
}

// Load reads the config from disk. If the file doesn't exist, returns defaults.
func Load() (*Config, error) {
	cfg := DefaultConfig()

	path := ConfigFile()
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return cfg, nil
	}
	if os.IsPermission(err) {
		// The config lives at /etc/pvpnex/config.toml, mode 0660 root:pvpnex.
		// A bare "permission denied" here sends people chasing their
		// package manager (see issue #4) when the real cause is almost
		// always that `usermod -aG pvpnex` has not taken effect in the
		// current login session yet.
		return nil, fmt.Errorf("cannot read %s: %w\n"+
			"This file is readable by the %q group. If you have just run\n"+
			"  sudo usermod -aG %s $USER\n"+
			"the change does not apply to shells that were already open. "+
			"Open a new shell, or run: newgrp %s",
			path, err, SocketGroup, SocketGroup, SocketGroup)
	}
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}

	// Existing files without allowed_lan predate the new default. Preserve denial.
	cfg.Firewall.AllowedLAN = nil
	if _, err := toml.Decode(string(data), cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if !ValidProtocol(cfg.Connection.Protocol) {
		return nil, fmt.Errorf("invalid protocol in config")
	}
	// Older releases could save both. Never opt into public access on conflict.
	if cfg.Features.PortForwarding && cfg.Features.ModerateNAT {
		cfg.Features.PortForwarding = false
	}
	if err := cfg.validateFirewall(); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}

	return cfg, nil
}

func (s ServerConfig) IsFavorite(name string) bool {
	for _, f := range s.Favorites {
		if strings.EqualFold(name, f) {
			return true
		}
	}
	return false
}

func ValidProtocol(p string) bool {
	return p == "smart" || p == "wireguard" || p == "stealth"
}

// PersistedError reports that the new configuration file was already renamed
// into place, but syncing its directory failed afterwards. Callers must keep
// the new values as saved even though durability to stable storage is unconfirmed.
type PersistedError struct {
	Err error
}

func (e *PersistedError) Error() string {
	if e == nil || e.Err == nil {
		return "config persisted with sync failure"
	}
	return fmt.Sprintf("config persisted but directory sync failed: %v", e.Err)
}

func (e *PersistedError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// IsPersisted reports whether err means the config file was already replaced.
func IsPersisted(err error) bool {
	var pe *PersistedError
	return errors.As(err, &pe)
}

// Save writes the config to disk.
func (c *Config) Save() error {
	if !ValidProtocol(c.Connection.Protocol) {
		return fmt.Errorf("invalid protocol")
	}
	if c.Features.PortForwarding && c.Features.ModerateNAT {
		return fmt.Errorf("port forwarding conflicts with Moderate NAT")
	}
	if err := c.validateFirewall(); err != nil {
		return err
	}
	if err := EnsureDirs(); err != nil {
		return err
	}

	path := ConfigFile()
	f, err := os.CreateTemp(ConfigDir(), ".settings-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err := toml.NewEncoder(f).Encode(c); err != nil {
		return err
	}
	if err := f.Chmod(0640); err != nil {
		return err
	}
	FixFileOwnership(f.Name())
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	dir, err := os.Open(ConfigDir())
	if err != nil {
		return &PersistedError{Err: err}
	}
	defer dir.Close()
	if err := dir.Sync(); err != nil {
		return &PersistedError{Err: err}
	}
	return nil
}

// Reload re-reads the config from disk into this struct, picking up any
// changes made by other processes. Call this before modifying + Save()
// to avoid clobbering changes from the TUI or daemon. Errors are returned
// instead of silently keeping stale settings.
func (c *Config) Reload() error {
	fresh, err := Load()
	if err != nil {
		return err
	}
	*c = *fresh
	return nil
}
