package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"syscall"

	"pvpnex/internal/api"
	"pvpnex/internal/config"
	"pvpnex/internal/daemon"
	"pvpnex/internal/ipc"
	"pvpnex/internal/vpn"
)

// version is injected at build time via -ldflags "-X main.version=...".
// Defaults to "dev" for local builds without the flag.
var version = "dev"

func main() {
	// Handle version/help before the root check so unprivileged users
	// can ask which pvpnexd they have installed.
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "-v", "--version", "version":
			fmt.Printf("pvpnexd %s\n", version)
			return
		case "-h", "--help", "help":
			printHelp()
			return
		case "--check-api":
			// Use a fresh anonymous client and never print the returned IP.
			client := api.NewClient(nil)
			// Only the live root daemon may supply addresses. Never read a prior boot's pins.
			if live, err := ipc.Dial(); err == nil {
				status, statusErr := live.Status()
				live.Close()
				if statusErr == nil {
					client.SetPinnedAPIIPs(status.APIAddresses)
				}
			} else if !vpn.PrebootStateExists() {
				ips, _ := vpn.BootstrapAPI(context.Background(), false)
				var pins []string
				for _, ip := range ips {
					pins = append(pins, ip.String())
				}
				client.SetPinnedAPIIPs(pins)
			}
			if len(client.PinnedAPIIPs()) == 0 {
				fmt.Fprintln(os.Stderr, "No live Proton API addresses. Check DoH connectivity and restart pvpnexd.")
				os.Exit(1)
			}
			loc, err := client.GetLocation(context.Background())
			if err != nil || loc == nil || net.ParseIP(loc.IP) == nil {
				fmt.Fprintln(os.Stderr, "Proton API compatibility check failed for", api.AppVersion())
				os.Exit(1)
			}
			fmt.Println("Proton API accepted", api.AppVersion())
			return
		case "--guard-upgrade":
			if os.Geteuid() != 0 || len(os.Args) != 2 {
				os.Exit(2)
			}
			if err := vpn.GuardUpgrade(); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			return
		case "--recover-network", "--recover-for-removal":
			if os.Geteuid() != 0 || len(os.Args) != 2 {
				fmt.Fprintln(os.Stderr, "Run as root after stopping pvpnexd")
				os.Exit(1)
			}
			lock, err := networkLock()
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			defer lock.Close()
			recoverNetwork := vpn.RecoverNetwork
			if os.Args[1] == "--recover-for-removal" {
				recoverNetwork = vpn.RecoverForRemoval
			}
			if err := recoverNetwork(); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			fmt.Println("Removed pVPNex network protection. Saved settings remain unchanged.")
			return
		case "--verify-legacy-session":
			if len(os.Args) < 3 {
				fmt.Fprintln(os.Stderr, "pvpnexd: --verify-legacy-session requires a path")
				os.Exit(2)
			}
			if err := api.VerifyLegacySessionFile(os.Args[2]); err != nil {
				fmt.Fprintf(os.Stderr, "pvpnexd: legacy session verification failed: %v\n", err)
				os.Exit(1)
			}
			return
		default:
			printHelp()
			os.Exit(2)
		}
	}

	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "pvpnexd: %v\n", err)
		os.Exit(1)
	}
}

func printHelp() {
	fmt.Println("Usage: pvpnexd [options]")
	fmt.Println()
	fmt.Println("The pVPNex daemon. Owns the WireGuard interface, routes, DNS, and")
	fmt.Println("kill switch. Must run as root (or with CAP_NET_ADMIN). Normally")
	fmt.Println("started via systemd; see dist/pvpnexd.service.")
	fmt.Println()
	fmt.Println("Paths:")
	fmt.Printf("  Config:   %s\n", config.ConfigFile())
	fmt.Printf("  Data:     %s\n", config.DataDir())
	fmt.Printf("  Session:  %s\n", config.SessionFile())
	fmt.Println()
	fmt.Println("Environment:")
	fmt.Println("  PVPNEX_SOCKET     Override the IPC socket path")
	fmt.Println("                  (default: /run/pvpnex/pvpnex.sock)")
	fmt.Println("  PVPNEX_APPVERSION Pin the x-pm-appversion header sent to the API and turn")
	fmt.Println("                  off local version hints (default: linux-vpn@" + api.BuiltinCoreVersion + ",")
	fmt.Println("                  updated only from a locally approved version hint)")
	fmt.Println("  PVPNEX_USERAGENT  Override the User-Agent header sent to the API")
	fmt.Println()
	fmt.Println("Options:")
	fmt.Println("  --recover-network   Restore network and remove pVPNex protection with daemon stopped")
	fmt.Println("  --recover-for-removal   Retain filtering if network restoration fails during removal")
	fmt.Println("  --check-api     Check Proton API compatibility without a session")
	fmt.Println("  -v, --version   Print version and exit")
	fmt.Println("  -h, --help      Show this help message")
}

func networkLock() (*os.File, error) {
	f, err := os.OpenFile("/run/pvpnex-network.lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("pvpnexd or recovery already running: %w", err)
	}
	return f, nil
}

func run() error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("pvpnexd must run as root (or with CAP_NET_ADMIN+CAP_NET_RAW)")
	}

	lock, err := networkLock()
	if err != nil {
		return err
	}
	defer lock.Close()
	log.SetPrefix("pvpnexd: ")
	log.SetFlags(log.Ltime)

	if err := config.EnsureSystemDirs(); err != nil {
		return fmt.Errorf("setup directories: %w", err)
	}

	// Migrate config and session from old user-home paths (pre-v0.3.0).
	migrateFromHome()

	if err := config.EnsureInitialConfig(); err != nil {
		return fmt.Errorf("initialize config: %w", err)
	}
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	store, err := api.NewSessionStore(config.SessionFile())
	if err != nil {
		return fmt.Errorf("init session store: %w", err)
	}

	session, err := store.Load()
	if err != nil {
		log.Printf("No saved session: %v", err)
		session = nil
	}

	client := api.NewClient(session)
	client.OnTokenRefresh = func(uid, accessToken, refreshToken string) {
		// Load the existing session first to preserve fields like
		// LoginEmail and PrivateKey that aren't part of the refresh response.
		existing, _ := store.Load()
		s := &api.Session{
			UID:          uid,
			AccessToken:  accessToken,
			RefreshToken: refreshToken,
		}
		if existing != nil {
			s.LoginEmail = existing.LoginEmail
			s.PrivateKey = existing.PrivateKey
		}
		if saveErr := store.Save(s); saveErr != nil {
			log.Printf("Warning: failed to persist session: %v", saveErr)
		}
	}

	d := daemon.New(cfg, client, store)

	// Handle signals for clean shutdown
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	socketPath := ipc.SocketPath
	if p := os.Getenv("PVPNEX_SOCKET"); p != "" {
		socketPath = p
	}

	return d.Run(ctx, socketPath)
}

// migrateFromHome copies config.toml and session.enc from the old
// user-home locations (~/.config/pvpn, ~/.local/share/pvpn) to the
// new system paths (/etc/pvpnex, /var/lib/pvpnex). Only runs once — if
// the system files already exist, migration is skipped. Old files are
// left in place so the user can clean up manually.
func migrateFromHome() {
	sudoUser := os.Getenv("SUDO_USER")
	if sudoUser == "" {
		return
	}
	u, err := user.Lookup(sudoUser)
	if err != nil {
		return
	}

	migrations := []struct {
		oldPath      string
		newPath      string
		credential   bool
		removeSource bool
	}{
		{
			filepath.Join(u.HomeDir, ".config", "pvpn", "config.toml"),
			config.ConfigFile(),
			false,
			false,
		},
		{
			filepath.Join(u.HomeDir, ".local", "share", "pvpn", "session.enc"),
			config.SessionFile(),
			true,
			true,
		},
	}

	for _, m := range migrations {
		// Skip if destination already exists
		if _, err := os.Stat(m.newPath); err == nil {
			continue
		}
		// Skip if source doesn't exist
		src, err := os.Open(m.oldPath)
		if err != nil {
			continue
		}
		dst, err := os.OpenFile(m.newPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			src.Close()
			log.Printf("Migration: cannot create %s: %v", m.newPath, err)
			continue
		}
		if _, err := io.Copy(dst, src); err != nil {
			src.Close()
			dst.Close()
			os.Remove(m.newPath)
			log.Printf("Migration: cannot copy %s → %s: %v", m.oldPath, m.newPath, err)
			continue
		}
		src.Close()
		if err := dst.Sync(); err != nil {
			dst.Close()
			os.Remove(m.newPath)
			log.Printf("Migration: cannot sync %s: %v", m.newPath, err)
			continue
		}
		if err := dst.Close(); err != nil {
			os.Remove(m.newPath)
			log.Printf("Migration: cannot close %s: %v", m.newPath, err)
			continue
		}
		if m.credential {
			if err := config.SecureSessionFile(m.newPath); err != nil {
				os.Remove(m.newPath)
				log.Printf("Migration: cannot secure %s: %v", m.newPath, err)
				continue
			}
			// Verify the copied session still decrypts before removing the
			// only other copy in the user's home directory.
			if err := api.VerifyLegacySessionFile(m.newPath); err != nil {
				os.Remove(m.newPath)
				log.Printf("Migration: copied session failed verification (%v); keeping original %s", err, m.oldPath)
				continue
			}
		} else {
			config.FixFileOwnership(m.newPath)
		}
		if m.removeSource {
			// Do not leave an old, more widely readable copy of the
			// session ciphertext in the user's home directory.
			if err := os.Remove(m.oldPath); err != nil && !os.IsNotExist(err) {
				log.Printf("Migration: migrated %s but could not remove old copy: %v", m.oldPath, err)
			}
		}
		log.Printf("Migrated %s → %s", m.oldPath, m.newPath)
	}
}
