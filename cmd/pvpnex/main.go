package main

import (
	"fmt"
	"os"

	"pvpnex/internal/config"
	"pvpnex/internal/tui"

	tea "github.com/charmbracelet/bubbletea"
)

// version is injected at build time via -ldflags "-X main.version=...".
// Defaults to "dev" for local builds without the flag.
var version = "dev"

func main() {
	// Handle version/help before any setup so they work on a fresh
	// install with no config dir, no daemon, no session, etc.
	if len(os.Args) > 2 {
		printHelp()
		os.Exit(2)
	}
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "-v", "--version", "version":
			fmt.Printf("pvpnex %s\n", version)
			return
		case "-h", "--help", "help":
			printHelp()
			return
		default:
			fmt.Fprintln(os.Stderr, "Unknown argument. See pvpnex --help")
			os.Exit(2)
		}
	}

	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "pvpnex: %v\n", err)
		os.Exit(1)
	}
}

func printHelp() {
	fmt.Println("Usage: pvpnex [options]")
	fmt.Println()
	fmt.Println("Launches the pVPNex terminal UI. Talks to the pvpnexd daemon over a")
	fmt.Println("Unix socket; the daemon must be running (normally via systemd).")
	fmt.Println("The TUI never reads account tokens directly; all account and")
	fmt.Println("connection operations go through the daemon over IPC.")
	fmt.Println()
	fmt.Println("Options:")
	fmt.Println("  -v, --version   Print version and exit")
	fmt.Println("  -h, --help      Show this help message")
	fmt.Println()
	fmt.Println("See also: pvpnexctl (scriptable CLI), pvpnexd (daemon).")
}

func run() error {
	// The TUI only needs the shared, non-secret config for UI preferences
	// and firewall option editing. Session tokens live in the daemon-only
	// data directory and are never loaded by this process.
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	app := tui.NewAppWithVersion(nil, nil, cfg, version)
	p := tea.NewProgram(app, tea.WithAltScreen())
	tui.SetProgram(p)

	if _, err := p.Run(); err != nil {
		return fmt.Errorf("TUI error: %w", err)
	}
	return nil
}
