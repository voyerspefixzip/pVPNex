package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/charmbracelet/x/term"

	"pvpnex/internal/config"
	"pvpnex/internal/ipc"
)

// version is injected at build time via -ldflags "-X main.version=...".
// Defaults to "dev" for local builds without the flag.
var version = "dev"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}

	// Handle version/help before dialing the daemon so they work even
	// when pvpnexd isn't running.
	switch os.Args[1] {
	case "-v", "--version", "version":
		fmt.Printf("pvpnexctl %s\n", version)
		return
	case "-h", "--help", "help":
		usage()
		return
	}

	if os.Args[1] == "login" && (len(os.Args) > 3 || !term.IsTerminal(os.Stdin.Fd())) {
		fmt.Fprintln(os.Stderr, "Usage: pvpnexctl login [username] in a terminal. Do not pass passwords or codes as arguments.")
		os.Exit(2)
	}
	var server, protocol string
	var yes bool
	if os.Args[1] == "connect" {
		var err error
		server, protocol, yes, err = parseConnect(os.Args[2:])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
	}
	client, err := ipc.Dial()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Cannot connect to pvpnexd: %v\n", err)
		fmt.Fprintf(os.Stderr, "Is the daemon running? Check: systemctl status pvpnexd.service\n")
		os.Exit(1)
	}
	defer client.Close()

	switch os.Args[1] {
	case "status":
		cmdStatus(client)
	case "connect":
		cmdConnect(client, server, protocol, yes)
	case "favorites", "favorite", "auto-connect", "autoconnect":
		if err := cmdPreferences(client, os.Args[1], os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "disconnect":
		cmdDisconnect(client)
	case "servers":
		cmdServers(client)
	case "login":
		cmdLogin(client)
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n", os.Args[1])
		usage()
		os.Exit(1)
	}
}

func usage() {
	fmt.Println("Usage: pvpnexctl <command> [args]")
	fmt.Println()
	fmt.Println("Commands:")
	fmt.Println("  status                  Show VPN connection status")
	fmt.Println("  connect [server]        Connect to a server (name, country, or 'fastest')")
	fmt.Println("  connect best|last       Use saved best-server preferences or the last successful server")
	fmt.Println("  favorites [list]        List saved server names")
	fmt.Println("  favorites add|remove|toggle NAME")
	fmt.Println("  favorite NAME           Toggle a favorite")
	fmt.Println("  favorites connect NAME [--yes]")
	fmt.Println("  auto-connect [off|best|last-connected]  Show or set startup mode")
	fmt.Println("  disconnect              Disconnect from VPN")
	fmt.Println("  servers                 List available servers")
	fmt.Println("  login [username]        Sign in with hidden password and 2FA prompts")
	fmt.Println("  version                 Print pvpnexctl version and exit")
	fmt.Println("  help                    Show this help message")
	fmt.Println()
	fmt.Println("Options:")
	fmt.Println("  --yes                   Confirm replacement of an active tunnel for any connect target")
	fmt.Println("  --protocol <p>          Protocol: smart, wireguard, stealth")
	fmt.Println("  --format waybar         Output status in waybar JSON format")
	fmt.Println("  -v, --version           Print version and exit")
	fmt.Println("  -h, --help              Show this help message")
}

func cmdStatus(client *ipc.Client) {
	status, err := client.Status()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	// Check for waybar format
	for _, arg := range os.Args[2:] {
		if arg == "--format" || arg == "waybar" {
			outputWaybar(status)
			return
		}
	}

	switch status.State {
	case "Connected":
		fmt.Printf("Status:   Connected\n")
		fmt.Printf("Server:   %s\n", status.Server)
		fmt.Printf("Country:  %s\n", status.Country)
		fmt.Printf("IP:       %s\n", status.ServerIP)
		fmt.Printf("Protocol: %s\n", status.Protocol)
		fmt.Printf("Duration: %s\n", formatDuration(status.Duration))
		fmt.Printf("Upload:   %s\n", formatBytes(status.TxBytes))
		fmt.Printf("Download: %s\n", formatBytes(status.RxBytes))
	case "Connecting", "Reconnecting":
		fmt.Printf("Status: %s...\n", status.State)
		if status.Server != "" {
			fmt.Printf("Server: %s\n", status.Server)
		}
	case "session_pending":
		fmt.Println("Status: Verifying saved session")
	case "session_offline":
		fmt.Println("Status: Verification unavailable. Saved session retained.")
	case "not_authenticated":
		fmt.Println("Status: Not logged in")
		fmt.Println("Run pvpnex to sign in interactively.")
		if status.SessionNotice != "" {
			fmt.Println("Session:", status.SessionNotice)
		}
	default:
		fmt.Printf("Status: %s\n", status.State)
	}
	if status.RouteWarning != "" {
		fmt.Println("Route warning:", status.RouteWarning)
	}
	if len(status.APIAddresses) == 0 {
		fmt.Println("API bootstrap unavailable; waiting for retry")
	}
	if status.ConnectionError != "" {
		fmt.Println("Connection error:", status.ConnectionError)
	}
	printKillSwitchStatus(status)
}

func printKillSwitchStatus(status *ipc.StatusData) {
	configured := "off"
	if status.KillSwitchConfigured {
		configured = "on"
		if status.KillSwitchStrict {
			configured += " (strict)"
		}
	}
	effective := "inactive"
	if status.KillSwitchActive {
		effective = "active"
	}
	fmt.Printf("Kill switch: configured %s, effective %s\n", configured, effective)
	if status.KillSwitchError != "" {
		fmt.Printf("Kill switch error: %s\n", status.KillSwitchError)
	}
}

func outputWaybar(status *ipc.StatusData) {
	wb := map[string]interface{}{
		"text":    "",
		"tooltip": "pVPNex: Disconnected",
		"class":   "disconnected",
	}

	switch status.State {
	case "Connected":
		wb["text"] = fmt.Sprintf("󰌾 %s", status.Country)
		wb["tooltip"] = fmt.Sprintf("pVPNex: %s (%s)\n%s | ↑%s ↓%s",
			status.Server, status.Protocol,
			formatDuration(status.Duration),
			formatBytes(status.TxBytes), formatBytes(status.RxBytes))
		wb["class"] = "connected"
	case "Connecting", "Reconnecting":
		wb["text"] = "󰌾 ..."
		wb["tooltip"] = fmt.Sprintf("pVPNex: %s", status.State)
		wb["class"] = "connecting"
	case "error", "Error":
		wb["text"] = "!"
		wb["class"] = "error"
		wb["tooltip"] = "pVPNex: " + status.State + " " + status.ConnectionError
	case "not_authenticated", "session_pending", "session_offline", "Disconnecting":
		wb["class"] = strings.ToLower(status.State)
		wb["tooltip"] = "pVPNex: " + status.State + " " + status.SessionNotice
	case "Disconnected":
		wb["text"] = "󰦞"
		wb["tooltip"] = "pVPNex: Disconnected"
		wb["class"] = "disconnected"
	default:
		wb["text"] = "!"
		wb["class"] = "unknown"
		wb["tooltip"] = "pVPNex: Unknown state"
	}

	if status.RouteWarning != "" {
		wb["class"] = "warning"
		wb["tooltip"] = status.RouteWarning
	}
	data, _ := json.Marshal(wb)
	fmt.Println(string(data))
}

func parseConnect(args []string) (string, string, bool, error) {
	server, protocol := "", ""
	yes := false
	for i := 0; i < len(args); i++ {
		if args[i] == "--yes" && !yes {
			yes = true
		} else if args[i] == "--protocol" {
			i++
			if i >= len(args) || protocol != "" || !config.ValidProtocol(args[i]) {
				return "", "", false, fmt.Errorf("expected --protocol smart, wireguard or stealth")
			}
			protocol = args[i]
		} else if server != "" || strings.HasPrefix(args[i], "-") || args[i] == "" {
			return "", "", false, fmt.Errorf("usage: pvpnexctl connect [server] [--yes] [--protocol smart|wireguard|stealth]")
		} else {
			server = args[i]
		}
	}
	if server == "" {
		server = "fastest"
	}
	return server, protocol, yes, nil
}

func cmdConnect(client *ipc.Client, server, protocol string, yes bool) {
	if !yes {
		status, err := client.Status()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if status.State == "Connected" {
			if !term.IsTerminal(os.Stdin.Fd()) {
				fmt.Fprintln(os.Stderr, "VPN already connected. Pass --yes to switch servers.")
				os.Exit(1)
			}
			fmt.Fprintf(os.Stderr, "Switch from %s? This interrupts the current tunnel. [y/N] ", status.Server)
			var answer string
			if _, err := fmt.Scanln(&answer); err != nil || !strings.EqualFold(answer, "y") {
				return
			}
		}
	}
	fmt.Printf("Connecting to %s...\n", server)
	if err := client.Connect(server, protocol); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("Connection initiated. Use 'pvpnexctl status' to check.")
}

func cmdDisconnect(client *ipc.Client) {
	if err := client.Disconnect(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("Disconnected.")
}

func cmdPreferences(client *ipc.Client, command string, args []string) error {
	if command == "auto-connect" || command == "autoconnect" {
		if len(args) == 0 {
			cfg, err := client.Settings()
			if err != nil {
				return err
			}
			fmt.Println(cfg.Connection.AutoConnectMode())
			return nil
		}
		if len(args) != 1 {
			return fmt.Errorf("usage: pvpnexctl auto-connect [off|best|last-connected]")
		}
		mode := strings.ToLower(args[0])
		if mode == "last" {
			mode = "last-connected"
		}
		update := ipc.SettingsUpdate{Scope: "auto-connect"}
		if err := update.Values.Connection.SetAutoConnectMode(mode); err != nil {
			return err
		}
		if err := client.UpdateSettings(update); err != nil {
			return err
		}
		fmt.Println("Auto Connect:", mode)
		return nil
	}
	if len(args) == 0 || (len(args) == 1 && args[0] == "list") {
		prefs, err := client.Favorites()
		if err != nil {
			return err
		}
		for _, name := range prefs.Favorites {
			fmt.Println(name)
		}
		return nil
	}
	if command == "favorite" && len(args) == 1 {
		args = []string{"toggle", args[0]}
	}
	yes := len(args) == 3 && args[0] == "connect" && args[2] == "--yes"
	if (len(args) != 2 && !yes) || args[1] == "" || strings.HasPrefix(args[1], "-") {
		return fmt.Errorf("usage: pvpnexctl favorites [list|add NAME|remove NAME|toggle NAME|connect NAME [--yes]]")
	}
	name := args[1]
	switch args[0] {
	case "add", "remove", "toggle":
		_, cfg, err := client.UpdateSettingsSnapshot(ipc.SettingsUpdate{Scope: "favorite-" + args[0], Favorite: name})
		if err != nil {
			return err
		}
		if cfg == nil {
			return fmt.Errorf("daemon did not return favorites")
		}
		for _, saved := range cfg.Server.Favorites {
			if strings.EqualFold(saved, name) {
				fmt.Println("Favorite:", saved)
				return nil
			}
		}
		fmt.Println("Removed:", name)
		return nil
	case "connect":
		prefs, err := client.Favorites()
		if err != nil {
			return err
		}
		if !(config.ServerConfig{Favorites: prefs.Favorites}).IsFavorite(name) {
			return fmt.Errorf("server is not a favorite")
		}
		cmdConnect(client, name, "", yes)
		return nil
	default:
		return fmt.Errorf("unknown favorites action")
	}
}

func cmdServers(client *ipc.Client) {
	data, err := client.Servers()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	// Filter by country if specified
	country := ""
	if len(os.Args) > 2 {
		country = strings.ToUpper(os.Args[2])
	}

	prefs, err := client.Favorites()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("  %-14s %-4s %5s  %s\n", "NAME", "CC", "LOAD", "FEATURES")
	fmt.Println(strings.Repeat("-", 50))

	favorites := make(map[string]bool, len(prefs.Favorites))
	for _, name := range prefs.Favorites {
		favorites[strings.ToUpper(name)] = true
	}
	for _, s := range data.Servers {
		if !s.Online {
			continue
		}
		if country != "" && s.Country != country {
			continue
		}
		mark := " "
		if favorites[strings.ToUpper(s.Name)] {
			mark = "*"
		}
		fmt.Printf("%s %-14s %-4s %4d%%  %s\n", mark, s.Name, s.Country, s.Load, featureStr(s.Features))
	}
}

func hiddenInput(label string) string {
	fmt.Fprint(os.Stderr, label)
	b, err := term.ReadPassword(os.Stdin.Fd())
	fmt.Fprintln(os.Stderr)
	defer clear(b)
	if err != nil || len(b) == 0 {
		fmt.Fprintln(os.Stderr, "Input cancelled")
		os.Exit(1)
	}
	return string(b)
}

func cmdLogin(client *ipc.Client) {
	var username string
	if len(os.Args) == 3 {
		username = os.Args[2]
	} else {
		username = hiddenInput("Username (hidden): ")
	}
	err := client.Login(username, hiddenInput("Password: "), "")
	if err != nil && err.Error() == "2fa_required" {
		err = client.Login(username, "", hiddenInput("Two-factor code: "))
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "Login failed: %v\n", err)
		os.Exit(1)
	}
	status, err := client.Status()
	if err != nil {
		fmt.Fprintln(os.Stderr, "Cannot confirm session:", err)
		os.Exit(1)
	}
	switch status.State {
	case "session_pending", "session_offline":
		fmt.Println("Session saved. Waiting for verification.")
	case "not_authenticated":
		fmt.Fprintln(os.Stderr, "Session not accepted.")
		os.Exit(1)
	default:
		fmt.Println("Logged in successfully.")
	}
}

func featureStr(features int) string {
	var parts []string
	if features&4 != 0 {
		parts = append(parts, "P2P")
	}
	if features&8 != 0 {
		parts = append(parts, "Stream")
	}
	if features&2 != 0 {
		parts = append(parts, "Tor")
	}
	if features&1 != 0 {
		parts = append(parts, "SC")
	}
	return strings.Join(parts, ",")
}

func formatDuration(sec int64) string {
	d := time.Duration(sec) * time.Second
	h := int(d.Hours())
	m := int(d.Minutes()) % 60
	s := int(d.Seconds()) % 60
	if h > 0 {
		return fmt.Sprintf("%dh %dm %ds", h, m, s)
	}
	if m > 0 {
		return fmt.Sprintf("%dm %ds", m, s)
	}
	return fmt.Sprintf("%ds", s)
}

func formatBytes(b int64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(b)/float64(1<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(b)/float64(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(b)/float64(1<<10))
	default:
		return fmt.Sprintf("%d B", b)
	}
}
