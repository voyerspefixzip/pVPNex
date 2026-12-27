package tui

import (
	"errors"
	"strings"
	"testing"

	"pvpnex/internal/config"

	"github.com/charmbracelet/x/ansi"
)

func navLines(t *testing.T, app App) []string {
	t.Helper()
	app.width = 100
	return strings.Split(ansi.Strip(app.renderNav("")), "\n")
}

func TestNavShowsBuildVersionUnderBrand(t *testing.T) {
	app := NewAppWithVersion(nil, nil, config.DefaultConfig(), "1.2.3-rc9")
	lines := navLines(t, app)

	brandLine, versionLine := -1, -1
	for i, line := range lines {
		if strings.Contains(line, "pVPNex") {
			brandLine = i
		}
		if strings.Contains(line, "v1.2.3-rc9") {
			versionLine = i
		}
	}
	if brandLine < 0 {
		t.Fatalf("brand missing from nav:\n%s", strings.Join(lines, "\n"))
	}
	if versionLine != brandLine+1 {
		t.Fatalf("version should be directly below the brand (brand=%d version=%d):\n%s",
			brandLine, versionLine, strings.Join(lines, "\n"))
	}
}

func TestNavDefaultsToDevWithoutBuildVersion(t *testing.T) {
	app := NewApp(nil, nil, config.DefaultConfig())
	nav := ansi.Strip(app.renderNav(""))
	if !strings.Contains(nav, "pVPNex") || !strings.Contains(nav, "dev") {
		t.Fatalf("default nav missing brand or dev version:\n%s", nav)
	}
	if strings.Contains(nav, "vdev") {
		t.Fatalf("dev version should not get a v prefix:\n%s", nav)
	}
}

func TestDaemonLostPreservesBuildVersion(t *testing.T) {
	app := NewAppWithVersion(nil, nil, config.DefaultConfig(), "1.2.3-rc9")
	app.width, app.height = 100, 40
	lost, _ := app.daemonLost(errors.New("daemon unavailable"))
	if lost.version != "1.2.3-rc9" {
		t.Fatalf("daemonLost dropped build version: %q", lost.version)
	}
}
