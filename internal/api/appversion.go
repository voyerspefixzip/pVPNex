package api

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"pvpnex/internal/config"
)

// The official API reports unsupported Linux client versions with code
// 5003. Only a locally reviewed version hint may trigger one new attempt.
// No remote metadata, executable updates or browser redirects are needed.
const BuiltinCoreVersion = "6.3.0"

const (
	appVersionPrefix = "linux-vpn@"

	// CodeAppVersionUnsupported is Proton's "update your app" API code.
	CodeAppVersionUnsupported = 5003

	minDiscoveryInterval = 5 * time.Minute
)

// Operators can stage a reviewed api-core version in the root-only data
// directory without updating the binary. Never resolve this via the web.
var discoverCoreVersion = func(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	f, err := os.Open(filepath.Join(config.DataDir(), "api-versions.yml"))
	if err != nil {
		return "", err
	}
	defer f.Close()
	return parseVersionsYML(io.LimitReader(f, 64<<10))
}

// appVersionCacheFile is where a discovered version is persisted so that
// restarts don't hit 5003 again first. It's a var so tests can redirect it.
var appVersionCacheFile = func() string {
	return filepath.Join(config.DataDir(), "appversion")
}

var semverRe = regexp.MustCompile(`^\d+\.\d+\.\d+$`)

type appVersionState struct {
	mu      sync.RWMutex
	core    string // bare semver, e.g. "6.3.0"
	pinned  bool   // PVPNEX_APPVERSION set: never auto-update
	header  string // explicit x-pm-appversion override
	ua      string // explicit User-Agent override
	loaded  bool   // cache file consulted
	lastTry time.Time

	discoverMu sync.Mutex // single-flights discovery
}

var appVer = newAppVersionState()

func newAppVersionState() *appVersionState {
	s := &appVersionState{core: BuiltinCoreVersion}
	if v := os.Getenv("PVPNEX_APPVERSION"); v != "" {
		s.header = v
		s.pinned = true
	}
	s.ua = os.Getenv("PVPNEX_USERAGENT")
	return s
}

// ensureLoaded adopts the persisted version if it's newer than the
// compiled-in one. Done lazily, not in an init func, so it reads the data
// dir only after the binary has decided where that is.
func (s *appVersionState) ensureLoaded() {
	s.mu.RLock()
	loaded := s.loaded
	s.mu.RUnlock()
	if loaded {
		return
	}
	cached := readCachedCoreVersion()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loaded {
		return
	}
	s.loaded = true
	if cached != "" && compareSemver(cached, s.core) > 0 {
		s.core = cached
	}
}

// AppVersion returns the x-pm-appversion header value currently in use.
func AppVersion() string {
	appVer.ensureLoaded()
	appVer.mu.RLock()
	defer appVer.mu.RUnlock()
	if appVer.header != "" {
		return appVer.header
	}
	return appVersionPrefix + appVer.core
}

// UserAgent returns the User-Agent header value currently in use. It
// tracks the same version as AppVersion unless PVPNEX_USERAGENT is set.
func UserAgent() string {
	appVer.ensureLoaded()
	appVer.mu.RLock()
	defer appVer.mu.RUnlock()
	if appVer.ua != "" {
		return appVer.ua
	}
	return "ProtonVPN/" + appVer.core + " (Linux; go-pvpnex)"
}

// healAppVersion is called after a request sent with usedHeader came back
// with 5003. It reports whether the caller should retry, which happens when
// a newer version is now in place (discovered here, or already switched to
// by a concurrent caller).
func healAppVersion(ctx context.Context, usedHeader string) bool {
	if appVer.pinned {
		return false
	}

	appVer.discoverMu.Lock()
	defer appVer.discoverMu.Unlock()

	// Someone else moved us forward while this request was in flight.
	if AppVersion() != usedHeader {
		return true
	}

	appVer.mu.Lock()
	if !appVer.lastTry.IsZero() && time.Since(appVer.lastTry) < minDiscoveryInterval {
		appVer.mu.Unlock()
		return false
	}
	appVer.lastTry = time.Now()
	current := appVer.core
	appVer.mu.Unlock()

	latest, err := discoverCoreVersion(ctx)
	if err != nil || compareSemver(latest, current) <= 0 {
		return false
	}

	appVer.mu.Lock()
	appVer.core = latest
	appVer.mu.Unlock()
	writeCachedCoreVersion(latest)
	return true
}

// parseVersionsYML returns the first `version:` entry of a Proton
// versions.yml changelog, which is the newest release.
func parseVersionsYML(r io.Reader) (string, error) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "version:") {
			continue
		}
		v := strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, "version:")), `"'`)
		if !semverRe.MatchString(v) {
			return "", fmt.Errorf("unexpected version %q", v)
		}
		return v, nil
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	return "", fmt.Errorf("no version entry found")
}

func readCachedCoreVersion() string {
	data, err := os.ReadFile(appVersionCacheFile())
	if err != nil {
		return ""
	}
	v := strings.TrimSpace(string(data))
	if !semverRe.MatchString(v) {
		return ""
	}
	return v
}

// writeCachedCoreVersion is best-effort: the TUI's standalone mode runs
// unprivileged and may not be able to write the data dir, and that's fine.
func writeCachedCoreVersion(v string) {
	path := appVersionCacheFile()
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(v+"\n"), 0644); err != nil {
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
	}
}

// compareSemver compares two X.Y.Z strings. Invalid input sorts lowest.
func compareSemver(a, b string) int {
	pa, okA := parseSemver(a)
	pb, okB := parseSemver(b)
	switch {
	case !okA && !okB:
		return 0
	case !okA:
		return -1
	case !okB:
		return 1
	}
	for i := 0; i < 3; i++ {
		if pa[i] != pb[i] {
			if pa[i] < pb[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

func parseSemver(s string) ([3]int, bool) {
	var out [3]int
	if !semverRe.MatchString(s) {
		return out, false
	}
	for i, p := range strings.SplitN(s, ".", 3) {
		n, err := strconv.Atoi(p)
		if err != nil {
			return out, false
		}
		out[i] = n
	}
	return out, true
}
