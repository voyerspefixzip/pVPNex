package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	"golang.org/x/sync/semaphore"
)

const (
	DefaultBaseURL = "https://vpn-api.proton.me"
	DefaultTimeout = 30 * time.Second
	MaxRetries     = 3

	// When the API answers 429 we park every request this client would
	// make until the cooldown expires. Proton's gateway limiter counts
	// requests received *while* you are limited, so continuing to send
	// extends the ban instead of shortening it. The cooldown is honored
	// locally — no packet leaves the box — which is the only way to let
	// a limit actually expire.
	//
	// defaultRateLimitCooldown applies when the response carries no
	// usable Retry-After header.
	defaultRateLimitCooldown = 2 * time.Minute
	maxRateLimitCooldown     = 30 * time.Minute

	// minRefreshInterval is the shortest gap between two /auth/refresh
	// calls. A refresh rotates the single-use refresh token, so a burst
	// of them looks like token reuse to Proton and counts against the
	// per-account auth limit. If a request 401s within this window of a
	// successful refresh, the token is as fresh as it can be and the
	// session is dead — refreshing again cannot help.
	minRefreshInterval = 10 * time.Second
)

// The x-pm-appversion and User-Agent headers come from AppVersion() and
// UserAgent() in appversion.go, which honor local overrides.

// Client is the Proton VPN API client. It handles authenticated requests,
// automatic token refresh, and retry logic.
type Client struct {
	httpClient *http.Client
	transport  *http.Transport // kept so pinned hosts can be mutated after construction
	baseURL    string

	mu           sync.RWMutex
	uid          string
	accessToken  string
	refreshToken string
	loginEmail   string

	// pinnedHosts maps a hostname to a list of IPs that should be used
	// in place of DNS resolution. Used at early boot when DNS is blocked
	// by the pre-boot kill switch (see vpn/preboot.go). Only the
	// vpn-api.proton.me hostname is ever pinned in practice.
	pinnedHosts map[string][]string

	// lastRefresh is when /auth/refresh last succeeded. Guarded by mu.
	lastRefresh time.Time

	// rateLimitedUntil is the wall-clock time before which this client
	// refuses to send anything. Set from a 429 response's Retry-After.
	// Guarded by mu.
	rateLimitedUntil time.Time

	// refreshSlot single-flights /auth/refresh. Proton's refresh tokens are
	// single-use and rotate on every successful refresh, so two concurrent
	// refreshes race: the loser replays an already-rotated token, which
	// Proton treats as token reuse (a session-compromise signal) and which
	// counts hard against the per-account auth limits.
	refreshSlot *semaphore.Weighted
	// Serialize refresh persistence with session replacement, without
	// blocking logout on network I/O. Acquire before mu.
	sessionCommit sync.Mutex
	sessionEpoch  uint64

	// pendingLogin holds tokens from a password/SRP step that still needs
	// 2FA. It is kept separate from the active session so a cancelled or
	// failed 2FA attempt never disturbs the currently logged-in account.
	pendingLogin *pendingLogin

	// OnSessionRejected must not block the connection monitor.
	OnSessionRejected func(epoch uint64)
	// Called when tokens are rotated so the session can be persisted.
	OnTokenRefresh func(uid, accessToken, refreshToken string)
}

type pendingLogin struct {
	uid          string
	accessToken  string
	refreshToken string
	email        string
}

func (c *Client) setPendingLogin(uid, accessToken, refreshToken, email string) {
	c.mu.Lock()
	c.pendingLogin = &pendingLogin{uid: uid, accessToken: accessToken, refreshToken: refreshToken, email: email}
	c.mu.Unlock()
}

// ClearPendingLogin discards any half-completed 2FA login without touching
// the active session.
func (c *Client) ClearPendingLogin() {
	c.mu.Lock()
	c.pendingLogin = nil
	c.mu.Unlock()
}

// RestoreSession restores a previously captured session (including the
// login email) without changing the token state on disk.
func (c *Client) RestoreSession(s Session) {
	c.sessionCommit.Lock()
	defer c.sessionCommit.Unlock()
	c.mu.Lock()
	c.sessionEpoch++
	c.lastRefresh = time.Time{}
	c.pendingLogin = nil
	c.uid = s.UID
	c.accessToken = s.AccessToken
	c.refreshToken = s.RefreshToken
	c.loginEmail = s.LoginEmail
	c.mu.Unlock()
}

// NewClient creates a new API client. If session is non-nil, the client
// is initialized with existing auth tokens.
func NewClient(session *Session) *Client {
	c := &Client{
		baseURL:     DefaultBaseURL,
		refreshSlot: semaphore.NewWeighted(1),
		pinnedHosts: make(map[string][]string),
	}

	// Never delegate the API hostname to the host resolver or an HTTP proxy.
	dialer := &net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	c.transport = &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("unapproved API destination")
			}
			if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() && c.baseURL == "http://"+addr {
				return dialer.DialContext(ctx, network, addr)
			}
			if host != hostFromURL(DefaultBaseURL) || port != "443" {
				return nil, fmt.Errorf("unapproved API authority")
			}
			c.mu.RLock()
			ips := c.pinnedHosts[host]
			c.mu.RUnlock()
			if len(ips) == 0 {
				return nil, fmt.Errorf("unapproved API destination")
			}
			// Try each pinned IP in order — first one that connects wins.
			var lastErr error
			for _, ip := range ips {
				if parsed := net.ParseIP(ip); parsed.To4() == nil || !parsed.IsGlobalUnicast() || parsed.IsPrivate() {
					return nil, fmt.Errorf("invalid API address")
				}
				conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip, port))
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			return nil, fmt.Errorf("all pinned IPs for %s unreachable: %w", host, lastErr)
		},
		MaxIdleConns:          10,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ForceAttemptHTTP2:     true,
	}
	c.httpClient = &http.Client{
		Timeout:   DefaultTimeout,
		Transport: c.transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	if session != nil {
		c.uid = session.UID
		c.accessToken = session.AccessToken
		c.refreshToken = session.RefreshToken
		c.loginEmail = session.LoginEmail
	}
	return c
}

// SetPinnedAPIIPs installs a list of pre-resolved IP addresses for the
// Proton API hostname after in-tunnel refresh. Empty means fail closed.
func (c *Client) SetPinnedAPIIPs(ips []string) {
	host := hostFromURL(c.baseURL)
	if host == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(ips) == 0 {
		delete(c.pinnedHosts, host)
		return
	}
	// Copy so the caller can mutate their slice without affecting us.
	copied := make([]string, len(ips))
	copy(copied, ips)
	c.pinnedHosts[host] = copied
}

// PinnedAPIIPs returns a snapshot of the currently pinned IPs for the API
// hostname. Order matches the order given to SetPinnedAPIIPs.
func (c *Client) PinnedAPIIPs() []string {
	host := hostFromURL(c.baseURL)
	c.mu.RLock()
	defer c.mu.RUnlock()
	ips := c.pinnedHosts[host]
	if len(ips) == 0 {
		return nil
	}
	out := make([]string, len(ips))
	copy(out, ips)
	return out
}

// hostFromURL extracts the hostname from a URL like "https://host/path".
// Returns "" if the URL cannot be parsed.
func hostFromURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// SetBaseURL is exclusively for loopback HTTP fixtures in package tests.
// No executable accepts a URL from configuration, IPC or the environment.
func (c *Client) SetBaseURL(u string) {
	addr, err := url.Parse(u)
	if err != nil || addr.Scheme != "http" || !net.ParseIP(addr.Hostname()).IsLoopback() || addr.Port() == "" || u != "http://"+addr.Host {
		panic("expected a loopback test fixture")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.baseURL = u
}

// SetSession updates the client's auth tokens.
func (c *Client) SetSession(uid, accessToken, refreshToken string) {
	c.RestoreSession(Session{UID: uid, AccessToken: accessToken, RefreshToken: refreshToken})
}

// GetSession returns the current session tokens.
func (c *Client) GetSession() Session {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return Session{
		UID:          c.uid,
		AccessToken:  c.accessToken,
		RefreshToken: c.refreshToken,
		LoginEmail:   c.loginEmail,
	}
}

// LoginEmail returns the email the user logged in with.
func (c *Client) LoginEmail() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.loginEmail
}

// BaseURL returns the API base URL (needed for kill switch pinhole during reconnection).
func (c *Client) BaseURL() string {
	return c.baseURL
}

// SessionEpoch changes on identity replacement, including logout, but not token refresh.
func (c *Client) SessionEpoch() uint64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.sessionEpoch
}

// IsAuthenticated returns true if the client has auth tokens.
func (c *Client) IsAuthenticated() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.accessToken != ""
}

// RequestError represents an API error response.
type RequestError struct {
	HTTPStatus int
	Code       int
	Message    string

	// RetryAfter is how long the server (or our own cooldown) says to
	// wait before trying again. Zero when unknown.
	RetryAfter time.Duration

	// Local is true when this error was produced by the client's own
	// rate-limit cooldown without contacting the server at all.
	Local bool
}

func (e *RequestError) Error() string {
	if e.Local {
		return fmt.Sprintf("rate-limit cooldown active, request not sent (%s remaining)",
			e.RetryAfter.Round(time.Second))
	}
	if e.RetryAfter > 0 {
		return fmt.Sprintf("API error %d (HTTP %d): %s (retry after %s)",
			e.Code, e.HTTPStatus, e.Message, e.RetryAfter.Round(time.Second))
	}
	if e.Code == CodeAppVersionUnsupported {
		return fmt.Sprintf("API error %d (HTTP %d): %s (sent %s; no newer locally approved version, "+
			"set PVPNEX_APPVERSION=linux-vpn@<version> to override)",
			e.Code, e.HTTPStatus, e.Message, AppVersion())
	}
	return fmt.Sprintf("API error %d (HTTP %d): %s", e.Code, e.HTTPStatus, e.Message)
}

// IsRateLimit reports whether err is a 429 / Proton "too many requests"
// error, including one raised locally by the client's own cooldown.
func IsRateLimit(err error) bool {
	var reqErr *RequestError
	if !errors.As(err, &reqErr) {
		return false
	}
	return reqErr.HTTPStatus == 429 || reqErr.Code == 2028
}

// RetryAfter returns how long to wait before retrying, or 0 if err is not
// a rate-limit error or carries no hint.
func RetryAfter(err error) time.Duration {
	var reqErr *RequestError
	if !errors.As(err, &reqErr) {
		return 0
	}
	return reqErr.RetryAfter
}

// RateLimitedFor returns how long this client will refuse to send
// requests, or 0 if it is not currently in a cooldown.
func (c *Client) RateLimitedFor() time.Duration {
	c.mu.RLock()
	until := c.rateLimitedUntil
	c.mu.RUnlock()
	if d := time.Until(until); d > 0 {
		return d
	}
	return 0
}

// enterCooldown parks all outgoing requests for d (clamped), unless a
// longer cooldown is already in effect.
func (c *Client) enterCooldown(d time.Duration) {
	if d <= 0 {
		d = defaultRateLimitCooldown
	}
	if d > maxRateLimitCooldown {
		d = maxRateLimitCooldown
	}
	until := time.Now().Add(d)
	c.mu.Lock()
	if until.After(c.rateLimitedUntil) {
		c.rateLimitedUntil = until
	}
	c.mu.Unlock()
}

// parseRetryAfter reads the Retry-After header in either supported form
// (delta-seconds or HTTP-date). Returns 0 when absent or unparseable.
func parseRetryAfter(h http.Header) time.Duration {
	v := h.Get("Retry-After")
	if v == "" {
		return 0
	}
	if secs, err := strconv.Atoi(v); err == nil {
		if secs < 0 {
			return 0
		}
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		if d := time.Until(t); d > 0 {
			return d
		}
	}
	return 0
}

// IsAuthError returns true if this error indicates the session is permanently
// dead and the user must re-login (e.g. refresh token revoked, account
// disabled). Transient errors (network, timeout, 5xx) return false.
func (e *RequestError) IsAuthError() bool {
	switch e.Code {
	case 10013: // Refresh token invalid — must re-authenticate
		return true
	case 10002: // Account deleted
		return true
	case 10003: // Account disabled
		return true
	}
	// Any 401 that isn't handled by token refresh is a dead session
	return e.HTTPStatus == 401
}

// IsAuthError checks whether an error represents a permanent auth failure.
// Returns false for network errors, timeouts, and other transient issues.
func IsAuthError(err error) bool {
	if err == nil {
		return false
	}
	if reqErr, ok := err.(*RequestError); ok {
		return reqErr.IsAuthError()
	}
	return false
}

// doRequest executes an HTTP request with auth headers and retry logic.
// It automatically refreshes tokens on 401.
func (c *Client) doRequest(ctx context.Context, method, path string, body interface{}, result interface{}) error {
	var lastErr error

	// A single logical call refreshes at most once. Every refresh spends
	// the single-use refresh token and rotates it; if the retry that
	// follows a *successful* refresh still gets a 401, the session is
	// genuinely dead and refreshing again just burns tokens against the
	// per-account auth rate limit.
	refreshed := false

	for attempt := 0; attempt <= MaxRetries; attempt++ {
		if attempt > 0 {
			// Backoff with jitter. Without jitter, several components
			// that failed together (session init, cert refresh, the
			// reconnect loop) retry in lockstep and arrive at the API
			// as a burst, which is what a limiter reacts to.
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(backoffWithJitter(attempt)):
			}
		}

		// Token used for this attempt, so a 401 handler can tell whether
		// someone else already rotated it while we were in flight.
		c.mu.RLock()
		usedToken := c.accessToken
		c.mu.RUnlock()

		err := c.doSingleRequest(ctx, method, path, body, result)
		if err == nil {
			return nil
		}

		lastErr = err

		reqErr, ok := err.(*RequestError)
		if !ok {
			continue // Network error, retry
		}

		switch reqErr.HTTPStatus {
		case 401:
			if refreshed {
				// We already refreshed once for this call and still got
				// a 401 — the session is dead, not stale.
				return err
			}
			refreshed = true
			// Try to refresh tokens
			if refreshErr := c.refreshTokens(ctx, usedToken); refreshErr != nil {
				// Check if the refresh itself got a permanent auth error
				// (e.g. error 10013 = refresh token revoked)
				if IsAuthError(refreshErr) {
					return refreshErr
				}
				// The expired access token alone says nothing about the refresh token.
				return fmt.Errorf("token refresh failed: %w", refreshErr)
			}
			continue // Retry with new tokens

		case 429:
			// Rate limited. Do NOT retry: the cooldown is already armed
			// by doSingleRequest, and every further request we send
			// while limited pushes Proton's window further out. Hand the
			// error (with its Retry-After) to the caller and let it
			// decide when to come back.
			return err

		case 503:
			// Service unavailable — retry
			continue

		default:
			// Non-retryable error
			return err
		}
	}

	return fmt.Errorf("max retries exceeded: %w", lastErr)
}

// backoffWithJitter returns the pause before retry attempt n (1-based):
// roughly n seconds, spread over a +/-40% window.
func backoffWithJitter(attempt int) time.Duration {
	base := time.Duration(attempt) * time.Second
	jitter := time.Duration(rand.Int63n(int64(base*4/5+1))) - base*2/5
	return base + jitter
}

// doSingleRequest sends one request. If Proton rejects our app version
// (5003), it checks the locally approved version and, if that is newer,
// resends once with it. This is the only retry here: it's a different
// request, not a repeat of one that already failed.
func (c *Client) doSingleRequest(ctx context.Context, method, path string, body interface{}, result interface{}) error {
	usedVersion := AppVersion()
	err := c.doSingleRequestOnce(ctx, method, path, body, result)
	var reqErr *RequestError
	if errors.As(err, &reqErr) && reqErr.Code == CodeAppVersionUnsupported && healAppVersion(ctx, usedVersion) {
		return c.doSingleRequestOnce(ctx, method, path, body, result)
	}
	return err
}

func (c *Client) doSingleRequestOnce(ctx context.Context, method, path string, body interface{}, result interface{}) error {
	c.mu.RLock()
	token := c.accessToken
	uid := c.uid
	c.mu.RUnlock()
	return c.doSingleRequestOnceAuth(ctx, method, path, body, result, token, uid)
}

// doSingleRequestWithAuth sends a request using explicit credentials instead
// of the active session. Used for the 2FA completion step with pending-login
// tokens so the shared client session is not switched prematurely.
func (c *Client) doSingleRequestWithAuth(ctx context.Context, method, path string, body interface{}, result interface{}, token, uid string) error {
	usedVersion := AppVersion()
	err := c.doSingleRequestOnceAuth(ctx, method, path, body, result, token, uid)
	var reqErr *RequestError
	if errors.As(err, &reqErr) && reqErr.Code == CodeAppVersionUnsupported && healAppVersion(ctx, usedVersion) {
		return c.doSingleRequestOnceAuth(ctx, method, path, body, result, token, uid)
	}
	return err
}

func (c *Client) doSingleRequestOnceAuth(ctx context.Context, method, path string, body interface{}, result interface{}, accessToken, uid string) error {
	// Local rate-limit gate. Once Proton has told us to back off, nothing
	// this client would send is worth sending: the request cannot succeed
	// and its arrival extends the limit. Fail fast without touching the
	// network so the window can actually close.
	if remaining := c.RateLimitedFor(); remaining > 0 {
		return &RequestError{
			HTTPStatus: 429,
			Code:       2028,
			RetryAfter: remaining,
			Local:      true,
		}
	}

	var bodyReader io.Reader
	if body != nil {
		jsonBody, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("marshal request: %w", err)
		}
		bodyReader = bytes.NewReader(jsonBody)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return fmt.Errorf("create request: %w", err)
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-pm-appversion", AppVersion())
	req.Header.Set("User-Agent", UserAgent())

	if accessToken != "" {
		req.Header.Set("Authorization", "Bearer "+accessToken)
	}
	if uid != "" {
		req.Header.Set("x-pm-uid", uid)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return &RequestError{HTTPStatus: resp.StatusCode, Message: "API redirect refused"}
	}
	const maxResponse = 64 << 20
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if len(respBody) > maxResponse {
		return fmt.Errorf("API response exceeds 64 MiB")
	}
	if err != nil {
		return fmt.Errorf("read response: %w", err)
	}

	// Check for API-level error
	if resp.StatusCode >= 400 {
		var retryAfter time.Duration
		if resp.StatusCode == 429 {
			retryAfter = parseRetryAfter(resp.Header)
			// Arm the cooldown before returning so every other caller on
			// this client stops sending immediately, not just this one.
			c.enterCooldown(retryAfter)
			if retryAfter == 0 {
				retryAfter = defaultRateLimitCooldown
			}
		}
		var apiErr APIError
		if json.Unmarshal(respBody, &apiErr) == nil && apiErr.Code != 0 {
			return &RequestError{
				HTTPStatus: resp.StatusCode,
				Code:       apiErr.Code,
				Message:    apiErr.Error,
				RetryAfter: retryAfter,
			}
		}
		return &RequestError{
			HTTPStatus: resp.StatusCode,
			Code:       0,
			Message:    http.StatusText(resp.StatusCode),
			RetryAfter: retryAfter,
		}
	}

	if result != nil {
		if err := json.Unmarshal(respBody, result); err != nil {
			return fmt.Errorf("unmarshal response: %w", err)
		}
	}

	return nil
}

// refreshTokens attempts to refresh the access token using the refresh
// token. staleToken is the access token the caller was using when it got
// its 401; if another goroutine has already rotated past it by the time
// we get the lock, we return success without spending a second refresh.
//
// Proton's refresh tokens are single-use and rotate on every successful
// refresh. Two concurrent refreshes mean the loser replays an already
// rotated token, which Proton treats as token reuse — it can invalidate
// the whole session and counts against per-account auth rate limits.
// Waiting behind another request must not delay cancellation of a tunnel.
func (c *Client) refreshTokens(ctx context.Context, staleToken string) error {
	if err := c.refreshSlot.Acquire(ctx, 1); err != nil {
		return err
	}
	defer c.refreshSlot.Release(1)

	c.mu.RLock()
	refreshToken := c.refreshToken
	currentAccess := c.accessToken
	uid, epoch := c.uid, c.sessionEpoch
	lastRefresh := c.lastRefresh
	c.mu.RUnlock()

	// Someone else refreshed while we waited for the lock — the caller
	// should just retry with the token that is now installed.
	if staleToken != "" && currentAccess != staleToken {
		return nil
	}

	// A refresh just happened. Whoever is still getting 401s is not
	// suffering from a stale token, and rotating again would only spend
	// another single-use token against the auth rate limit.
	if !lastRefresh.IsZero() && time.Since(lastRefresh) < minRefreshInterval {
		return nil
	}

	if refreshToken == "" {
		return &RequestError{HTTPStatus: 401, Message: "no refresh token available"}
	}

	reqBody := RefreshRequest{
		ResponseType: "token",
		GrantType:    "refresh_token",
		RefreshToken: refreshToken,
		RedirectURI:  "http://protonmail.ch",
	}

	var result RefreshResponse
	if err := c.doSingleRequestWithAuth(ctx, http.MethodPost, "/auth/refresh", reqBody, &result, currentAccess, uid); err != nil {
		return err
	}

	if result.Code != 1000 || result.AccessToken == "" || result.RefreshToken == "" || (result.UID != "" && result.UID != uid) {
		return &RequestError{Code: result.Code, Message: "invalid token refresh response"}
	}
	c.sessionCommit.Lock()
	defer c.sessionCommit.Unlock()
	c.mu.Lock()
	if c.sessionEpoch != epoch {
		c.mu.Unlock()
		return fmt.Errorf("session changed during token refresh")
	}
	c.accessToken = result.AccessToken
	c.refreshToken = result.RefreshToken
	c.lastRefresh = time.Now()
	c.mu.Unlock()

	if c.OnTokenRefresh != nil {
		c.OnTokenRefresh(uid, result.AccessToken, result.RefreshToken)
	}

	return nil
}

// VPN API methods

// GetVPNInfo returns the VPN account info.
func (c *Client) GetVPNInfo(ctx context.Context) (*VPNInfoResponse, error) {
	var result VPNInfoResponse
	err := c.doRequest(ctx, http.MethodGet, "/vpn/v2", nil, &result)
	if err != nil {
		return nil, err
	}
	if result.Code != 1000 || (result.VPN.PlanName == "" && result.VPN.PlanTitle == "" && result.VPN.Status == 0 && result.VPN.Name == "") {
		return nil, &RequestError{Code: result.Code, Message: "invalid VPN account response"}
	}
	return &result, nil
}

// GetServers returns the full server list.
func (c *Client) GetServers(ctx context.Context) (*LogicalsResponse, error) {
	var result LogicalsResponse
	err := c.doRequest(ctx, http.MethodGet, "/vpn/v1/logicals?SecureCoreFilter=all", nil, &result)
	if err != nil {
		return nil, err
	}
	return &result, nil
}

// GetClientConfig returns the client configuration.
func (c *Client) GetClientConfig(ctx context.Context) (*ClientConfigResponse, error) {
	var result ClientConfigResponse
	err := c.doRequest(ctx, http.MethodGet, "/vpn/v2/clientconfig", nil, &result)
	if err != nil {
		return nil, err
	}
	return &result, nil
}

// GetLocation returns the client's current IP and location.
func (c *Client) GetLocation(ctx context.Context) (*LocationResponse, error) {
	var result LocationResponse
	err := c.doRequest(ctx, http.MethodGet, "/vpn/v1/location", nil, &result)
	if err != nil {
		return nil, err
	}
	return &result, nil
}

// GetSessions returns active VPN sessions.
func (c *Client) GetSessions(ctx context.Context) (*SessionsResponse, error) {
	var result SessionsResponse
	err := c.doRequest(ctx, http.MethodGet, "/vpn/v1/sessions", nil, &result)
	if err != nil {
		return nil, err
	}
	return &result, nil
}

// RequestCertificate requests a new VPN certificate.
func (c *Client) RequestCertificate(ctx context.Context, req *CertificateRequest) (*CertificateResponse, error) {
	var result CertificateResponse
	epoch := c.SessionEpoch()
	err := c.doRequest(ctx, http.MethodPost, "/vpn/v1/certificate", req, &result)
	if IsAuthError(err) && c.OnSessionRejected != nil {
		c.OnSessionRejected(epoch)
	}
	if err != nil {
		return nil, err
	}
	return &result, nil
}

// GetServerLoads fetches just the server loads (lighter than full server list).
func (c *Client) GetServerLoads(ctx context.Context) (*LogicalsResponse, error) {
	var result LogicalsResponse
	err := c.doRequest(ctx, http.MethodGet, "/vpn/v1/loads", nil, &result)
	if err != nil {
		return nil, err
	}
	return &result, nil
}
