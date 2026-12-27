package api

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/ProtonMail/go-srp"
)

// Login authenticates with the Proton API using SRP.
// Returns the auth response. If 2FA is required, the caller must call Submit2FA.
func (c *Client) Login(ctx context.Context, username, password string) (*AuthResponse, error) {
	// Step 1: Get auth info (SRP parameters)
	info, err := c.getAuthInfo(ctx, username)
	if err != nil {
		return nil, fmt.Errorf("get auth info: %w", err)
	}

	// Step 2: Generate SRP proofs
	proofs, err := srp.NewAuth(
		info.Version,
		username,
		[]byte(password),
		info.Salt,
		info.Modulus,
		info.ServerEphemeral,
	)
	if err != nil {
		return nil, fmt.Errorf("SRP auth init: %w", err)
	}

	clientProofs, err := proofs.GenerateProofs(2048)
	if err != nil {
		return nil, fmt.Errorf("SRP generate proofs: %w", err)
	}

	// Step 3: Submit auth request
	authReq := AuthRequest{
		Username:        username,
		ClientEphemeral: base64.StdEncoding.EncodeToString(clientProofs.ClientEphemeral),
		ClientProof:     base64.StdEncoding.EncodeToString(clientProofs.ClientProof),
		SRPSession:      info.SRPSession,
	}

	var authResp AuthResponse
	if err := c.doSingleRequest(ctx, http.MethodPost, "/core/v4/auth", authReq, &authResp); err != nil {
		return nil, fmt.Errorf("auth request: %w", err)
	}

	// Step 4: Verify server proof
	expectedProof := base64.StdEncoding.EncodeToString(clientProofs.ExpectedServerProof)
	if authResp.ServerProof != expectedProof {
		return nil, fmt.Errorf("server proof verification failed")
	}

	// Step 5: Store the result. If 2FA is still required, keep the tokens
	// as a pending login only; the active session is switched only after
	// Submit2FA succeeds (or immediately when no 2FA is needed).
	if authResp.Code != 1000 || authResp.UID == "" || authResp.AccessToken == "" {
		return nil, fmt.Errorf("invalid login response")
	}
	if Needs2FA(&authResp) {
		c.setPendingLogin(authResp.UID, authResp.AccessToken, authResp.RefreshToken, username)
		return &authResp, nil
	}
	c.RestoreSession(Session{UID: authResp.UID, AccessToken: authResp.AccessToken, RefreshToken: authResp.RefreshToken, LoginEmail: username})

	return &authResp, nil
}

// Needs2FA checks if the auth response requires 2FA to proceed.
func Needs2FA(auth *AuthResponse) bool {
	// Check if 2FA is enabled
	if auth.TwoFA.Enabled == 0 {
		return false
	}

	// Check if VPN scope is already granted
	for _, scope := range auth.Scopes {
		if scope == "vpn" {
			return false
		}
	}

	// Also check the space-separated Scope field
	for _, scope := range strings.Fields(auth.Scope) {
		if scope == "vpn" {
			return false
		}
	}

	return true
}

// Valid2FACode reports whether code is a well-formed six-digit TOTP code.
// Long-term TOTP secrets are intentionally rejected: they belong in a
// separate authenticator app and must never be sent to Proton as a code.
func Valid2FACode(code string) bool {
	if len(code) != 6 {
		return false
	}
	for i := 0; i < len(code); i++ {
		if code[i] < '0' || code[i] > '9' {
			return false
		}
	}
	return true
}

// Submit2FA submits a TOTP 2FA code to complete authentication. It uses the
// pending login's token for the request and promotes the pending session to
// the active session only after the server accepts the code. On any error
// the previously active session remains untouched.
func (c *Client) Submit2FA(ctx context.Context, code string) error {
	c.mu.RLock()
	pending := c.pendingLogin
	c.mu.RUnlock()
	if pending == nil || pending.accessToken == "" {
		return fmt.Errorf("2FA submission: no pending login")
	}
	req := Auth2FARequest{
		TwoFactorCode: code,
	}

	var resp Auth2FAResponse
	if err := c.doSingleRequestWithAuth(ctx, http.MethodPost, "/core/v4/auth/2fa", req, &resp, pending.accessToken, pending.uid); err != nil {
		return fmt.Errorf("2FA submission: %w", err)
	}

	if resp.Code != 1000 {
		return fmt.Errorf("2FA not confirmed")
	}
	c.sessionCommit.Lock()
	defer c.sessionCommit.Unlock()
	c.mu.Lock()
	if c.pendingLogin != pending {
		c.mu.Unlock()
		return fmt.Errorf("2FA submission: pending login changed")
	}
	c.sessionEpoch++
	c.lastRefresh = time.Time{}
	c.uid = pending.uid
	c.accessToken = pending.accessToken
	c.refreshToken = pending.refreshToken
	c.loginEmail = pending.email
	c.pendingLogin = nil
	c.mu.Unlock()
	return nil
}

// Logout invalidates the current session.
func (c *Client) Logout(ctx context.Context) error {
	var result struct{ Code int }
	err := c.doRequest(ctx, http.MethodDelete, "/auth/v4", nil, &result)
	if err == nil && result.Code != 1000 {
		err = fmt.Errorf("session revocation was not confirmed by Proton (code %d)", result.Code)
	}
	c.SetSession("", "", "")
	c.ClearPendingLogin()
	return err
}

func (c *Client) getAuthInfo(ctx context.Context, username string) (*AuthInfoResponse, error) {
	req := AuthInfoRequest{
		Username: username,
		Intent:   "Proton",
	}

	var info AuthInfoResponse
	if err := c.doSingleRequest(ctx, http.MethodPost, "/core/v4/auth/info", req, &info); err != nil {
		return nil, err
	}

	return &info, nil
}
