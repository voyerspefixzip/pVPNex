package daemon

import (
	"context"
	"log"
	"time"

	"pvpnex/internal/api"
	"pvpnex/internal/ipc"
)

// Caller holds mu. A cached server list or a token on disk is not proof of login.
func (d *Daemon) sessionStateLocked() string {
	if !d.client.IsAuthenticated() {
		return "not_authenticated"
	}
	if d.vpnInfo != nil {
		return ""
	}
	if time.Now().Before(d.initNextAttempt) {
		return "session_offline"
	}
	return "session_pending"
}

func (d *Daemon) verified() bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.sessionStateLocked() == ""
}

// Called under initSessionMu. Never contact Proton to log out a rejected identity.
func (d *Daemon) clearRejectedSession() {
	log.Print("Proton rejected the saved session")
	d.client.SetSession("", "", "")
	d.mu.Lock()
	d.vpnInfo = nil
	d.attemptError = ""
	d.serverList = nil
	d.sessionNotice = "revoked"
	d.mu.Unlock()
	if d.store != nil {
		if err := d.store.Delete(); err != nil {
			log.Printf("Cannot remove expired local session: %v", err)
			d.mu.Lock()
			d.sessionNotice = "cleanup_failed"
			d.mu.Unlock()
		}
	}
}

// Certificate issuance may fail on a connection worker or monitor. Run cleanup
// separately so that stopping the monitor never waits for its own goroutine.
func (d *Daemon) expireSession(epoch uint64) {
	d.controlMu.Lock()
	defer d.controlMu.Unlock()
	if d.client.SessionEpoch() != epoch || !d.client.IsAuthenticated() {
		return
	}
	d.cancelAttempt()
	d.connectMu.Lock()
	defer d.connectMu.Unlock()
	d.loginMu.Lock()
	defer d.loginMu.Unlock()
	d.initSessionMu.Lock()
	defer d.initSessionMu.Unlock()
	if d.client.SessionEpoch() != epoch || !d.client.IsAuthenticated() {
		return
	}
	d.clearRejectedSession()
	d.mu.RLock()
	conn := d.conn
	d.mu.RUnlock()
	if conn != nil {
		// Session rejection is involuntary, including during a switch.
		d.retryExplicitLogout = false
		if err := conn.DisconnectForSwitch(); err != nil {
			log.Printf("Expired session network cleanup failed: %v", err)
			d.mu.Lock()
			d.sessionNotice = "cleanup_failed"
			d.mu.Unlock()
			return
		}
		d.mu.Lock()
		d.conn = nil
		d.mu.Unlock()
	}
}

func (d *Daemon) watchSessions() {
	var bootstrapAfter time.Time
	delay := initRetryFloor
	retry := time.NewTicker(initRetryFloor)
	check := time.NewTicker(5 * time.Minute)
	defer retry.Stop()
	defer check.Stop()
	for {
		select {
		case <-d.ctx.Done():
			return
		case <-retry.C:
			d.retryLogoutCleanup()
			if len(d.client.PinnedAPIIPs()) == 0 && !time.Now().Before(bootstrapAfter) {
				if d.retryBootstrap() {
					bootstrapAfter = time.Now().Add(delay)
					delay = min(2*delay, initRetryMax)
				} else {
					delay = initRetryFloor
				}
			}
			d.retryInitSessionIfStuck()
		case <-check.C:
			d.checkSession()
		}
	}
}

// requestSessionCheck schedules at most one background account verification.
// IPC status handlers must return a local snapshot immediately; Proton API
// latency belongs off the request path.
func (d *Daemon) requestSessionCheck() {
	if !d.sessionCheckQueued.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer d.sessionCheckQueued.Store(false)
		d.checkSession()
	}()
}

// An outage does not invalidate an already verified identity. Callers on the
// IPC request path must schedule this with requestSessionCheck instead of
// waiting for the network check.
func (d *Daemon) checkSession() {
	if !d.verified() || d.client.RateLimitedFor() > 0 || !d.initSessionMu.TryLock() {
		return
	}
	if !d.verified() || time.Since(d.lastCheck) < 30*time.Second {
		d.initSessionMu.Unlock()
		return
	}
	d.lastCheck = time.Now()
	epoch := d.client.SessionEpoch()
	ctx, cancel := context.WithTimeout(d.ctx, 20*time.Second)
	_, err := d.client.GetVPNInfo(ctx)
	cancel()
	d.initSessionMu.Unlock()
	if api.IsAuthError(err) {
		d.expireSession(epoch)
	}
}

// A second factor belongs to one authenticated Unix peer connection.
// Never repeat the password exchange merely to submit an OTP.
type pendingFactor struct {
	peer     *ipc.Conn
	username string
	timer    *time.Timer
}

func (d *Daemon) bindFactor(peer *ipc.Conn, username string) {
	factor := &pendingFactor{peer: peer, username: username}
	d.pending = factor
	factor.timer = time.AfterFunc(2*time.Minute, func() { d.releaseFactor(peer, factor) })
}

func (d *Daemon) releaseFactor(peer *ipc.Conn, expected *pendingFactor) {
	d.loginMu.Lock()
	defer d.loginMu.Unlock()
	if d.pending != nil && d.pending.peer == peer && (expected == nil || expected == d.pending) {
		d.dropFactor()
	}
}

func (d *Daemon) dropFactor() {
	if d.pending != nil {
		d.pending.timer.Stop()
		d.pending = nil
	}
	d.client.ClearPendingLogin()
}

func (d *Daemon) retryLogoutCleanup() {
	if !d.connectMu.TryLock() {
		return
	}
	defer d.connectMu.Unlock()
	if !d.loginMu.TryLock() {
		return
	}
	defer d.loginMu.Unlock()
	if !d.initSessionMu.TryLock() {
		return
	}
	defer d.initSessionMu.Unlock()
	d.mu.RLock()
	conn, notice := d.conn, d.sessionNotice
	d.mu.RUnlock()
	if notice != "cleanup_failed" || d.client.IsAuthenticated() {
		return
	}
	if conn != nil {
		if d.retryExplicitLogout {
			if err := conn.Disconnect(); err != nil {
				return
			}
			d.retryExplicitLogout = false
			cfg := d.configSnapshot()
			d.runtimeOff.Store(cfg.Connection.KillSwitch && !cfg.Connection.StrictKillSwitch)
		} else if err := conn.DisconnectForSwitch(); err != nil {
			return
		}
		d.mu.Lock()
		d.conn = nil
		d.mu.Unlock()
	}
	// A failed file deletion can outlive the connection. Never delete a
	// replacement session, or hold the daemon state lock over disk I/O.
	if d.store != nil && d.store.Delete() != nil {
		return
	}
	if d.runtimeOff.Load() {
		err := d.finishIdleDisconnect()
		d.recordKillSwitchResult(err)
		if err != nil {
			return
		}
	}
	d.mu.Lock()
	d.sessionNotice = ""
	d.mu.Unlock()
}
