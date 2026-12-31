package ipc

import (
	"encoding/json"
	"fmt"
	"net"
	"sync"
	"time"

	"pvpnex/internal/config"
)

const (
	dialTimeout     = 5 * time.Second
	responseTimeout = 2 * time.Minute
)

// Client connects to the pvpnexd daemon via Unix socket.
type Client struct {
	mu      sync.Mutex
	conn    *Conn
	respCh  chan *Response
	closed  bool
	closeMu sync.Mutex

	// EventHandler is called for push events from the daemon.
	// Called from a background goroutine — must be safe for concurrent use.
	handlerMu    sync.RWMutex
	eventHandler func(*Event)
}

func (c *Client) SetEventHandler(handler func(*Event)) {
	c.handlerMu.Lock()
	c.eventHandler = handler
	c.handlerMu.Unlock()
}

// Dial connects to the daemon.
func Dial() (*Client, error) {
	return DialPath(SocketPath)
}

// DialPath connects to the daemon at a custom socket path.
func DialPath(path string) (*Client, error) {
	raw, err := net.DialTimeout("unix", path, dialTimeout)
	if err != nil {
		return nil, fmt.Errorf("connect to daemon at %s: %w", path, err)
	}
	// Verify the peer is root: the daemon is the only process allowed to
	// hold tokens and execute privileged VPN operations.
	cred, err := PeerCredentialsFromConn(raw)
	if err != nil {
		raw.Close()
		return nil, fmt.Errorf("verify daemon identity at %s: %w", path, err)
	}
	if cred.UID != 0 {
		raw.Close()
		return nil, fmt.Errorf("refusing connection to %s: daemon peer uid is %d, want root", path, cred.UID)
	}
	c := &Client{
		conn:   NewConn(raw),
		respCh: make(chan *Response, 4),
	}
	go c.readLoop()
	return c, nil
}

// readLoop continuously reads from the socket, dispatching events
// and routing responses to the response channel.
func (c *Client) readLoop() {
	for {
		line, err := ReadMessageLine(c.conn.Reader)
		if err != nil {
			c.closeMu.Lock()
			closed := c.closed
			c.closeMu.Unlock()
			if !closed {
				// Send nil response to unblock any waiting Do()
				select {
				case c.respCh <- nil:
				default:
				}
			}
			return
		}

		// Try as response first
		var resp Response
		if json.Unmarshal(line, &resp) == nil && (resp.OK || resp.Error != "") {
			c.respCh <- &resp
			continue
		}

		// Try as event
		var evt Event
		if json.Unmarshal(line, &evt) == nil && evt.Type != "" {
			c.handlerMu.RLock()
			fn := c.eventHandler
			c.handlerMu.RUnlock()
			if fn != nil {
				fn(&evt)
			}
			continue
		}

		// Unknown message — treat as response
		if json.Unmarshal(line, &resp) == nil {
			c.respCh <- &resp
		}
	}
}

// Do sends a command and waits for the response.
func (c *Client) Do(command string, params interface{}) (*Response, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	var rawParams json.RawMessage
	if params != nil {
		var err error
		rawParams, err = json.Marshal(params)
		if err != nil {
			return nil, fmt.Errorf("marshal params: %w", err)
		}
	}

	req := &Request{Command: command, Params: rawParams}
	if err := c.conn.SendRequest(req); err != nil {
		return nil, fmt.Errorf("send request: %w", err)
	}

	timer := time.NewTimer(responseTimeout)
	defer timer.Stop()
	select {
	case resp := <-c.respCh:
		if resp == nil {
			return nil, fmt.Errorf("connection closed")
		}
		return resp, nil
	case <-timer.C:
		// Close the connection so a late response cannot be mistaken for the
		// reply to a future request.
		c.closeMu.Lock()
		c.closed = true
		c.closeMu.Unlock()
		_ = c.conn.Close()
		return nil, fmt.Errorf("timed out after %s waiting for response to %q", responseTimeout, command)
	}
}

func (c *Client) Status() (*StatusData, error) {
	return c.status(nil)
}

// OpeningStatus requests a rate-limited background account check when
// attaching a TUI. The reply itself is the local snapshot; regular status
// polling remains local.
func (c *Client) OpeningStatus() (*StatusData, error) {
	return c.status(map[string]bool{"verify_session": true})
}
func (c *Client) status(params any) (*StatusData, error) {
	resp, err := c.Do("status", params)
	if err != nil {
		return nil, err
	}
	if !resp.OK {
		return nil, fmt.Errorf("status: %s", resp.Error)
	}
	var data StatusData
	if err := json.Unmarshal(resp.Data, &data); err != nil {
		return nil, fmt.Errorf("unmarshal status: %w", err)
	}
	return &data, nil
}

func (c *Client) Connect(server, protocol string) error {
	resp, err := c.Do("connect", ConnectParams{Server: server, Protocol: protocol})
	if err != nil {
		return err
	}
	if !resp.OK {
		return fmt.Errorf("%s", resp.Error)
	}
	return nil
}

func (c *Client) Disconnect() error {
	resp, err := c.Do("disconnect", nil)
	if err != nil {
		return err
	}
	if !resp.OK {
		return fmt.Errorf("%s", resp.Error)
	}
	return nil
}

func (c *Client) Login(username, password, twoFA string) error {
	resp, err := c.Do("login", LoginParams{Username: username, Password: password, TwoFA: twoFA})
	if err != nil {
		return err
	}
	if !resp.OK {
		return fmt.Errorf("%s", resp.Error)
	}
	return nil
}

func (c *Client) Servers() (*ServersData, error) {
	resp, err := c.Do("servers", nil)
	if err != nil {
		return nil, err
	}
	if !resp.OK {
		return nil, fmt.Errorf("%s", resp.Error)
	}
	var data ServersData
	if err := json.Unmarshal(resp.Data, &data); err != nil {
		return nil, fmt.Errorf("unmarshal servers: %w", err)
	}
	return &data, nil
}

// NotifySettingsChanged tells the daemon to reload config and apply any
// settings that can take effect on a live connection. It returns daemon
// apply errors so the TUI can distinguish "saved" from "applied".
func (c *Client) NotifySettingsChanged() error {
	resp, err := c.Do("reload-settings", nil)
	if err != nil {
		return err
	}
	if !resp.OK {
		return fmt.Errorf("%s", resp.Error)
	}
	return nil
}

func (c *Client) Logout() error {
	resp, err := c.Do("logout", nil)
	if err != nil {
		return err
	}
	if !resp.OK {
		return fmt.Errorf("%s", resp.Error)
	}
	return nil
}

func (c *Client) Close() error {
	c.closeMu.Lock()
	c.closed = true
	c.closeMu.Unlock()
	return c.conn.Close()
}

func (c *Client) UpdateSettings(update SettingsUpdate) error {
	_, err := c.UpdateSettingsResult(update)
	return err
}

// UpdateSettingsResult reports whether the settings file was persisted even
// when applying the new values failed afterwards. Transport errors return
// saved=false because the daemon never confirmed persistence.
func (c *Client) UpdateSettingsResult(update SettingsUpdate) (saved bool, err error) {
	saved, _, err = c.UpdateSettingsSnapshot(update)
	return saved, err
}

// UpdateSettingsSnapshot returns the daemon's merge, including saved apply failures.
func (c *Client) UpdateSettingsSnapshot(update SettingsUpdate) (bool, *config.Config, error) {
	resp, err := c.Do("settings", update)
	if err != nil {
		return false, nil, err
	}
	saved, err := settingsResponseResult(resp)
	var cfg *config.Config
	if saved && len(resp.Data) > 0 {
		if decodeErr := json.Unmarshal(resp.Data, &cfg); decodeErr != nil {
			return saved, nil, fmt.Errorf("settings response: %w", decodeErr)
		}
	}
	return saved, cfg, err
}

func settingsResponseResult(resp *Response) (saved bool, err error) {
	if resp == nil {
		return false, fmt.Errorf("settings: empty response")
	}
	if !resp.OK {
		return resp.Saved, fmt.Errorf("%s", resp.Error)
	}
	return true, nil
}

// Settings returns the daemon's current snapshot, including server history.
func (c *Client) Settings() (*config.Config, error) {
	r, err := c.Do("settings", nil)
	if err != nil {
		return nil, err
	}
	if !r.OK {
		return nil, fmt.Errorf("%s", r.Error)
	}
	var cfg config.Config
	if err := json.Unmarshal(r.Data, &cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Favorites retrieves only the fields used when browsing servers.
func (c *Client) Favorites() (*FavoritesData, error) {
	r, err := c.Do("favorites", nil)
	if err != nil {
		return nil, err
	}
	if !r.OK {
		return nil, fmt.Errorf("%s", r.Error)
	}
	var data FavoritesData
	if err := json.Unmarshal(r.Data, &data); err != nil {
		return nil, err
	}
	return &data, nil
}
