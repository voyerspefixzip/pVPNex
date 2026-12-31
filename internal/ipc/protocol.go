package ipc

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"pvpnex/internal/config"
	"sync"
	"time"
)

const (
	SocketPath = "/run/pvpnex/pvpnex.sock"

	// MaxMessageSize bounds a single newline-delimited IPC message in both
	// directions. The server list response is the largest legitimate frame
	// (several MB), so 8 MiB leaves headroom while preventing unbounded
	// allocations from a malicious local peer.
	MaxMessageSize = 8 << 20

	// writeTimeout bounds how long one response/event write may block.
	writeTimeout = 10 * time.Second
)

// ErrMessageTooLarge is returned when a peer sends a line above MaxMessageSize.
var ErrMessageTooLarge = errors.New("ipc message exceeds maximum size")

// Request is a command from client to daemon.
type Request struct {
	Command string          `json:"command"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// Response is a reply from daemon to client.
type Response struct {
	OK    bool            `json:"ok"`
	Data  json.RawMessage `json:"data,omitempty"`
	Error string          `json:"error,omitempty"`
	// Saved is set on settings errors once the configuration file has been
	// written, even if applying the new values failed afterwards. Clients
	// that do not know the field ignore it.
	Saved bool `json:"saved,omitempty"`
}

// Event is a push notification from daemon to client.
type Event struct {
	Type string          `json:"type"`
	Data json.RawMessage `json:"data,omitempty"`
}

// --- Command parameter types ---

type LoginParams struct {
	Username string `json:"username"`
	Password string `json:"password"`
	TwoFA    string `json:"two_fa,omitempty"`
}

type ConnectParams struct {
	Server   string `json:"server"`             // server name, country code, or "fastest"
	Protocol string `json:"protocol,omitempty"` // "smart", "wireguard", "stealth"
}

// SettingsUpdate separates UI preferences from daemon-owned history and LAN policy.
type SettingsUpdate struct {
	Favorite            string `json:"Favorite,omitempty"`
	DisconnectAfterSave bool   // logout retires any old tunnel without scheduling a replacement
	Scope               string
	Before              *config.Config
	Values              config.Config
}

type SettingsSetParams struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// --- Response data types ---

// FavoritesData omits connection history and unrelated preferences.
type FavoritesData struct {
	Favorites   []string `json:"favorites"`
	LastCountry string   `json:"last_country"`
}

type StatusData struct {
	ConnectionError string   `json:"connection_error,omitempty"`
	RouteWarning    string   `json:"route_warning,omitempty"`
	APIAddresses    []string `json:"api_addresses,omitempty"`
	State           string   `json:"state"`
	Server          string   `json:"server,omitempty"`
	ServerIP        string   `json:"server_ip,omitempty"`
	Country         string   `json:"country,omitempty"`
	EntryCountry    string   `json:"entry_country,omitempty"`
	Protocol        string   `json:"protocol,omitempty"`
	Duration        int64    `json:"duration_sec,omitempty"` // seconds connected
	RxBytes         int64    `json:"rx_bytes,omitempty"`
	TxBytes         int64    `json:"tx_bytes,omitempty"`
	Handshake       int64    `json:"handshake_epoch,omitempty"`
	ForwardedPort   uint16   `json:"forwarded_port,omitempty"`
	// ForwardedProto is what the mapping actually covers ("TCP+UDP" or
	// "UDP"). Empty when there is no live mapping. The UI must not claim
	// a protocol the gateway did not grant.
	ForwardedProto string `json:"forwarded_proto,omitempty"`
	SessionNotice  string `json:"session_notice,omitempty"`
	MaxTier        int    `json:"max_tier,omitempty"`
	Username       string `json:"username,omitempty"`
	PlanName       string `json:"plan_name,omitempty"`

	// Firewall setting vs effective kernel state. Configured is the saved
	// user preference; Active is true only if live nftables verification
	// succeeded for both chains. Error carries the verification failure.
	KillSwitchConfigured bool   `json:"killswitch_configured,omitempty"`
	KillSwitchActive     bool   `json:"killswitch_active,omitempty"`
	KillSwitchStrict     bool   `json:"killswitch_strict,omitempty"`
	KillSwitchError      string `json:"killswitch_error,omitempty"`
}

type ServerEntry struct {
	Score    float64 `json:"score,omitempty"`
	Name     string  `json:"name"`
	Country  string  `json:"country"`
	City     string  `json:"city,omitempty"`
	Load     int     `json:"load"`
	Tier     int     `json:"tier"`
	Features int     `json:"features"`
	Online   bool    `json:"online"`
}

type ServersData struct {
	Servers []ServerEntry `json:"servers"`
}

// --- Event data types ---

type StateChangedData struct {
	State        string `json:"state"`
	Server       string `json:"server,omitempty"`
	Country      string `json:"country,omitempty"`
	EntryCountry string `json:"entry_country,omitempty"`
	Error        string `json:"error,omitempty"`
}

type StatsUpdateData struct {
	RxBytes   int64 `json:"rx_bytes"`
	TxBytes   int64 `json:"tx_bytes"`
	Handshake int64 `json:"handshake_epoch"`
}

type LogData struct {
	Message string `json:"message"`
}

// --- Wire protocol helpers ---
// Each message is a single JSON line terminated by \n.

// WriteJSON writes a JSON-encoded message followed by newline.
func WriteJSON(w io.Writer, v interface{}) error {
	data, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}
	if len(data)+1 > MaxMessageSize {
		return ErrMessageTooLarge
	}
	data = append(data, '\n')
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

// ReadMessageLine reads one newline-terminated message with a hard size cap.
// It never grows the buffer beyond MaxMessageSize regardless of peer input.
func ReadMessageLine(r *bufio.Reader) ([]byte, error) {
	var buf []byte
	for {
		frag, err := r.ReadSlice('\n')
		if len(buf)+len(frag) > MaxMessageSize {
			return nil, ErrMessageTooLarge
		}
		buf = append(buf, frag...)
		if err == nil {
			return buf, nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return nil, err
	}
}

// ReadJSON reads a newline-delimited JSON message with a size limit.
func ReadJSON(r *bufio.Reader, v interface{}) error {
	line, err := ReadMessageLine(r)
	if err != nil {
		return err
	}
	return json.Unmarshal(line, v)
}

// Conn wraps a net.Conn with buffered reading and JSON helpers.
type Conn struct {
	writeMu sync.Mutex
	Raw     net.Conn
	Reader  *bufio.Reader
}

func NewConn(c net.Conn) *Conn {
	return &Conn{Raw: c, Reader: bufio.NewReader(c)}
}

func (c *Conn) SendRequest(req *Request) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.Raw != nil {
		_ = c.Raw.SetWriteDeadline(time.Now().Add(writeTimeout))
		defer c.Raw.SetWriteDeadline(time.Time{})
	}
	return WriteJSON(c.Raw, req)
}

func (c *Conn) ReadResponse() (*Response, error) {
	var resp Response
	if err := ReadJSON(c.Reader, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (c *Conn) SendResponse(resp *Response) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.Raw != nil {
		_ = c.Raw.SetWriteDeadline(time.Now().Add(writeTimeout))
		defer c.Raw.SetWriteDeadline(time.Time{})
	}
	return WriteJSON(c.Raw, resp)
}

func (c *Conn) SendEvent(evt *Event) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.Raw != nil {
		_ = c.Raw.SetWriteDeadline(time.Now().Add(writeTimeout))
		defer c.Raw.SetWriteDeadline(time.Time{})
	}
	return WriteJSON(c.Raw, evt)
}

func (c *Conn) Close() error {
	return c.Raw.Close()
}

// MarshalData is a helper to marshal a struct into json.RawMessage.
func MarshalData(v interface{}) json.RawMessage {
	data, _ := json.Marshal(v)
	return data
}
