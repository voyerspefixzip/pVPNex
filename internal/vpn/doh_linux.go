package vpn

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"

	"pvpnex/internal/api"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"
)

const (
	cloudflareIP   = "1.1.1.1"
	quad9IP        = "9.9.9.9"
	quad9Host      = "dns.quad9.net"
	dohMark        = 0x7056
	maxDNSResponse = 65535
)

// Only install this on top of an already verified default-drop table.
// Replacing the table revokes the grant. Kernel expiry covers crashes.
func dohGrantScript() string {
	return fmt.Sprintf(`add set inet %[1]s pvpnex_doh { type ipv4_addr; flags timeout; timeout 12s; }
add element inet %[1]s pvpnex_doh { %[2]s, %[4]s }
insert rule inet %[1]s output meta skuid 0 meta mark %[3]d ip daddr @pvpnex_doh tcp dport 443 accept
`, tableName, cloudflareIP, dohMark, quad9IP)
}

// BootstrapAPI uses a dedicated anonymous HTTPS client. It never sees an
// account session or uses the machine's resolver, proxy or cookie jar.
func BootstrapAPI(parent context.Context, protected bool) ([]net.IP, error) {
	if protected {
		firewallWriter.Lock()
		out, err := runNFTTransaction(dohGrantScript())
		firewallWriter.bootstrap = err == nil
		firewallWriter.Unlock()
		if err != nil {
			return nil, fmt.Errorf("temporary DoH policy: %w: %s", err, out)
		}
		defer func() {
			firewallWriter.Lock()
			firewallWriter.bootstrap = false
			firewallWriter.Unlock()
		}()
	}
	dialer := net.Dialer{}
	if protected {
		dialer.Control = func(_, _ string, raw syscall.RawConn) error {
			var markErr error
			if err := raw.Control(func(fd uintptr) { markErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, dohMark) }); err != nil {
				return err
			}
			return markErr
		}
	}
	return bootstrapWith(parent, func(ctx context.Context, fallback bool) ([]net.IP, error) {
		// The custom dialer disables automatic HTTP/2 negotiation unless
		// explicitly requested. Quad9 rejects HTTP/1.1 DoH with HTTP 505.
		transport := &http.Transport{
			ForceAttemptHTTP2:      true,
			DisableKeepAlives:      true,
			DisableCompression:     true,
			MaxResponseHeaderBytes: 16384,
		}
		transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			// Preserve Quad9 hostname verification without resolving it via system DNS.
			if fallback && addr == quad9Host+":443" {
				addr = quad9IP + ":443"
			} else if fallback || addr != cloudflareIP+":443" {
				return nil, fmt.Errorf("unexpected DoH authority")
			}
			return dialer.DialContext(ctx, network, addr)
		}
		defer transport.CloseIdleConnections()
		if fallback {
			return queryQuad9(ctx, transport)
		}
		return queryAPIAddress(ctx, transport)
	})
}

func bootstrapWith(parent context.Context, lookup func(context.Context, bool) ([]net.IP, error)) ([]net.IP, error) {
	var failures error
	for _, fallback := range []bool{false, true} {
		if err := parent.Err(); err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(parent, 5*time.Second)
		ips, err := lookup(ctx, fallback)
		cancel()
		if err == nil && len(ips) > 0 {
			return ips, nil
		}
		if err == nil {
			err = fmt.Errorf("empty DoH response")
		}
		failures = errors.Join(failures, err)
	}
	return nil, failures
}

// Quad9 uses DNS wire messages (RFC 8484).
func queryQuad9(ctx context.Context, transport http.RoundTripper) ([]net.IP, error) {
	endpoint, err := url.Parse(api.DefaultBaseURL)
	if err != nil {
		return nil, err
	}
	name, err := dnsmessage.NewName(endpoint.Hostname() + ".")
	if err != nil {
		return nil, err
	}
	question := dnsmessage.Question{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	query := dnsmessage.Message{Header: dnsmessage.Header{RecursionDesired: true}, Questions: []dnsmessage.Question{question}}
	wire, err := query.Pack()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+quad9Host+"/dns-query", bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}
	const media = "application/dns-message"
	req.Header.Set("Accept", media)
	req.Header.Set("Content-Type", media)
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	typ, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if resp.StatusCode != 200 || err != nil || typ != media {
		return nil, fmt.Errorf("unexpected Quad9 response (HTTP %d)", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDNSResponse+1))
	if err != nil || len(body) > maxDNSResponse {
		return nil, fmt.Errorf("invalid Quad9 body")
	}
	var msg dnsmessage.Message
	if msg.Unpack(body) != nil || !msg.Response || msg.ID != query.ID || msg.OpCode != 0 || msg.Truncated || msg.RCode != dnsmessage.RCodeSuccess || len(msg.Questions) != 1 || msg.Questions[0] != question {
		return nil, fmt.Errorf("invalid Quad9 reply")
	}
	var records []dnsRecord
	for _, r := range msg.Answers {
		if r.Header.Class != dnsmessage.ClassINET {
			continue
		}
		record := dnsRecord{Name: r.Header.Name.String(), Type: int(r.Header.Type)}
		switch v := r.Body.(type) {
		case *dnsmessage.AResource:
			record.Data = netip.AddrFrom4(v.A).String()
		case *dnsmessage.CNAMEResource:
			record.Data = v.CNAME.String()
		default:
			continue
		}
		records = append(records, record)
	}
	return validatedAddresses(records, endpoint.Hostname())
}

func queryAPIAddress(ctx context.Context, transport http.RoundTripper) ([]net.IP, error) {
	endpoint, err := url.Parse(api.DefaultBaseURL)
	if err != nil {
		return nil, err
	}
	name := endpoint.Hostname()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+cloudflareIP+"/dns-query?name="+url.QueryEscape(name)+"&type=A", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/dns-json")
	// One round trip only. In particular, never follow a Location header.
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	media, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if resp.StatusCode != http.StatusOK || err != nil || media != "application/dns-json" {
		return nil, fmt.Errorf("unexpected DoH response (HTTP %d)", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxDNSResponse+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxDNSResponse {
		return nil, fmt.Errorf("oversize DoH reply")
	}
	return parseAPIAddresses(b, name)
}

type dnsRecord struct {
	Name string
	Type int
	Data string
}

func parseAPIAddresses(b []byte, host string) ([]net.IP, error) {
	var msg struct {
		Status           *int
		TC               bool
		Question, Answer []dnsRecord
	}
	canonical := func(s string) string { return strings.ToLower(strings.TrimSuffix(s, ".")) }
	if json.Unmarshal(b, &msg) != nil || msg.Status == nil || *msg.Status != 0 || msg.TC ||
		len(msg.Question) != 1 || msg.Question[0].Type != 1 || canonical(msg.Question[0].Name) != host {
		return nil, fmt.Errorf("invalid DoH status or question")
	}
	return validatedAddresses(msg.Answer, host)
}

func validatedAddresses(records []dnsRecord, host string) ([]net.IP, error) {
	canonical := func(s string) string { return strings.ToLower(strings.TrimSuffix(s, ".")) }
	// Follow only aliases rooted in the exact API question. Ignore unrelated records.
	for hop := 0; hop < 8; hop++ {
		var alias string
		var ips []net.IP
		for _, rr := range records {
			if canonical(rr.Name) != host {
				continue
			}
			switch rr.Type {
			case 5:
				if alias != "" || canonical(rr.Data) == "" {
					return nil, fmt.Errorf("invalid DNS alias")
				}
				alias = canonical(rr.Data)
			case 1:
				ip, err := netip.ParseAddr(rr.Data)
				if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip == netip.MustParseAddr(cloudflareIP) || ip == netip.MustParseAddr(quad9IP) || netip.MustParsePrefix("100.64.0.0/10").Contains(ip) {
					return nil, fmt.Errorf("invalid API IPv4 address")
				}
				ips = append(ips, net.IP(ip.AsSlice()))
			}
		}
		if alias == "" && len(ips) > 0 && len(ips) <= 16 {
			return ips, nil
		}
		if alias == "" || len(ips) != 0 {
			break
		}
		host = alias
	}
	return nil, fmt.Errorf("no usable Proton API address")
}
