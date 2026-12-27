package vpn

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"pvpnex/internal/api"

	"github.com/ProtonVPN/go-vpn-lib/localAgent"
)

const (
	// LocalAgentHost is the address of the Local Agent on the VPN server.
	LocalAgentHost = "10.2.0.1:65432"

	// ProtonVPNRootCA is the root CA certificate for verifying the Local Agent server.
	ProtonVPNRootCA = `-----BEGIN CERTIFICATE-----
MIIFnTCCA4WgAwIBAgIUCI574SM3Lyh47GyNl0WAOYrqb5QwDQYJKoZIhvcNAQEL
BQAwXjELMAkGA1UEBhMCQ0gxHzAdBgNVBAoMFlByb3RvbiBUZWNobm9sb2dpZXMg
QUcxEjAQBgNVBAsMCVByb3RvblZQTjEaMBgGA1UEAwwRUHJvdG9uVlBOIFJvb3Qg
Q0EwHhcNMTkxMDE3MDgwNjQxWhcNMzkxMDEyMDgwNjQxWjBeMQswCQYDVQQGEwJD
SDEfMB0GA1UECgwWUHJvdG9uIFRlY2hub2xvZ2llcyBBRzESMBAGA1UECwwJUHJv
dG9uVlBOMRowGAYDVQQDDBFQcm90b25WUE4gUm9vdCBDQTCCAiIwDQYJKoZIhvcN
AQEBBQADggIPADCCAgoCggIBAMkUT7zMUS5C+NjQ7YoGpVFlfbN9HFgG4JiKfHB8
QxnPPRgyTi0zVOAj1ImsRilauY8Ddm5dQtd8qcApoz6oCx5cFiiSQG2uyhS/59Zl
5wqIkw1o+CgwZgeWkq04lcrxhhfPgJZRFjrYVezy/Z2Ssd18s3/FFNQ+2iV1KC2K
z8eSPr50u+l9vEKsKiNGkJTdlWjoDKZM2C15i/h8Smi+PdJlx7WMTtYoVC1Fzq0r
aCPDQl18kspu11b6d8ECPWghKcDIIKuA0r0nGqF1GvH1AmbC/xUaNrKgz9AfioZL
MP/l22tVG3KKM1ku0eYHX7NzNHgkM2JKnBBannImQQBGTAcvvUlnfF3AHx4vzx7H
ahpBz8ebThx2uv+vzu8lCVEcKjQObGwLbAONJN2enug8hwSSZQv7tz7onDQWlYh0
El5fnkrEQGbukNnSyOqTwfobvBllIPzBqdO38eZFA0YTlH9plYjIjPjGl931lFAA
3G9t0x7nxAauLXN5QVp1yoF1tzXc5kN0SFAasM9VtVEOSMaGHLKhF+IMyVX8h5Iu
IRC8u5O672r7cHS+Dtx87LjxypqNhmbf1TWyLJSoh0qYhMr+BbO7+N6zKRIZPI5b
MXc8Be2pQwbSA4ZrDvSjFC9yDXmSuZTyVo6Bqi/KCUZeaXKof68oNxVYeGowNeQd
g/znAgMBAAGjUzBRMB0GA1UdDgQWBBR44WtTuEKCaPPUltYEHZoyhJo+4TAfBgNV
HSMEGDAWgBR44WtTuEKCaPPUltYEHZoyhJo+4TAPBgNVHRMBAf8EBTADAQH/MA0G
CSqGSIb3DQEBCwUAA4ICAQBBmzCQlHxOJ6izys3TVpaze+rUkA9GejgsB2DZXIcm
4Lj/SNzQsPlZRu4S0IZV253dbE1DoWlHanw5lnXwx8iU82X7jdm/5uZOwj2NqSqT
bTn0WLAC6khEKKe5bPTf18UOcwN82Le3AnkwcNAaBO5/TzFQVgnVedXr2g6rmpp9
gdedeEl9acB7xqfYfkrmijqYMm+xeG2rXaanch3HjweMDuZdT/Ub5G6oir0Kowft
lA1ytjXRg+X+yWymTpF/zGLYfSodWWjMKhpzZtRJZ+9B0pWXUyY7SuCj5T5SMIAu
x3NQQ46wSbHRolIlwh7zD7kBgkyLe7ByLvGFKa2Vw4PuWjqYwrRbFjb2+EKAwPu6
VTWz/QQTU8oJewGFipw94Bi61zuaPvF1qZCHgYhVojRy6KcqncX2Hx9hjfVxspBZ
DrVH6uofCmd99GmVu+qizybWQTrPaubfc/a2jJIbXc2bRQjYj/qmjE3hTlmO3k7V
EP6i8CLhEl+dX75aZw9StkqjdpIApYwX6XNDqVuGzfeTXXclk4N4aDPwPFM/Yo/e
KnvlNlKbljWdMYkfx8r37aOHpchH34cv0Jb5Im+1H07ywnshXNfUhRazOpubJRHn
bjDuBwWS1/Vwp5AJ+QHsPXhJdl3qHc1szJZVJb3VyAWvG/bWApKfFuZX18tiI4N0
EA==
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIFjDCCA3SgAwIBAgIBBDANBgkqhkiG9w0BAQsFADBeMQswCQYDVQQGEwJDSDEf
MB0GA1UECgwWUHJvdG9uIFRlY2hub2xvZ2llcyBBRzESMBAGA1UECwwJUHJvdG9u
VlBOMRowGAYDVQQDDBFQcm90b25WUE4gUm9vdCBDQTAeFw0yMjAxMTQxNjQ4MTBa
Fw0zMjAxMTIxNjQ4NDBaMEoxCzAJBgNVBAYTAkNIMRUwEwYDVQQKEwxQcm90b25W
UE4gQUcxJDAiBgNVBAMTG1Byb3RvblZQTiBJbnRlcm1lZGlhdGUgQ0EgMTCCAiIw
DQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBANv3uwQMFjYOx74taxadhczLbjCT
uT73jMz09EqFNv7O7UesXfYJ6kQgYV9YyE86znP4xbsswNUZYh+XdZUpOoP6Zu3t
R/iiYiuzi6jVYrJ66G89nPqS2mm5dn8Fbb8CRWkJygm8AdlYkDwYNldhDUrERlQd
CRDGsYYg/98dded+5pXnSG8Y/+iuLM6/YYhkUVQeCfq1L6XguSwu8CuvJjIjjE1P
ptUHa3Hc3tGziVydltKynxWlqb1dJqinGKiBZvYnoiV4motpFYwhc3Wd09JLPzeo
bhD2IAZ2evSatikMWDingEv1EJXpI+V/E2AK3xHKSkhw+YZx99tNxCiOu3U5BFAr
eZR3j2YnZzX1nEv9p02IGaWzzYJPNED0zSO2w07uthSmKcxA39VTvs91lptbcV7V
TxoJY0SErHIeVS3Scrnr7WvoOTuu3M3SCRqe6oI9oJZMOdfNsceBdvG+qlpOFICo
BjO53W4BK8KahzTd/PWlBRiVJ3UVv8xXwUDA+o9834DXVAobaAHXQtM9jNobqT98
FXhZktjOQEA2UORL581ZPxfKeHLRcgWJ5dmPsDBGy/L6/qW/yrm6DUDAdN5+q41+
gSNEjNBjLBJQFUmDk3l6Qxiu0uEDQ98oFvGHk5US2Kbj0OAq1RpiDjHci/536yua
9rTC+cxekTM2asdXAgMBAAGjaTBnMA4GA1UdDwEB/wQEAwIBBjASBgNVHRMBAf8E
CDAGAQH/AgEAMB8GA1UdIwQYMBaAFHjha1O4QoJo89SW1gQdmjKEmj7hMCAGA1Ud
JQEB/wQWMBQGCCsGAQUFBwMCBggrBgEFBQcDATANBgkqhkiG9w0BAQsFAAOCAgEA
fFMtLGksBmCWBbLu5SJW+6/8EtOoGD+QbCRc7kCpsKZOqgwKuVeEQHsTCJgeSyWM
XXnD5mqtEKcgaJ8bjgE2YkPPajiqnqAYPxJ4xCUXELY+Tm6LMifAuxtGIC9M04Cy
IIe44OtblEQDP+JB++TLKbwnj/+TAC7537eGxZa3Jesc4YUD2qUTp2Zqqo2Tzqib
iyuGCeVfc+OiG0xcZls9lvYOIAcEIqxvWEwgSCJUul1567b3/mKe5S2SkpY6du29
I3k3qhvSvrA1WtBlqAAeggLiQ5DE47LIMdJU+roYmk4TAJmibI2nKoonf1+OBF/S
Zg04xEd18dtAoX1CjgTHlIeNQzeGV6O0/jhn3BfNWB2a2A8u5mVxDyOG3ZJEjdKC
eiv6r/iEGI7BwOe3WSdvcmNpsa+UehbupN9azRyhEykXmG+LGF5DEylLxK128tdD
0rl3p1qEWcRYIdzE8iS7rp0y0wD0pz0ye80OyGXJYc3Y8WSxPVQL/t35x7gaKnIW
8S0Goqe7Or/F3bxYXh+kk1ARZyF0bmH/yOlkstV7ETsL7OB8aDEvlc/BG80bU68m
cQDquPP1RszuksYu6pGZPtwra23Wuo8alsxVg4aJhhIKP/iocJdWKnodMMAIF23N
+WPATcqIu3YrtUFWnNHGAa/z3xBx3VwPMGIOcmfVl4E=
-----END CERTIFICATE-----`
)

var errFeaturePolicy = errors.New("VPN features or server access rejected by Proton. Check the plan and selected server")

// LocalAgent wraps the go-vpn-lib localAgent.AgentConnection.
type LocalAgent struct {
	mu   sync.RWMutex
	conn *localAgent.AgentConnection

	// State tracking
	state   string
	status  *localAgent.StatusMessage
	lastErr error

	// Channels for synchronization
	connectedCh chan struct{} // closed when agent reaches "Connected" state
	errorCh     chan error    // receives terminal errors

	// Callbacks
	onLog func(string)
}

// NewLocalAgent creates a new Local Agent connection.
// It connects to the Local Agent server via mTLS using the VPN certificate.
func NewLocalAgent(kp *api.KeyPair, cert *api.CertificateResponse, serverDomain string, features *localAgent.Features) (*LocalAgent, error) {
	la := &LocalAgent{
		connectedCh: make(chan struct{}),
		errorCh:     make(chan error, 1),
	}

	clientCertPEM := cert.Certificate
	clientKeyPEM := kp.Ed25519.PrivateKeyPKIXPem()

	conn, err := localAgent.NewAgentConnection(
		clientCertPEM,
		clientKeyPEM,
		ProtonVPNRootCA,
		LocalAgentHost,
		serverDomain,
		la, // implements NativeClient
		features,
		true, // connectivity available
		0,    // default keepalive
		0,    // default keepalive max count
	)
	if err != nil {
		return nil, fmt.Errorf("create local agent connection: %w", err)
	}
	la.conn = conn

	return la, nil
}

// WaitConnected blocks until the Local Agent reaches "Connected" state or times out.
func (la *LocalAgent) WaitConnected(timeout time.Duration) error {
	return la.waitConnected(context.Background(), timeout)
}
func (la *LocalAgent) waitConnected(ctx context.Context, timeout time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-la.connectedCh:
		la.mu.RLock()
		defer la.mu.RUnlock()
		if errors.Is(la.lastErr, errFeaturePolicy) {
			return la.lastErr
		}
		return nil
	case err := <-la.errorCh:
		return fmt.Errorf("local agent error: %w", err)
	case <-time.After(timeout):
		la.mu.RLock()
		state := la.state
		la.mu.RUnlock()
		if state == localAgent.Constants().StateSoftJailed {
			return errFeaturePolicy
		}
		return fmt.Errorf("local agent timeout waiting for Connected (current state: %s)", state)
	}
}

// Close shuts down the Local Agent connection.
func (la *LocalAgent) Close() {
	if la.conn != nil {
		la.conn.Close()
	}
}

// Status returns the last received status message.
func (la *LocalAgent) Status() *localAgent.StatusMessage {
	la.mu.RLock()
	defer la.mu.RUnlock()
	return la.status
}

// SetFeatures updates the requested features on the connection.
func (la *LocalAgent) SetFeatures(features *localAgent.Features) {
	if la.conn != nil {
		la.conn.SetFeatures(features)
	}
}

// NativeClient interface implementation

func (la *LocalAgent) Log(text string) {
	la.mu.RLock()
	fn := la.onLog
	la.mu.RUnlock()
	if fn != nil {
		fn(text)
	}
}

func (la *LocalAgent) OnState(state string) {
	la.mu.Lock()
	defer la.mu.Unlock()
	la.state = state

	consts := localAgent.Constants()
	switch state {
	case consts.StateConnected:
		select {
		case <-la.connectedCh:
			// already closed
		default:
			close(la.connectedCh)
		}
	case consts.StateHardJailed:
		la.rejectPolicyLocked(errFeaturePolicy)
	case consts.StateSoftJailed:
		// The first soft jail is normal while the server applies features.
		select {
		case <-la.connectedCh:
			la.rejectPolicyLocked(errFeaturePolicy)
		default:
		}
	case consts.StateClientCertificateExpiredError,
		consts.StateClientCertificateUnknownCA,
		consts.StateServerCertificateError:
		select {
		case la.errorCh <- fmt.Errorf("local agent terminal state: %s", state):
		default:
		}
	}
}

func (la *LocalAgent) rejectPolicyLocked(err error) {
	la.lastErr = err
	select {
	case la.errorCh <- err:
	default:
	}
}

func (la *LocalAgent) OnError(code int, description string) {
	la.mu.Lock()
	constants := localAgent.Constants()
	switch code {
	case constants.ErrorCodeRestrictedServer, constants.ErrorCodePolicyViolationLowPlan, constants.ErrorCodePolicyViolationDelinquent:
		la.rejectPolicyLocked(fmt.Errorf("%w (code %d)", errFeaturePolicy, code))
	default:
		if !errors.Is(la.lastErr, errFeaturePolicy) {
			la.lastErr = fmt.Errorf("local agent error %d", code)
		}
	}
	la.mu.Unlock()
}

func (la *LocalAgent) OnStatusUpdate(status *localAgent.StatusMessage) {
	la.mu.Lock()
	la.status = status
	la.mu.Unlock()
}

func (la *LocalAgent) OnTlsSessionStarted() {}
func (la *LocalAgent) OnTlsSessionEnded()   {}

// DefaultFeatures returns the default Local Agent features for a VPN connection.
// For Secure Core servers, the "bouncing" feature is set to the entry country code.
func DefaultFeatures(cfg *api.CertificateFeatures, server *api.LogicalServer) *localAgent.Features {
	f := localAgent.NewFeatures()
	f.SetInt("netshield-level", int64(cfg.NetShieldLevel))
	f.SetBool("split-tcp", cfg.SplitTCP)
	f.SetBool("randomized-nat", cfg.RandomNAT)
	f.SetBool("port-forwarding", cfg.PortForwarding)
	if server != nil && server.IsSecureCore() {
		f.SetString("bouncing", server.EntryCountry)
	} else {
		f.SetString("bouncing", "0")
	}
	f.SetBool("jail", false)
	return f
}
