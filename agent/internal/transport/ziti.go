package transport

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/openziti/sdk-golang/ziti"
)

// ZitiClient communicates with OpenIDX server through the Ziti overlay network.
type ZitiClient struct {
	baseURL     string
	authToken   string
	agentID     string
	httpClient  *http.Client
	zitiCtx     ziti.Context
	serviceName string
	signer      RequestSigner
	// acceptCommands is passed to the inner Client's config sync.
	acceptCommands bool
}

// NewZitiClient creates a transport client that routes through Ziti.
func NewZitiClient(identityFile, serviceName, baseURL, authToken, agentID string) (*ZitiClient, error) {
	cfg, err := ziti.NewConfigFromFile(identityFile)
	if err != nil {
		return nil, fmt.Errorf("load ziti identity: %w", err)
	}

	zitiCtx, err := ziti.NewContext(cfg)
	if err != nil {
		return nil, fmt.Errorf("create ziti context: %w", err)
	}

	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return zitiCtx.Dial(serviceName)
		},
		MaxIdleConns:          10,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}

	return &ZitiClient{
		baseURL:     zitiBaseURL(baseURL),
		authToken:   authToken,
		agentID:     agentID,
		httpClient:  &http.Client{Transport: transport, Timeout: 30 * time.Second},
		zitiCtx:     zitiCtx,
		serviceName: serviceName,
	}, nil
}

// zitiBaseURL forces the http scheme for calls tunneled over the Ziti overlay.
// The overlay service (openidx-access) fronts the access API on plain-HTTP
// 127.0.0.1:8007; the Ziti mTLS tunnel already provides transport security, so
// an https scheme would trigger a TLS handshake the loopback listener won't
// answer. Host/path are preserved (host is only cosmetic once we dial by
// service). Falls back to the original URL if it can't be parsed.
func zitiBaseURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return raw
	}
	u.Scheme = "http"
	return u.String()
}

// Close cleans up the Ziti context.
func (c *ZitiClient) Close() {
	if c.zitiCtx != nil {
		c.zitiCtx.Close()
	}
}

// Enroll delegates to a Client using the Ziti-backed HTTP client.
func (c *ZitiClient) Enroll(token string) (*EnrollResponse, error) {
	inner := &Client{baseURL: c.baseURL, authToken: c.authToken, agentID: c.agentID, httpClient: c.httpClient}
	return inner.Enroll(token)
}

// ReportResults delegates to a Client using the Ziti-backed HTTP client.
func (c *ZitiClient) ReportResults(data []byte) error {
	_, err := c.ReportResultsResponse(data)
	return err
}

// ReportResultsResponse delegates to a Client using the Ziti-backed HTTP
// client and returns the response body.
func (c *ZitiClient) ReportResultsResponse(data []byte) ([]byte, error) {
	inner := &Client{baseURL: c.baseURL, authToken: c.authToken, agentID: c.agentID, httpClient: c.httpClient,
		signer: c.signer}
	return inner.ReportResultsResponse(data)
}

// SetSigner installs the device-key signer.
func (c *ZitiClient) SetSigner(s RequestSigner) { c.signer = s }

// GetConfig delegates to a Client using the Ziti-backed HTTP client.
func (c *ZitiClient) GetConfig() ([]byte, error) {
	inner := &Client{baseURL: c.baseURL, authToken: c.authToken, agentID: c.agentID, httpClient: c.httpClient,
		acceptCommands: c.acceptCommands, signer: c.signer}
	return inner.GetConfig()
}

// SendConsent delegates to the inner HTTP client over the Ziti-backed transport.
func (c *ZitiClient) SendConsent(sessionID, decision string) error {
	inner := &Client{baseURL: c.baseURL, authToken: c.authToken, agentID: c.agentID, httpClient: c.httpClient,
		signer: c.signer}
	return inner.SendConsent(sessionID, decision)
}

// DialServiceConn opens a raw overlay connection to the named Ziti service.
// Used to carry the remote-support signaling WebSocket over the overlay.
func (c *ZitiClient) DialServiceConn(serviceName string) (net.Conn, error) {
	if c.zitiCtx == nil {
		return nil, fmt.Errorf("ziti context not initialised")
	}
	return c.zitiCtx.Dial(serviceName)
}
