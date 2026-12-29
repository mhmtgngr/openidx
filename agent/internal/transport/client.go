package transport

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"strings"
	"time"
)

// EnrollResponse holds the response from the agent enrollment endpoint.
type EnrollResponse struct {
	AgentID   string `json:"agent_id"`
	DeviceID  string `json:"device_id"`
	AuthToken string `json:"auth_token"`
	Status    string `json:"status"`
	ZitiJWT   string `json:"ziti_jwt,omitempty"`
	// ZitiService is the Ziti overlay service fronting the base agent API. When
	// set (alongside ZitiJWT), the agent routes config/report/consent over the
	// overlay by dialing this service instead of the public HTTPS endpoint.
	ZitiService string `json:"ziti_service,omitempty"`
	// PushEnrollToken is a single-use ticket (FastPass convergence) that lets this
	// freshly-enrolled device self-register as a push-MFA approver by POSTing its
	// FCM token to PushEnrollPath — no separate MFA setup. Only present on the
	// enrollment-session path. PushEnrollExpiresIn is its lifetime in seconds.
	PushEnrollToken     string `json:"push_enroll_token,omitempty"`
	PushEnrollPath      string `json:"push_enroll_path,omitempty"`
	PushEnrollExpiresIn int    `json:"push_enroll_expires_in,omitempty"`
	// DeviceKeyBound is true when the server stored the device key this
	// enrolment sent, so the device's reports must carry its signature.
	DeviceKeyBound bool `json:"device_key_bound,omitempty"`
}

// ErrAgentRevoked is returned when the server refuses this device outright.
// GET /agent/config answers 403 for an agent an administrator has revoked, and
// that is the one server answer a client must be able to tell apart from a bad
// network: it is the state the user has to be shown, and retrying will never
// improve it.
var ErrAgentRevoked = errors.New("this device has been revoked")

// ErrAgentAuthInvalid is returned when the server does not accept this
// device's credential: 401 on /agent/config or /agent/report. The agent row
// is not revoked; the token the device holds no longer matches it (it was
// re-issued to another enrolment of the same device, or the row was
// replaced). Unlike a network failure, retrying never fixes it; unlike a
// revoke, the person at the device can fix it by enrolling again. One 401 can
// be a passing fault, so the agent treats it as a state only after several in
// a row (agent.authFailThreshold).
var ErrAgentAuthInvalid = errors.New("the server does not accept this device's credential")

// ErrDeviceSignatureRequired is returned when the server wants a request signed
// with the device key and this process had nothing to sign it with: on Windows
// the key is the service's, which signs for the tray while it runs. The
// credential itself is good, so enrolling again is not the answer.
var ErrDeviceSignatureRequired = errors.New("the server wants this request signed with the device key, which only the OpenIDX service can use; check that it is running")

// ErrDeviceSignatureRefused is returned when the request was signed and the
// server did not take the signature: this device's clock is wrong, the server
// holds another key for it, or the request arrived twice. The credential is
// good here too; a wrong clock must not make the device enroll again.
var ErrDeviceSignatureRefused = errors.New("the server did not accept this request's device-key signature; check this device's clock, and enroll the device again if its key was replaced")

// Client is an HTTP client for communicating with the OpenIDX access API.
type Client struct {
	// dialOverlay opens overlay connections for a process that may not read
	// the overlay key itself. Nil when there is no one to ask.
	dialOverlay func(service string) (net.Conn, error)

	baseURL    string
	authToken  string
	agentID    string
	httpClient *http.Client
	// signer signs every request with the device key, when there is one.
	signer RequestSigner
	// acceptCommands sends AcceptCommandsHeader on config syncs (commands.go).
	acceptCommands bool
	// enrollKey is the device key's public half and kind, sent with the
	// enrolment so the server binds the device to it from the start.
	enrollKey, enrollKeyKind string
}

// SetSigner installs the device-key signer.
func (c *Client) SetSigner(s RequestSigner) { c.signer = s }

// SetEnrollmentDeviceKey makes Enroll send the device's public key (base64
// PKIX DER) and its kind ("tpm", "software", "file").
func (c *Client) SetEnrollmentDeviceKey(publicKeyB64, kind string) {
	c.enrollKey, c.enrollKeyKind = publicKeyB64, kind
}

// NewClient creates a new Client with a 30-second timeout.
func NewClient(baseURL, authToken, agentID string) *Client {
	return &Client{
		baseURL:    baseURL,
		authToken:  authToken,
		agentID:    agentID,
		httpClient: newHTTPClient(),
	}
}

// defaultTimeout bounds every plain-HTTPS request.
const defaultTimeout = 30 * time.Second

// Enroll sends an enrollment request using the provided one-time token and
// returns the enrollment response containing the agent credentials.
func (c *Client) Enroll(token string) (*EnrollResponse, error) {
	url := c.baseURL + "/api/v1/access/agent/enroll"

	hostname, _ := os.Hostname()
	fp, prev := deviceFingerprints(hostname)
	fields := map[string]interface{}{
		"token":              token,
		"hostname":           hostname,
		"os":                 runtime.GOOS,
		"arch":               runtime.GOARCH,
		"platform":           runtime.GOOS + "/" + runtime.GOARCH,
		"device_fingerprint": fp,
	}
	if prev != "" {
		// The fingerprint this machine had before v2 (fingerprint.go), so the
		// server moves its row over. Sent for at least three releases.
		fields["device_fingerprint_prev"] = prev
	}
	if c.enrollKey != "" {
		// A server that predates device keys ignores the field.
		fields["device_key"] = map[string]string{"public_key": c.enrollKey, "kind": c.enrollKeyKind}
	}
	body, _ := json.Marshal(fields)

	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("creating enroll request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	// Signed with the device key it names, the request proves it comes from
	// this device, which a server asks for before a person may take over a
	// device already enrolled.
	if err := sign(req, c.signer, body); err != nil {
		return nil, err
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("sending enroll request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusForbidden {
		// A 403 naming agent_revoked is final for this device: the token that
		// enrolled it must not keep trying (a sealed fleet token is deleted).
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		if strings.Contains(string(body), "agent_revoked") {
			return nil, fmt.Errorf("enroll request: %w", ErrAgentRevoked)
		}
		return nil, fmt.Errorf("enroll request failed with status %d", resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("enroll request failed with status %d", resp.StatusCode)
	}

	var enrollResp EnrollResponse
	if err := json.NewDecoder(resp.Body).Decode(&enrollResp); err != nil {
		return nil, fmt.Errorf("decoding enroll response: %w", err)
	}

	return &enrollResp, nil
}

// maxReportResponseBytes bounds the report response the agent reads.
const maxReportResponseBytes = 1 << 20

// ReportResults posts check result data to the agent report endpoint.
func (c *Client) ReportResults(data []byte) error {
	_, err := c.ReportResultsResponse(data)
	return err
}

// ReportResultsResponse posts check result data to the agent report endpoint
// and returns the response body (at most 1 MiB of it).
func (c *Client) ReportResultsResponse(data []byte) ([]byte, error) {
	url := c.baseURL + "/api/v1/access/agent/report"

	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("creating report request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.authToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Agent-ID", c.agentID)
	if err := sign(req, c.signer, data); err != nil {
		return nil, err
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("sending report request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized {
		return nil, fmt.Errorf("report request: %w", ErrAgentAuthInvalid)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("report request failed with status %d", resp.StatusCode)
	}

	// The report was accepted; a body that cannot be read only loses the
	// policy it may carry.
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxReportResponseBytes))
	return body, nil
}

// GetConfig retrieves the agent configuration from the server and returns the
// raw response body.
func (c *Client) GetConfig() ([]byte, error) {
	url := c.baseURL + "/api/v1/access/agent/config"
	if c.acceptCommands {
		// The signature covers the query and not the header.
		url += "?commands=1"
	}

	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("creating config request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.authToken)
	req.Header.Set("X-Agent-ID", c.agentID)
	if c.acceptCommands {
		req.Header.Set(AcceptCommandsHeader, "1")
	}
	if err := sign(req, c.signer, nil); err != nil {
		return nil, err
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("sending config request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusForbidden {
		return nil, ErrAgentRevoked
	}
	if resp.StatusCode == http.StatusUnauthorized {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		switch {
		case strings.Contains(string(body), "device_signature_required"):
			return nil, ErrDeviceSignatureRequired
		case strings.Contains(string(body), "device_signature_"):
			return nil, ErrDeviceSignatureRefused
		}
		return nil, ErrAgentAuthInvalid
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("config request failed with status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading config response: %w", err)
	}

	return body, nil
}

// SendConsent posts the device's remote-support consent decision
// (POST /api/v1/access/agent/remote-support/sessions/:id/consent). decision is
// "grant" or "deny". The endpoint authenticates the device via X-Agent-ID +
// X-Auth-Token (the agent's own auth token), so the admin can never view or
// control until the device grants.
func (c *Client) SendConsent(sessionID, decision string) error {
	url := c.baseURL + "/api/v1/access/agent/remote-support/sessions/" + sessionID + "/consent"
	body := []byte(`{"decision":"` + decision + `"}`)
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("creating consent request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Agent-ID", c.agentID)
	req.Header.Set("X-Auth-Token", c.authToken)
	if err := sign(req, c.signer, body); err != nil {
		return err
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("sending consent request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("consent request failed with status %d", resp.StatusCode)
	}
	return nil
}

// DialServiceConn is not supported over the plain HTTPS transport, unless the
// Windows service can dial for us (NewTransport); remote support falls back to
// a public WebSocket dial when this returns an error.
func (c *Client) DialServiceConn(serviceName string) (net.Conn, error) {
	if c.dialOverlay != nil {
		return c.dialOverlay(serviceName)
	}
	return nil, fmt.Errorf("ziti service dial not supported on HTTPS transport")
}

// ClaimResult is the server's answer to a successful claim.
type ClaimResult struct {
	AgentID     string `json:"agent_id"`
	OwnerUserID string `json:"owner_user_id"`
	// Claimed is true when this call made the device the person's; false
	// when it already was.
	Claimed bool `json:"claimed"`
}

// ErrClaimOwnedByAnother is a claim refused because the device already
// belongs to someone else in the organization (409).
var ErrClaimOwnedByAnother = errors.New("this device belongs to another person")

// Claim makes this device the signed-in person's
// (POST /api/v1/access/agent/claim). It carries both credentials: the
// device's own (X-Agent-ID + X-Auth-Token) and the person's access token.
func (c *Client) Claim(accessToken string) (*ClaimResult, error) {
	req, err := http.NewRequest(http.MethodPost, c.baseURL+"/api/v1/access/agent/claim", nil)
	if err != nil {
		return nil, fmt.Errorf("creating claim request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("X-Agent-ID", c.agentID)
	req.Header.Set("X-Auth-Token", c.authToken)
	if err := sign(req, c.signer, nil); err != nil {
		return nil, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("sending claim request: %w", err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusConflict:
		return nil, ErrClaimOwnedByAnother
	case resp.StatusCode == http.StatusForbidden:
		return nil, fmt.Errorf("claim refused (403)")
	case resp.StatusCode < 200 || resp.StatusCode >= 300:
		return nil, fmt.Errorf("claim request failed with status %d", resp.StatusCode)
	}
	var out ClaimResult
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&out); err != nil {
		return nil, fmt.Errorf("parsing claim response: %w", err)
	}
	return &out, nil
}
