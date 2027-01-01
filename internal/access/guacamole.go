// Package access - Apache Guacamole integration for clientless remote access (SSH/RDP/VNC/Telnet)
package access

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	apperrors "github.com/openidx/openidx/internal/common/errors"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/config"
	"github.com/openidx/openidx/internal/common/database"
	"github.com/openidx/openidx/internal/common/logsafe"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/common/resilience"
	"github.com/openidx/openidx/internal/common/secretcrypt"
)

// ErrSharingUnsupported is returned by ShareActiveConnection when the Guacamole
// server does not support connection sharing (non-2xx or missing endpoint).
var ErrSharingUnsupported = errors.New("guacamole: connection sharing not supported by this server")

// GuacamoleClient communicates with the Apache Guacamole REST API to manage connections
type GuacamoleClient struct {
	baseURL string
	// publicBaseURL is the browser-facing base for connect URLs handed back to the
	// client (e.g. https://openidx.acme.example:8443/guacamole behind a reverse proxy).
	// baseURL stays the server-side/internal endpoint the access service dials for
	// the REST API. Falls back to baseURL when unset.
	publicBaseURL string
	username      string
	password      string
	authToken     string
	dataSource    string
	httpClient    *resilience.ResilientHTTPClient
	db            *database.PostgresDB
	logger        *zap.Logger
	// tokenCipher encrypts the per-user broker account password at rest
	// (guacamole_users.encrypted_password).
	tokenCipher *secretcrypt.Cipher

	activeSessions int

	// perUserIdentities enables the per-user broker identity path (PAM hardening):
	// broker sessions under a standing non-admin per-user Guacamole account instead
	// of handing the admin token to the browser. From cfg.GuacamolePerUserIdentities.
	perUserIdentities bool
	// component is the broker label ("guacamole" | "guacamole-ziti"), used as the
	// guacamole_users.broker discriminator so each broker keeps its own account set.
	component string
}

// GuacConnection represents a Guacamole connection
type GuacConnection struct {
	ID                    string            `json:"id"`
	Name                  string            `json:"name"`
	RouteID               string            `json:"route_id"`
	GuacamoleConnectionID string            `json:"guacamole_connection_id"`
	Protocol              string            `json:"protocol"`
	Hostname              string            `json:"hostname"`
	Port                  int               `json:"port"`
	Parameters            map[string]string `json:"parameters"`
	VaultSecretID         string            `json:"vault_secret_id,omitempty"`
	InjectUsername        string            `json:"inject_username,omitempty"`
	RequireApproval       bool              `json:"require_approval"`
	RecordSession         bool              `json:"record_session"`
	CreatedAt             time.Time         `json:"created_at"`
	UpdatedAt             time.Time         `json:"updated_at"`
}

// NewGuacamoleClient creates and authenticates the "direct" PAM session broker
// client (guacd dials targets directly) from the GUACAMOLE_* config.
func NewGuacamoleClient(cfg *config.Config, db *database.PostgresDB, logger *zap.Logger) (*GuacamoleClient, error) {
	return newGuacamoleClient(cfg, db, logger, "guacamole",
		cfg.GuacamoleURL, cfg.GuacamolePublicURL, cfg.GuacamoleAdminUser, cfg.GuacamoleAdminPassword)
}

// NewGuacamoleZitiClient creates and authenticates the dedicated OpenZiti PAM
// session broker client (guacd colocated with a ziti-tunnel) from the
// GUACAMOLE_ZITI_* config. Entries with reach_mode='ziti' are launched through
// this broker so guacd reaches the target over the overlay.
func NewGuacamoleZitiClient(cfg *config.Config, db *database.PostgresDB, logger *zap.Logger) (*GuacamoleClient, error) {
	return newGuacamoleClient(cfg, db, logger, "guacamole-ziti",
		cfg.GuacamoleZitiURL, cfg.GuacamoleZitiPublicURL, cfg.GuacamoleZitiAdminUser, cfg.GuacamoleZitiAdminPassword)
}

// guacHTTPTimeout bounds every Guacamole REST call (default 8s) so a slow/hung
// broker can't stall a user's PAM connect.
func guacHTTPTimeout(cfg *config.Config) time.Duration {
	if cfg != nil && cfg.GuacamoleHTTPTimeoutSeconds > 0 {
		return time.Duration(cfg.GuacamoleHTTPTimeoutSeconds) * time.Second
	}
	return 8 * time.Second
}

// guacBreaker returns a circuit breaker so a persistently failing broker fails
// fast (on 5xx/timeouts; 4xx pass through) instead of hanging every request.
func guacBreaker(component string, logger *zap.Logger) *resilience.CircuitBreaker {
	return resilience.NewCircuitBreaker(resilience.CircuitBreakerConfig{
		Name:         "guacamole-" + component,
		Threshold:    5,
		ResetTimeout: 15 * time.Second,
		Logger:       logger.With(zap.String("component", "guacamole-circuit-breaker")),
	})
}

// newGuacamoleClient is the shared constructor for a Guacamole broker client at
// an explicit URL/credential (so the direct and ziti brokers are independent
// endpoints with independent admin credentials).
func newGuacamoleClient(cfg *config.Config, db *database.PostgresDB, logger *zap.Logger, component, baseURL, publicBaseURL, adminUser, adminPassword string) (*GuacamoleClient, error) {
	if baseURL == "" {
		return nil, fmt.Errorf("%s URL is not configured", component)
	}
	if publicBaseURL == "" {
		publicBaseURL = baseURL
	}

	tokenCipher, err := secretcrypt.New(cfg.EncryptionKey)
	if err != nil {
		logger.Warn("Guacamole per-user broker passwords will NOT be encrypted at rest; set a 32-byte ENCRYPTION_KEY to enable", zap.Error(err))
		tokenCipher = secretcrypt.NewNoop()
	}

	gc := &GuacamoleClient{
		baseURL:           strings.TrimRight(baseURL, "/"),
		publicBaseURL:     strings.TrimRight(publicBaseURL, "/"),
		username:          adminUser,
		password:          adminPassword,
		httpClient:        resilience.NewResilientHTTPClient(&http.Client{Timeout: guacHTTPTimeout(cfg)}, guacBreaker(component, logger)),
		db:                db,
		logger:            logger.With(zap.String("component", component)),
		tokenCipher:       tokenCipher,
		perUserIdentities: cfg.GuacamolePerUserIdentities,
		component:         component,
	}

	// Authenticate to get a token
	if err := gc.authenticate(adminUser, adminPassword); err != nil {
		return nil, fmt.Errorf("failed to authenticate to %s: %w", component, err)
	}

	gc.logger.Info("Authenticated to Apache Guacamole", zap.String("url", gc.baseURL))
	return gc, nil
}

func (gc *GuacamoleClient) authenticate(username, password string) error {
	data := url.Values{
		"username": {username},
		"password": {password},
	}

	req, err := http.NewRequest(http.MethodPost, gc.baseURL+"/api/tokens", strings.NewReader(data.Encode()))
	if err != nil {
		return fmt.Errorf("guacamole auth request build: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := gc.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("guacamole auth request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("guacamole auth failed (HTTP %d): %s", resp.StatusCode, string(body))
	}

	var result struct {
		AuthToken  string `json:"authToken"`
		DataSource string `json:"dataSource"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return fmt.Errorf("failed to decode guacamole auth response: %w", err)
	}

	gc.authToken = result.AuthToken
	gc.dataSource = result.DataSource
	return nil
}

// withoutQuery removes the query string from the address in a request's error.
// Guacamole takes its session token there, and these errors are logged, stored
// with the feature and shown to the caller.
func withoutQuery(err error) error {
	var ue *url.Error
	if !errors.As(err, &ue) {
		return err
	}
	address, _, _ := strings.Cut(ue.URL, "?")
	return &url.Error{Op: ue.Op, URL: address, Err: ue.Err}
}

// apiRequest makes an authenticated request to the Guacamole API
func (gc *GuacamoleClient) apiRequest(method, path string, body interface{}) ([]byte, int, error) {
	var reqBody io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return nil, 0, err
		}
		reqBody = strings.NewReader(string(data))
	}

	apiURL := fmt.Sprintf("%s/api/session/data/%s%s?token=%s",
		gc.baseURL, gc.dataSource, path, gc.authToken)

	req, err := http.NewRequest(method, apiURL, reqBody)
	if err != nil {
		return nil, 0, withoutQuery(err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := gc.httpClient.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("guacamole API request failed: %w", withoutQuery(err))
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, resp.StatusCode, err
	}

	// Re-authenticate on 403 and retry once
	if resp.StatusCode == http.StatusForbidden {
		if err := gc.authenticate(gc.username, gc.password); err != nil {
			return respBody, resp.StatusCode, fmt.Errorf("re-authentication failed: %w", err)
		}

		apiURL = fmt.Sprintf("%s/api/session/data/%s%s?token=%s",
			gc.baseURL, gc.dataSource, path, gc.authToken)
		if body != nil {
			data, _ := json.Marshal(body)
			reqBody = strings.NewReader(string(data))
		}
		req, _ = http.NewRequest(method, apiURL, reqBody)
		req.Header.Set("Content-Type", "application/json")

		resp, err = gc.httpClient.Do(req)
		if err != nil {
			return nil, 0, withoutQuery(err)
		}
		defer resp.Body.Close()
		respBody, _ = io.ReadAll(resp.Body)
	}

	return respBody, resp.StatusCode, nil
}

// CreateConnection creates a new connection in Guacamole
func (gc *GuacamoleClient) CreateConnection(name, protocol, hostname string, port int, params map[string]string) (string, error) {
	if params == nil {
		params = make(map[string]string)
	}
	params["hostname"] = hostname
	params["port"] = fmt.Sprintf("%d", port)

	// Set protocol-specific defaults
	switch protocol {
	case "ssh":
		if _, ok := params["color-scheme"]; !ok {
			params["color-scheme"] = "green-black"
		}
		if _, ok := params["font-size"]; !ok {
			params["font-size"] = "14"
		}
	case "rdp":
		if _, ok := params["security"]; !ok {
			params["security"] = "nla"
		}
		// No ignore-cert default: guacd checks the target's certificate
		// unless told not to, and a PAM entry says how through its
		// rdp_cert_mode (applyPamSessionPolicy, migration 239).
	case "vnc":
		// VNC defaults are fine
	}

	body := map[string]interface{}{
		"name":       name,
		"protocol":   protocol,
		"parameters": params,
		"attributes": map[string]string{
			"max-connections":          "10",
			"max-connections-per-user": "3",
		},
	}

	respData, statusCode, err := gc.apiRequest("POST", "/connections", body)
	if err != nil {
		return "", fmt.Errorf("failed to create guacamole connection: %w", err)
	}
	if statusCode != http.StatusOK && statusCode != http.StatusCreated {
		return "", fmt.Errorf("unexpected status %d creating guacamole connection: %s", statusCode, string(respData))
	}

	var resp struct {
		Identifier string `json:"identifier"`
	}
	if err := json.Unmarshal(respData, &resp); err != nil {
		return "", fmt.Errorf("failed to parse guacamole connection response: %w", err)
	}

	gc.logger.Info("Created Guacamole connection",
		zap.String("name", name),
		zap.String("protocol", protocol),
		zap.String("identifier", resp.Identifier))

	return resp.Identifier, nil
}

// DeleteConnection removes a connection from Guacamole
func (gc *GuacamoleClient) DeleteConnection(connID string) error {
	_, statusCode, err := gc.apiRequest("DELETE", "/connections/"+connID, nil)
	if err != nil {
		return fmt.Errorf("failed to delete guacamole connection: %w", err)
	}
	if statusCode != http.StatusOK && statusCode != http.StatusNoContent && statusCode != http.StatusNotFound {
		return fmt.Errorf("unexpected status %d deleting guacamole connection", statusCode)
	}

	gc.logger.Info("Deleted Guacamole connection", zap.String("identifier", connID))
	return nil
}

// UpdateConnection updates an existing Guacamole connection
func (gc *GuacamoleClient) UpdateConnection(connID, name, protocol, hostname string, port int, params map[string]string) error {
	if params == nil {
		params = make(map[string]string)
	}
	params["hostname"] = hostname
	params["port"] = fmt.Sprintf("%d", port)

	body := map[string]interface{}{
		"identifier": connID,
		"name":       name,
		"protocol":   protocol,
		"parameters": params,
		// Guacamole's update handler dereferences the attributes map
		// unconditionally; omitting it makes newer builds NPE with HTTP 500
		// ("Cannot invoke Map.get because attributes is null"), which broke every
		// reconnect to an existing PAM connection. Send the same attributes the
		// create path sends so update is symmetric and never null.
		"attributes": map[string]string{
			"max-connections":          "10",
			"max-connections-per-user": "3",
		},
	}

	_, statusCode, err := gc.apiRequest("PUT", "/connections/"+connID, body)
	if err != nil {
		return fmt.Errorf("failed to update guacamole connection: %w", err)
	}
	if statusCode != http.StatusOK && statusCode != http.StatusNoContent {
		return fmt.Errorf("unexpected status %d updating guacamole connection", statusCode)
	}

	return nil
}

// GetConnectionURLForClient is GetConnectionURL but binds the session token to
// the end-user's client IP, so the broker (with RemoteIpValve enabled) records
// the real client — not the access service — as the session's remote host.
// Every session is still brokered as the shared admin account; only the
// recorded source address changes. Falls back to the shared-token URL when the
// client IP is unknown or a fresh token can't be minted.
func (gc *GuacamoleClient) GetConnectionURLForClient(connID, clientIP string) string {
	if clientIP != "" {
		if token, err := gc.mintSessionToken(clientIP); err == nil && token != "" {
			return fmt.Sprintf("%s/#/client/%s?token=%s", gc.publicBaseURL, gc.clientIdentifier(connID), token)
		} else if err != nil {
			gc.logger.Warn("GetConnectionURLForClient: token mint failed; using shared token",
				zap.Error(err))
		}
	}
	return gc.GetConnectionURL(connID)
}

// errGuacCredentialRefused is the broker refusing a name and password.
var errGuacCredentialRefused = errors.New("guacamole token mint: credential refused")

// mintSessionTokenAs authenticates to Guacamole as an arbitrary account (the
// per-user broker identity), tagging the request with the end-user's client IP
// via X-Forwarded-For so the broker's RemoteIpValve attributes the resulting
// session to the real client. Returns a fresh auth token scoped to that
// account's permissions (distinct from the long-lived shared gc.authToken).
// A blank clientIP omits the header (management calls, e.g. share-key minting).
func (gc *GuacamoleClient) mintSessionTokenAs(username, password, clientIP string) (string, error) {
	data := url.Values{"username": {username}, "password": {password}}
	req, err := http.NewRequest(http.MethodPost, gc.baseURL+"/api/tokens", strings.NewReader(data.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if clientIP != "" {
		req.Header.Set("X-Forwarded-For", clientIP)
	}

	resp, err := gc.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusUnauthorized {
		return "", fmt.Errorf("%w: HTTP %d", errGuacCredentialRefused, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("guacamole token mint: HTTP %d", resp.StatusCode)
	}
	var result struct {
		AuthToken string `json:"authToken"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil || result.AuthToken == "" {
		return "", fmt.Errorf("guacamole token mint: empty/invalid response")
	}
	return result.AuthToken, nil
}

// mintSessionToken mints a token as the broker admin (legacy shared path).
func (gc *GuacamoleClient) mintSessionToken(clientIP string) (string, error) {
	return gc.mintSessionTokenAs(gc.username, gc.password, clientIP)
}

// GetConnectionURLForUser mints a browser token as the per-user account and
// returns the connect URL. The token can reach only connections that account
// holds READ on — never the admin API. Returns "" on failure.
func (gc *GuacamoleClient) GetConnectionURLForUser(connID, guacUser, guacPassword, clientIP string) string {
	tok, err := gc.mintSessionTokenAs(guacUser, guacPassword, clientIP)
	if err != nil || tok == "" {
		gc.logger.Warn("GetConnectionURLForUser: per-user token mint failed",
			zap.String("guac_user", guacUser), zap.Error(err))
		return ""
	}
	return fmt.Sprintf("%s/#/client/%s?token=%s", gc.publicBaseURL, gc.clientIdentifier(connID), tok)
}

// GetConnectionURL returns the URL to open a Guacamole connection in the browser
func (gc *GuacamoleClient) GetConnectionURL(connID string) string {
	return fmt.Sprintf("%s/#/client/%s?token=%s", gc.publicBaseURL, gc.clientIdentifier(connID), gc.authToken)
}

// clientIdentifier is the form the Guacamole web client wants after #/client/:
// base64url(id NUL "c" NUL dataSource), unpadded.
//
// A bare id only appears to work. The client tries to base64-decode the
// segment and falls back to "this is a raw connection id" only when the decode
// throws; "1" does, "86" does not (it decodes to one junk byte with no type), and
// the tunnel is then refused with "Illegal identifier - unknown type". So every
// connection from id 10 up was unlaunchable and the first nine looked fine.
func (gc *GuacamoleClient) clientIdentifier(connID string) string {
	ds := gc.dataSource
	if ds == "" {
		ds = "postgresql"
	}
	return base64.RawURLEncoding.EncodeToString([]byte(connID + "\x00c\x00" + ds))
}

// ---- Database operations for tracking Guacamole connections ----

// SaveGuacConnection persists a Guacamole connection mapping to the database.
//
// org_id is taken from the request context rather than a parameter: this is
// only ever reached from provisionGuacamoleForRoute while an administrator is
// creating or updating a route in their own tenant, and a brokered connection
// with no tenant is the row v151 exists to make impossible. Since v151 the
// column is NOT NULL and the belt's WITH CHECK would reject a mismatch anyway;
// refusing here says why instead of surfacing a constraint violation.
func (gc *GuacamoleClient) SaveGuacConnection(ctx context.Context, routeID, connID, protocol, hostname string, port int, params map[string]string) error {
	org, err := orgctx.From(ctx)
	if err != nil {
		return fmt.Errorf("cannot save guacamole connection mapping without an organization: %w", err)
	}
	paramsJSON, _ := json.Marshal(params)

	tag, err := gc.db.Pool.Exec(ctx,
		`INSERT INTO guacamole_connections (route_id, org_id, guacamole_connection_id, protocol, hostname, port, parameters, created_at, updated_at)
		 VALUES ($1, $7, $2, $3, $4, $5, $6, NOW(), NOW())
		 ON CONFLICT (route_id) DO UPDATE SET
		   guacamole_connection_id=$2, protocol=$3, hostname=$4, port=$5, parameters=$6, updated_at=NOW()
		 WHERE guacamole_connections.org_id = $7`,
		routeID, connID, protocol, hostname, port, paramsJSON, org.ID)
	if err != nil {
		return fmt.Errorf("failed to save guacamole connection mapping: %w", err)
	}
	// DO UPDATE ... WHERE that matches nothing is not an error in Postgres, it
	// is a silent no-op: the route would keep pointing at whatever connection
	// it had before while the caller is told the provisioning succeeded. Only
	// a row belonging to another organization can land here.
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("guacamole connection for route %s belongs to another organization", routeID)
	}
	return nil
}

// DeleteGuacConnectionByRoute removes the Guacamole connection mapping for a route.
func (gc *GuacamoleClient) DeleteGuacConnectionByRoute(ctx context.Context, routeID string) error {
	org, err := orgctx.From(ctx)
	if err != nil {
		return fmt.Errorf("cannot deprovision a guacamole connection without an organization: %w", err)
	}

	var connID string
	err = gc.db.Pool.QueryRow(ctx,
		"SELECT guacamole_connection_id FROM guacamole_connections WHERE route_id=$1 AND org_id=$2", routeID, org.ID).
		Scan(&connID)
	if err != nil {
		return nil // no connection to delete
	}

	// Delete from Guacamole
	gc.DeleteConnection(connID)

	// Delete from database
	if _, err := gc.db.Pool.Exec(ctx,
		"DELETE FROM guacamole_connections WHERE route_id=$1 AND org_id=$2", routeID, org.ID); err != nil {
		return fmt.Errorf("failed to delete guacamole connection mapping: %w", err)
	}
	return nil
}

// ListGuacConnections returns the calling organization's tracked Guacamole
// connections. Before v151 this had no WHERE clause and the table had no belt,
// so it returned every tenant's hostnames, ports and connection parameters to
// any authenticated caller.
func (gc *GuacamoleClient) ListGuacConnections(ctx context.Context) ([]GuacConnection, error) {
	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, fmt.Errorf("organization context required to list guacamole connections: %w", err)
	}
	rows, err := gc.db.Pool.Query(ctx,
		`SELECT id, route_id, guacamole_connection_id, protocol, hostname, port, parameters, created_at, updated_at
		 FROM guacamole_connections WHERE org_id = $1 ORDER BY created_at DESC`, org.ID)
	if err != nil {
		return nil, fmt.Errorf("failed to query guacamole connections: %w", err)
	}
	defer rows.Close()

	var conns []GuacConnection
	for rows.Next() {
		var c GuacConnection
		var paramsJSON []byte
		err := rows.Scan(&c.ID, &c.RouteID, &c.GuacamoleConnectionID, &c.Protocol,
			&c.Hostname, &c.Port, &paramsJSON, &c.CreatedAt, &c.UpdatedAt)
		if err != nil {
			gc.logger.Warn("Failed to scan guacamole connection row", zap.Error(err))
			continue
		}
		if paramsJSON != nil {
			json.Unmarshal(paramsJSON, &c.Parameters)
		}
		if c.Parameters == nil {
			c.Parameters = make(map[string]string)
		}
		conns = append(conns, c)
	}

	if conns == nil {
		conns = []GuacConnection{}
	}
	return conns, nil
}

// ---- Pure helpers ----

// ---- HTTP Handlers ----

// handleListGuacamoleConnections lists all Guacamole connections
func (s *Service) handleListGuacamoleConnections(c *gin.Context) {
	if s.guacamoleClient == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Guacamole is not configured"})
		return
	}

	conns, err := s.guacamoleClient.ListGuacConnections(c.Request.Context())
	if err != nil {
		apperrors.HandleErrorWithLogger(c, apperrors.Internal("Failed to list guacamole connections", err), s.logger)
		return
	}

	c.JSON(http.StatusOK, gin.H{"connections": conns})
}

// handleGuacamoleConnect — POST /guacamole/connections/:routeId/connect.
//
// The route's brokered connection is a PAM entry (v213, guacamole_route_entry.go),
// and this launch is the entry launch: connect grant, single-use approval on
// the entry, overlay check, the shared launch core, a pam_entry_sessions row.
// What stays this handler's own is the route: it is looked up in the caller's
// organization and answers 404 otherwise, which is the whole tenant isolation
// of the path (v151); the moderation gate, which keys on the connection
// record; and the guacamole_sessions ledger row the Privileged Sessions page
// reads for recordings, transcripts and legal holds.
//
// The handler used to be a launch path of its own. It read the connection
// record, consumed a guacamole_session_requests approval, injected the vault
// secret and returned the URL, and asked nothing about the caller: any
// authenticated user of the organization who knew a route id got a session
// onto that route's host with that route's credential. Now the entry decides,
// and a route no administrator has granted refuses everyone but administrators.
func (s *Service) handleGuacamoleConnect(c *gin.Context) {
	routeID := c.Param("routeId")
	userID := c.GetString("user_id")
	ctx := c.Request.Context()
	org, orgErr := orgctx.From(ctx)
	if orgErr != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}

	rc, err := s.resolveRouteConnection(ctx, org.ID, routeID)
	if err != nil {
		if errors.Is(err, errRouteNotBrokered) {
			c.JSON(http.StatusNotFound, gin.H{"error": errRouteNotBrokered.Error()})
			return
		}
		s.logger.Error("handleGuacamoleConnect: route entry lookup failed",
			logsafe.String("route_id", routeID), zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to look up connection"})
		return
	}

	s.connectPamEntry(c, rc.EntryID, pamConnectHooks{
		// Moderation gate (PAM C3) — the session must not start until a
		// moderator has joined to watch it live (Teleport-style four-eyes).
		// Unlike the approval gate (decided before the session and consumed by
		// the entry path), moderation is a live-presence requirement: block the
		// connect until a moderator has claimed the pending moderation row for
		// this (connection, requester). Runs after the entry's own gates so a
		// caller the entry refuses is never told to go find a moderator.
		BeforeLaunch: func(c *gin.Context, _ *pamLaunchEntry) bool {
			if !rc.RequireModerator {
				return true
			}
			ok, err := s.checkModerationActive(ctx, org.ID, rc.ID, userID)
			if err != nil {
				s.logger.Error("handleGuacamoleConnect: checkModerationActive failed",
					zap.String("connection_id", rc.ID), zap.Error(err))
				c.JSON(http.StatusForbidden, gin.H{"error": "session requires an active moderator"})
				return false
			}
			if !ok {
				// No moderator has joined yet. Signal the client to request
				// moderation (POST .../moderation) and poll until active.
				c.Header("X-Moderation-Required", "true")
				c.JSON(http.StatusPreconditionRequired, gin.H{
					"error":               "session requires a moderator to join before it can start",
					"moderation_required": true,
				})
				return false
			}
			return true
		},
		// The route's own ledger, kept beside the entry's: the Privileged
		// Sessions page, the kill switch and the retention sweep read
		// guacamole_sessions for this route's recordings, transcripts, legal
		// holds and termination, and a recorded launch that left no row there
		// would be a recording nothing could find or purge.
		AfterLaunch: func(c *gin.Context, entry *pamLaunchEntry, res *pamSessionResult) {
			if !entry.RecordSession {
				return
			}
			if _, err := s.recordGuacSession(ctx, org.ID, rc.ID, userID, res.RecordingPath); err != nil {
				s.logger.Warn("handleGuacamoleConnect: recordGuacSession failed (best-effort)",
					zap.String("connection_id", rc.ID), zap.Error(err))
			}
		},
		Response: gin.H{"route_id": routeID},
	})
}

// handleSetGuacCredential sets the credential/approval/recording config on an existing guacamole_connections row.
// PUT /guacamole/connections/:routeId/credential (admin-only)
func (s *Service) handleSetGuacCredential(c *gin.Context) {
	routeID := c.Param("routeId")

	var req struct {
		VaultSecretID   string `json:"vault_secret_id"`
		InjectUsername  string `json:"inject_username"`
		RequireApproval bool   `json:"require_approval"`
		RecordSession   bool   `json:"record_session"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	ctx := c.Request.Context()

	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}

	// Verify the connection belongs to this org. The proxy_routes join predates
	// v151, when guacamole_connections had no tenant of its own; it is kept
	// because the route's org_id is the authority the connection's was
	// backfilled from, so agreeing with it is the stronger check.
	var exists bool
	err = s.db.Pool.QueryRow(ctx,
		`SELECT EXISTS(SELECT 1 FROM guacamole_connections gc
		              JOIN proxy_routes pr ON pr.id = gc.route_id
		              WHERE gc.route_id = $1 AND gc.org_id = $2 AND pr.org_id = $2)`,
		routeID, org.ID).Scan(&exists)
	if err != nil {
		s.logger.Error("handleSetGuacCredential: route lookup failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to look up connection"})
		return
	}
	if !exists {
		c.JSON(http.StatusNotFound, gin.H{"error": "guacamole connection not found for this route"})
		return
	}

	// Validate the vault secret exists in this org (RLS-scoped — request context already carries org_id).
	if req.VaultSecretID != "" {
		var secretExists bool
		err = s.db.Pool.QueryRow(ctx,
			`SELECT EXISTS(SELECT 1 FROM vault_secrets WHERE id = $1 AND org_id = $2)`,
			req.VaultSecretID, org.ID).Scan(&secretExists)
		if err != nil {
			s.logger.Error("handleSetGuacCredential: vault secret lookup failed", zap.Error(err))
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to validate vault secret"})
			return
		}
		if !secretExists {
			c.JSON(http.StatusBadRequest, gin.H{"error": "vault secret not found"})
			return
		}
	}

	_, err = s.db.Pool.Exec(ctx,
		`UPDATE guacamole_connections
		    SET vault_secret_id  = NULLIF($1, '')::uuid,
		        inject_username  = $2,
		        require_approval = $3,
		        record_session   = $4,
		        updated_at       = NOW()
		  WHERE route_id = $5 AND org_id = $6`,
		req.VaultSecretID, req.InjectUsername, req.RequireApproval, req.RecordSession, routeID, org.ID)
	if err != nil {
		s.logger.Error("handleSetGuacCredential: update failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to update connection credential"})
		return
	}

	// The entry is what the launch enforces, so the saved settings go to it
	// now rather than at the next launch, and a failure is the administrator's
	// to see: a credential the route shows and the entry does not carry would
	// be the display/enforcement split this file exists to close.
	if _, err := s.syncRouteEntry(ctx, org.ID, routeID); err != nil {
		s.logger.Error("handleSetGuacCredential: entry sync failed",
			logsafe.String("route_id", routeID), zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to update the route's PAM entry"})
		return
	}

	userID, _ := c.Get("user_id")
	s.logAuditEvent(c, "guacamole_credential_set", routeID, "guacamole_connection", map[string]interface{}{
		"route_id":         routeID,
		"inject_username":  req.InjectUsername,
		"require_approval": req.RequireApproval,
		"record_session":   req.RecordSession,
		"has_secret":       req.VaultSecretID != "",
		"user_id":          userID,
	})

	c.JSON(http.StatusOK, gin.H{"message": "connection credential updated"})
}

// provisionGuacamoleForRoute creates a Guacamole connection when a remote-access route is created/updated
func (s *Service) provisionGuacamoleForRoute(ctx context.Context, route *ProxyRoute) error {
	if s.guacamoleClient == nil {
		return nil
	}

	// Only provision for remote access route types
	if route.RouteType != "ssh" && route.RouteType != "rdp" && route.RouteType != "vnc" && route.RouteType != "telnet" {
		return nil
	}

	if route.RemoteHost == "" || route.RemotePort == 0 {
		return fmt.Errorf("remote_host and remote_port are required for %s routes", route.RouteType)
	}

	connName := fmt.Sprintf("openidx-%s-%s", route.RouteType, route.Name)
	params := map[string]string{}

	// The gateway connects to what it is given, so it is given a judged address.
	dialHost, err := emitAddress(ctx, route.RemoteHost, "")
	if err != nil {
		return fmt.Errorf("target refused: %w", err)
	}
	connID, err := s.guacamoleClient.CreateConnection(connName, route.RouteType, dialHost, route.RemotePort, params)
	if err != nil {
		return fmt.Errorf("failed to create guacamole connection: %w", err)
	}

	// Save mapping
	if err := s.guacamoleClient.SaveGuacConnection(ctx, route.ID, connID, route.RouteType, route.RemoteHost, route.RemotePort, params); err != nil {
		return fmt.Errorf("failed to save guacamole connection mapping: %w", err)
	}

	// The entry that gates the route's launch (guacamole_route_entry.go): made
	// here, on the first provisioning, and refreshed on every later one so
	// the target it brokers to is the route's current one.
	if org, oerr := orgctx.From(ctx); oerr == nil {
		if _, err := s.syncRouteEntry(ctx, org.ID, route.ID); err != nil {
			return fmt.Errorf("guacamole connection %s was created but the route's PAM entry could not be "+
				"written; it will be provisioned again on the next attempt: %w", connID, err)
		}
	}

	// Update route with connection ID.
	//
	// The connection exists in Guacamole by now. This column is what the route
	// brokers to, and what stops the next provision creating another one, so a
	// lost write leaves a live connection nothing brokers to and a route that
	// provisions a fresh duplicate every time it is touched.
	if org, oerr := orgctx.From(ctx); oerr == nil {
		if _, err := s.db.Pool.Exec(ctx,
			"UPDATE proxy_routes SET guacamole_connection_id=$1, updated_at=NOW() WHERE id=$2 AND org_id=$3",
			connID, route.ID, org.ID); err != nil {
			return fmt.Errorf("guacamole connection %s was created but the route could not be pointed "+
				"at it; it will be provisioned again on the next attempt: %w", connID, err)
		}
	}

	s.logger.Info("Provisioned Guacamole connection for route",
		zap.String("route_id", route.ID),
		zap.String("connection_id", connID),
		zap.String("protocol", route.RouteType))

	return nil
}

// deprovisionGuacamoleForRoute removes the Guacamole connection when a route is deleted
func (s *Service) deprovisionGuacamoleForRoute(ctx context.Context, routeID string) {
	if s.guacamoleClient == nil {
		return
	}

	if err := s.guacamoleClient.DeleteGuacConnectionByRoute(ctx, routeID); err != nil {
		s.logger.Warn("Failed to deprovision guacamole connection",
			zap.String("route_id", routeID), zap.Error(err))
	}
}

// GetActiveSessionCount returns the number of active sessions
func (gc *GuacamoleClient) GetActiveSessionCount() int {
	return gc.activeSessions
}

// ---- Health Check Methods ----

// CheckHealth verifies Guacamole server connectivity
func (gc *GuacamoleClient) CheckHealth(ctx context.Context) (bool, error) {
	resp, err := gc.httpClient.Get(gc.baseURL + "/api")
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()

	return resp.StatusCode < 500, nil
}

// IsAuthenticated returns whether the client has a valid auth token
func (gc *GuacamoleClient) IsAuthenticated() bool {
	return gc.authToken != ""
}

// ListConnections returns all connections from Guacamole API
func (gc *GuacamoleClient) ListConnections(ctx context.Context) ([]GuacConnection, error) {
	respData, statusCode, err := gc.apiRequest("GET", "/connections", nil)
	if err != nil {
		return nil, err
	}
	if statusCode != http.StatusOK {
		return nil, fmt.Errorf("failed to list connections: HTTP %d", statusCode)
	}

	var connectionsMap map[string]struct {
		Identifier string `json:"identifier"`
		Name       string `json:"name"`
		Protocol   string `json:"protocol"`
	}
	if err := json.Unmarshal(respData, &connectionsMap); err != nil {
		return nil, err
	}

	var connections []GuacConnection
	for _, c := range connectionsMap {
		connections = append(connections, GuacConnection{
			ID:       c.Identifier,
			Name:     c.Name,
			Protocol: c.Protocol,
		})
	}

	return connections, nil
}

// GetConnection returns a specific connection from Guacamole
func (gc *GuacamoleClient) GetConnection(ctx context.Context, connID string) (*GuacConnection, error) {
	respData, statusCode, err := gc.apiRequest("GET", "/connections/"+connID, nil)
	if err != nil {
		return nil, err
	}
	if statusCode != http.StatusOK {
		return nil, fmt.Errorf("connection not found: HTTP %d", statusCode)
	}

	var conn struct {
		Identifier string            `json:"identifier"`
		Name       string            `json:"name"`
		Protocol   string            `json:"protocol"`
		Parameters map[string]string `json:"parameters"`
	}
	if err := json.Unmarshal(respData, &conn); err != nil {
		return nil, err
	}

	return &GuacConnection{
		ID:         conn.Identifier,
		Name:       conn.Name,
		Protocol:   conn.Protocol,
		Parameters: conn.Parameters,
	}, nil
}

// ValidateConnection checks if a connection is valid and can be used
func (gc *GuacamoleClient) ValidateConnection(ctx context.Context, connID string) (bool, error) {
	_, err := gc.GetConnection(ctx, connID)
	if err != nil {
		return false, err
	}
	return true, nil
}

// CreateConnection (context version) creates a new connection with context
func (gc *GuacamoleClient) CreateConnectionCtx(ctx context.Context, name, protocol string, params map[string]string) (string, error) {
	hostname := params["hostname"]
	portStr := params["port"]
	port := 22
	fmt.Sscanf(portStr, "%d", &port)

	return gc.CreateConnection(name, protocol, hostname, port, params)
}

// DeleteConnection (context version) deletes a connection with context
func (gc *GuacamoleClient) DeleteConnectionCtx(ctx context.Context, connID string) error {
	return gc.DeleteConnection(connID)
}

// GuacamoleSession represents a Guacamole session history entry
type GuacamoleSession struct {
	ConnectionID    string     `json:"connection_id"`
	ConnectionName  string     `json:"connection_name"`
	Protocol        string     `json:"protocol"`
	Username        string     `json:"username"`
	RemoteIP        string     `json:"remote_ip"`
	StartTime       time.Time  `json:"start_time"`
	EndTime         *time.Time `json:"end_time,omitempty"`
	DurationSeconds int        `json:"duration_seconds,omitempty"`
}

// GuacActiveSession represents an active Guacamole connection from the
// activeConnections REST endpoint. The map key (active-connection UUID) is
// promoted into the Identifier field.
type GuacActiveSession struct {
	Identifier           string `json:"identifier"`
	ConnectionIdentifier string `json:"connectionIdentifier"`
	Username             string `json:"username"`
	RemoteHost           string `json:"remoteHost"`
	StartDate            int64  `json:"startDate"`
	// OpenIDXUser is the real end user who launched the session, resolved from
	// OpenIDX's own ledger. Guacamole only knows the shared broker account, so
	// Username above is always that account; this surfaces the actual user.
	OpenIDXUser string `json:"openidx_user,omitempty"`
	// Broker is the Guacamole broker the session runs on: "direct", or "ziti"
	// for the OpenZiti overlay broker, which every external user's session and
	// every session under PAM_REQUIRE_ZTNA=enforce uses.
	Broker string `json:"broker,omitempty"`
}

// realClientIP returns the end-user's client address as seen through OpenIDX's
// own reverse proxies: the left-most X-Forwarded-For entry (the original
// client), then X-Real-IP, then gin's ClientIP().
func realClientIP(c *gin.Context) string {
	if xff := c.GetHeader("X-Forwarded-For"); xff != "" {
		if i := strings.IndexByte(xff, ','); i > 0 {
			return strings.TrimSpace(xff[:i])
		}
		return strings.TrimSpace(xff)
	}
	if xr := strings.TrimSpace(c.GetHeader("X-Real-IP")); xr != "" {
		return xr
	}
	return c.ClientIP()
}

// ListActiveSessions returns all currently active Guacamole connections.
// GET /api/session/data/<dataSource>/activeConnections
// The response is a JSON object keyed by active-connection UUID; we flatten
// it into a slice and set Identifier = key.
func (gc *GuacamoleClient) ListActiveSessions(ctx context.Context) ([]GuacActiveSession, error) {
	respData, statusCode, err := gc.apiRequest("GET", "/activeConnections", nil)
	if err != nil {
		return nil, fmt.Errorf("guacamole ListActiveSessions request failed: %w", err)
	}
	if statusCode != http.StatusOK {
		return nil, fmt.Errorf("guacamole ListActiveSessions: unexpected HTTP %d", statusCode)
	}

	var raw map[string]struct {
		ConnectionIdentifier string `json:"connectionIdentifier"`
		Username             string `json:"username"`
		RemoteHost           string `json:"remoteHost"`
		StartDate            int64  `json:"startDate"`
	}
	if err := json.Unmarshal(respData, &raw); err != nil {
		return nil, fmt.Errorf("guacamole ListActiveSessions: failed to parse response: %w", err)
	}

	sessions := make([]GuacActiveSession, 0, len(raw))
	for id, entry := range raw {
		sessions = append(sessions, GuacActiveSession{
			Identifier:           id,
			ConnectionIdentifier: entry.ConnectionIdentifier,
			Username:             entry.Username,
			RemoteHost:           entry.RemoteHost,
			StartDate:            entry.StartDate,
		})
	}
	return sessions, nil
}

// TerminateSession force-terminates an active Guacamole connection by its
// active-connection UUID using the JSON Patch remove operation:
// PATCH /api/session/data/<dataSource>/activeConnections
// Body: [{"op":"remove","path":"/<activeConnID>"}]
func (gc *GuacamoleClient) TerminateSession(ctx context.Context, activeConnID string) error {
	body := []map[string]string{
		{"op": "remove", "path": "/" + activeConnID},
	}
	_, statusCode, err := gc.apiRequest("PATCH", "/activeConnections", body)
	if err != nil {
		return fmt.Errorf("guacamole TerminateSession request failed: %w", err)
	}
	if statusCode < 200 || statusCode >= 300 {
		return fmt.Errorf("guacamole TerminateSession: unexpected HTTP %d", statusCode)
	}
	gc.logger.Info("Terminated Guacamole active session",
		zap.String("active_conn_id", activeConnID))
	return nil
}

// ShareActiveConnection mints a read-only sharing link for an active Guacamole
// connection. It follows the Guacamole 1.x sharing-profile approach:
//
//  1. Resolve the active connection's underlying connectionIdentifier from the
//     activeConnID (active-connection UUID) by calling ListActiveSessions.
//  2. POST a read-only sharing profile to /sharingProfiles bound to that
//     connectionIdentifier. If the endpoint returns 404 (feature absent on this
//     Guacamole build/version) or any non-2xx, ErrSharingUnsupported is returned
//     so callers can downgrade gracefully.
//  3. Construct the client share URL using Guacamole's standard client-id
//     encoding for a sharing profile:
//     base64(<sharingProfileIdentifier> + "\x00" + "s" + "\x00" + <dataSource>)
//     giving /#/client/<clientID>?token=<authToken>.
//
// ShareActiveConnection mints a read-only monitor link for a live privileged
// session. Read-only monitoring in Guacamole works via a sharing profile
// (read-only=true) + a one-time share KEY obtained from the active connection's
// sharingCredentials endpoint. That endpoint is restricted to the user who owns
// the active session — and OpenIDX brokers every PAM session as this same admin
// user, so it legitimately owns the tunnel and may mint the key. The returned
// URL (…/#/?key=<key>) authenticates the viewer into the shared, read-only view;
// the key is valid only while the underlying session is active.
//
// Returns ErrSharingUnsupported when the Guacamole server lacks sharing profiles
// (< 1.3 / feature disabled).
func (gc *GuacamoleClient) ShareActiveConnection(ctx context.Context, activeConnID string) (string, error) {
	// Step 1 — resolve the underlying connection for this active session.
	sessions, err := gc.ListActiveSessions(ctx)
	if err != nil {
		return "", fmt.Errorf("guacamole ShareActiveConnection: list active sessions: %w", err)
	}
	var connIdentifier string
	for _, s := range sessions {
		if s.Identifier == activeConnID {
			connIdentifier = s.ConnectionIdentifier
			break
		}
	}
	if connIdentifier == "" {
		return "", fmt.Errorf("guacamole ShareActiveConnection: active connection %q not found (session may have ended)", activeConnID)
	}

	// Step 2 — get-or-create a read-only sharing profile for the connection.
	profileID, err := gc.getOrCreateReadOnlyShareProfile(ctx, connIdentifier)
	if err != nil {
		return "", err
	}

	// Step 3 — mint a one-time read-only share key for the active session.
	key, err := gc.mintShareKey(ctx, activeConnID, profileID)
	if err != nil {
		return "", err
	}

	// Step 4 — the viewer opens the app with ?key=<key>; Guacamole authenticates
	// via the sharing key and auto-connects to the read-only shared view.
	monitorURL := fmt.Sprintf("%s/#/?key=%s", gc.publicBaseURL, url.QueryEscape(key))

	gc.logger.Info("Guacamole read-only monitor link created",
		zap.String("active_conn_id", activeConnID),
		zap.String("connection_identifier", connIdentifier),
		zap.String("sharing_profile_id", profileID))

	return monitorURL, nil
}

// ShareActiveConnectionForOwner is ShareActiveConnection for the per-user path:
// the sharingCredentials endpoint is restricted to the session OWNER, so under
// per-user identities the admin token would 403. It creates the read-only profile
// as admin, then mints the share key using a token minted AS the owner account.
func (gc *GuacamoleClient) ShareActiveConnectionForOwner(ctx context.Context, activeConnID, ownerGuacUser, ownerPw string) (string, error) {
	sessions, err := gc.ListActiveSessions(ctx)
	if err != nil {
		return "", fmt.Errorf("guacamole ShareActiveConnectionForOwner: list active sessions: %w", err)
	}
	var connIdentifier string
	for _, s := range sessions {
		if s.Identifier == activeConnID {
			connIdentifier = s.ConnectionIdentifier
			break
		}
	}
	if connIdentifier == "" {
		return "", fmt.Errorf("guacamole ShareActiveConnectionForOwner: active connection %q not found (session may have ended)", activeConnID)
	}

	profileID, err := gc.getOrCreateReadOnlyShareProfile(ctx, connIdentifier) // admin token
	if err != nil {
		return "", err
	}
	ownerToken, err := gc.mintSessionTokenAs(ownerGuacUser, ownerPw, "")
	if err != nil {
		return "", fmt.Errorf("guacamole ShareActiveConnectionForOwner: owner token mint: %w", err)
	}
	key, err := gc.mintShareKeyAsOwner(ctx, ownerToken, activeConnID, profileID)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%s/#/?key=%s", gc.publicBaseURL, url.QueryEscape(key)), nil
}

// mintShareKeyAsOwner mints the one-time read-only share key using the session
// owner's token (sharingCredentials is owner-restricted).
func (gc *GuacamoleClient) mintShareKeyAsOwner(ctx context.Context, ownerToken, activeConnID, profileID string) (string, error) {
	apiURL := fmt.Sprintf("%s/api/session/data/%s/activeConnections/%s/sharingCredentials/%s?token=%s",
		gc.baseURL, gc.dataSource, url.PathEscape(activeConnID), url.PathEscape(profileID), url.QueryEscape(ownerToken))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return "", withoutQuery(err)
	}
	resp, err := gc.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("guacamole mintShareKeyAsOwner: request failed: %w", withoutQuery(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("guacamole mintShareKeyAsOwner: HTTP %d", resp.StatusCode)
	}
	var creds struct {
		Values struct {
			Key string `json:"key"`
		} `json:"values"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&creds); err != nil || creds.Values.Key == "" {
		return "", fmt.Errorf("guacamole mintShareKeyAsOwner: no share key returned")
	}
	return creds.Values.Key, nil
}

// getOrCreateReadOnlyShareProfile returns the identifier of a read-only sharing
// profile for the given connection, creating one if absent. The name is
// per-connection (profile names are global in Guacamole), and re-creating an
// existing profile returns 400 "already exists" — which must be reused, not
// treated as a failure. Returns ErrSharingUnsupported when the sharingProfiles
// endpoint is absent (Guacamole < 1.3).
func (gc *GuacamoleClient) getOrCreateReadOnlyShareProfile(ctx context.Context, connIdentifier string) (string, error) {
	profileName := "openidx-readonly-share-" + connIdentifier

	if id, err := gc.findSharingProfile(ctx, profileName, connIdentifier); err != nil {
		return "", err
	} else if id != "" {
		return id, nil
	}

	body := map[string]interface{}{
		"name":                        profileName,
		"primaryConnectionIdentifier": connIdentifier,
		"parameters":                  map[string]string{"read-only": "true"},
		// Same NPE guard as connections/users: Guacamole dereferences the
		// attributes map on create, so omitting it 500s on strict builds.
		"attributes": map[string]string{},
	}
	respData, statusCode, err := gc.apiRequest("POST", "/sharingProfiles", body)
	if err != nil {
		return "", fmt.Errorf("guacamole getOrCreateReadOnlyShareProfile: create failed: %w", err)
	}
	if statusCode == http.StatusNotFound {
		return "", ErrSharingUnsupported
	}
	if statusCode < 200 || statusCode >= 300 {
		// Likely a create race — fall back to lookup.
		if id, lerr := gc.findSharingProfile(ctx, profileName, connIdentifier); lerr == nil && id != "" {
			return id, nil
		}
		return "", ErrSharingUnsupported
	}
	var created struct {
		Identifier string `json:"identifier"`
	}
	if err := json.Unmarshal(respData, &created); err != nil || created.Identifier == "" {
		return "", ErrSharingUnsupported
	}
	return created.Identifier, nil
}

// findSharingProfile returns the identifier of an existing sharing profile named
// name whose primary connection is primaryConnID, or "" if none. Returns
// ErrSharingUnsupported when the endpoint is absent (404).
func (gc *GuacamoleClient) findSharingProfile(ctx context.Context, name, primaryConnID string) (string, error) {
	respData, statusCode, err := gc.apiRequest("GET", "/sharingProfiles", nil)
	if err != nil {
		return "", fmt.Errorf("guacamole findSharingProfile: list failed: %w", err)
	}
	if statusCode == http.StatusNotFound {
		return "", ErrSharingUnsupported
	}
	if statusCode < 200 || statusCode >= 300 {
		return "", nil // can't list — caller will attempt create
	}
	var profiles map[string]struct {
		Identifier                  string `json:"identifier"`
		Name                        string `json:"name"`
		PrimaryConnectionIdentifier string `json:"primaryConnectionIdentifier"`
	}
	if err := json.Unmarshal(respData, &profiles); err != nil {
		return "", nil
	}
	for _, p := range profiles {
		if p.Name == name && p.PrimaryConnectionIdentifier == primaryConnID {
			return p.Identifier, nil
		}
	}
	return "", nil
}

// mintShareKey requests a one-time read-only share key for an active connection
// via GET /activeConnections/{id}/sharingCredentials/{profileID}. The key is
// valid only while the underlying session stays active.
func (gc *GuacamoleClient) mintShareKey(ctx context.Context, activeConnID, profileID string) (string, error) {
	path := fmt.Sprintf("/activeConnections/%s/sharingCredentials/%s",
		url.PathEscape(activeConnID), url.PathEscape(profileID))
	respData, statusCode, err := gc.apiRequest("GET", path, nil)
	if err != nil {
		return "", fmt.Errorf("guacamole mintShareKey: request failed: %w", err)
	}
	if statusCode < 200 || statusCode >= 300 {
		return "", fmt.Errorf("guacamole mintShareKey: HTTP %d", statusCode)
	}
	var creds struct {
		Values struct {
			Key string `json:"key"`
		} `json:"values"`
	}
	if err := json.Unmarshal(respData, &creds); err != nil {
		return "", fmt.Errorf("guacamole mintShareKey: decode: %w", err)
	}
	if creds.Values.Key == "" {
		return "", fmt.Errorf("guacamole mintShareKey: no share key returned")
	}
	return creds.Values.Key, nil
}

// GetSessionHistory retrieves session history from Guacamole
func (gc *GuacamoleClient) GetSessionHistory(ctx context.Context, since *time.Time) ([]GuacamoleSession, error) {
	// Guacamole history API endpoint
	respData, statusCode, err := gc.apiRequest("GET", "/history/connections", nil)
	if err != nil {
		return nil, err
	}
	if statusCode != http.StatusOK {
		return nil, fmt.Errorf("failed to get session history: HTTP %d", statusCode)
	}

	var historyEntries []struct {
		ConnectionIdentifier string `json:"connectionIdentifier"`
		ConnectionName       string `json:"connectionName"`
		Protocol             string `json:"protocol"`
		Username             string `json:"username"`
		RemoteHost           string `json:"remoteHost"`
		StartDate            int64  `json:"startDate"`
		EndDate              int64  `json:"endDate"`
	}

	if err := json.Unmarshal(respData, &historyEntries); err != nil {
		// If parsing fails, return empty slice
		return []GuacamoleSession{}, nil
	}

	var sessions []GuacamoleSession
	for _, entry := range historyEntries {
		startTime := time.Unix(entry.StartDate/1000, 0)

		// Filter by since if provided
		if since != nil && startTime.Before(*since) {
			continue
		}

		session := GuacamoleSession{
			ConnectionID:   entry.ConnectionIdentifier,
			ConnectionName: entry.ConnectionName,
			Protocol:       entry.Protocol,
			Username:       entry.Username,
			RemoteIP:       entry.RemoteHost,
			StartTime:      startTime,
		}

		if entry.EndDate > 0 {
			endTime := time.Unix(entry.EndDate/1000, 0)
			session.EndTime = &endTime
			session.DurationSeconds = int(endTime.Sub(startTime).Seconds())
		}

		sessions = append(sessions, session)
	}

	return sessions, nil
}
