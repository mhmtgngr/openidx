// Package oauth provides OAuth 2.0 and OpenID Connect provider functionality
package oauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

var (
	// ErrInvalidRequest is returned when the authorization request is malformed
	ErrInvalidRequest = errors.New("invalid_request")
	// ErrUnauthorizedClient is returned when the client is not authorized
	ErrUnauthorizedClient = errors.New("unauthorized_client")
	// ErrAccessDenied is returned when access is denied
	ErrAccessDenied = errors.New("access_denied")
	// ErrUnsupportedResponseType is returned when response_type is not supported
	ErrUnsupportedResponseType = errors.New("unsupported_response_type")
	// ErrInvalidScope is returned when scope is invalid
	ErrInvalidScope = errors.New("invalid_scope")
	// ErrServerError is returned for server errors
	ErrServerError = errors.New("server_error")
	// ErrInvalidPKCE is returned when PKCE validation fails
	ErrInvalidPKCE = errors.New("invalid_pkce")
)

// AuthorizeRequest represents an OAuth 2.0 authorization request with PKCE support
type AuthorizeRequest struct {
	ClientID            string
	RedirectURI         string
	ResponseType        string
	Scope               string
	State               string
	Nonce               string
	CodeChallenge       string
	CodeChallengeMethod string
	// ACRValues is the request's acr_values, the known classes only (acr.go).
	ACRValues string
}

// AuthorizeHandler handles OAuth 2.0 authorization code flow with PKCE
type AuthorizeHandler struct {
	service *Service
	logger  *zap.Logger
}

// NewAuthorizeHandler creates a new authorization handler
func NewAuthorizeHandler(service *Service, logger *zap.Logger) *AuthorizeHandler {
	return &AuthorizeHandler{
		service: service,
		logger:  logger.With(zap.String("handler", "authorize")),
	}
}

// HandleAuthorizeRequest handles the OAuth 2.0 authorization endpoint
// Implements RFC 6749 (Authorization Code Flow) and RFC 7636 (PKCE)
func (h *AuthorizeHandler) HandleAuthorizeRequest(c *gin.Context) {
	ctx := c.Request.Context()

	// Parse authorization request
	// Until the redirect_uri is known to be the client's, a refusal is
	// answered here and never sent to it (RFC 6749 section 4.1.2.1): passing a
	// nil request to handleError is what keeps the answer on this response.
	req, err := h.parseAuthorizeRequest(c)
	if err != nil {
		h.handleError(c, nil, ErrInvalidRequest, err.Error())
		return
	}

	// Validate the client and redirect URI
	client, err := h.service.GetClient(ctx, req.ClientID)
	if err != nil {
		h.logger.Warn("Failed to get client", zap.String("client_id", req.ClientID), zap.Error(err))
		h.handleError(c, nil, ErrUnauthorizedClient, "Invalid client")
		return
	}

	// Validate redirect URI
	if !h.validateRedirectURI(client, req.RedirectURI) {
		h.logger.Warn("Invalid redirect URI",
			zap.String("client_id", req.ClientID),
			zap.String("redirect_uri", req.RedirectURI))
		h.handleError(c, nil, ErrInvalidRequest, "Invalid redirect_uri")
		return
	}
	// Every answer below, an error included, is sent to the address.
	if !h.service.accessProxyAddressAnswers(c, req.ClientID, req.RedirectURI) {
		return
	}

	// A request object is refused here as on /oauth/authorize, and at the same
	// point: after the redirect_uri is known to be the client's, before any
	// parameter the object might have carried is judged (requestObjectRefusal).
	if code, desc, refused := requestObjectRefusal(authorizeParams{values: c.Request.URL.Query()}); refused {
		h.handleError(c, req, errors.New(code), desc)
		return
	}

	// Validate response type
	if !h.validateResponseType(client, req.ResponseType) {
		h.handleError(c, req, ErrUnsupportedResponseType, "response_type not supported")
		return
	}

	// Validate scope
	if !h.validateScope(client, req.Scope) {
		h.handleError(c, req, ErrInvalidScope, "Invalid scope")
		return
	}

	// Validate PKCE parameters
	if err := h.validatePKCEParameters(client, req); err != nil {
		h.logger.Warn("PKCE validation failed",
			zap.String("client_id", req.ClientID),
			zap.Error(err))
		h.handleError(c, req, ErrInvalidPKCE, err.Error())
		return
	}

	// prompt / max_age (OIDC Core §3.1.2.1), parsed after redirect_uri is known
	// to be the client's so a malformed value is reported to the client.
	prompt, perr := parsePrompt(c.Query("prompt"))
	if perr != nil {
		h.handleError(c, req, ErrInvalidRequest, perr.Error())
		return
	}
	maxAge, maxAgeSet, merr := parseMaxAge(c.Query("max_age"))
	if merr != nil {
		h.handleError(c, req, ErrInvalidRequest, merr.Error())
		return
	}

	// Single sign-on. This comment used to read "would be from session
	// cookie / for now, redirect to login", and that is what this endpoint
	// did for every request: the mobile authenticator's browser-login
	// fallback (docs/mobile-authenticator-developer-guide.md §3.2) is what
	// reaches it, and a phone that had just signed in for one client typed
	// the password again for the next. The login it redirects to completes
	// through the same /oauth/login → issueAuthorizationCode path as the
	// primary endpoint, which is where the openidx_sso cookie is set — so the
	// cookie was already being issued to these browsers and never read here.
	// Same gates, same code table, same redirect shape as /oauth/authorize
	// (browser_session.go); no new mint site.
	params := h.oauthParams(req)
	if h.service.authorizeFromBrowserSession(c, params, prompt, maxAge, maxAgeSet) {
		return
	}
	// As in handleAuthorize: the resume endpoint needs the request's prompt
	// and max_age to decide what a browser session may complete.
	if raw := c.Query("prompt"); raw != "" {
		params["prompt"] = raw
	}
	if raw := c.Query("max_age"); raw != "" {
		params["max_age"] = raw
	}

	// Store authorization request for later use
	authSessionID := GenerateRandomToken(32)
	if err := h.storeAuthorizationRequest(ctx, authSessionID, req, client); err != nil {
		h.logger.Error("Failed to store authorization request", zap.Error(err))
		h.handleError(c, req, ErrServerError, "Failed to store request")
		return
	}

	// No usable browser session: the interactive login.
	h.redirectToLogin(c, params, authSessionID)
}

// oauthParams is the request in the map shape the login flow and the SSO
// fast path share (the keys login_session stashes).
func (h *AuthorizeHandler) oauthParams(req *AuthorizeRequest) map[string]string {
	return map[string]string{
		"client_id":             req.ClientID,
		"redirect_uri":          req.RedirectURI,
		"response_type":         req.ResponseType,
		"scope":                 req.Scope,
		"state":                 req.State,
		"nonce":                 req.Nonce,
		"code_challenge":        req.CodeChallenge,
		"code_challenge_method": req.CodeChallengeMethod,
		paramACRValues:          req.ACRValues,
	}
}

// parseAuthorizeRequest parses and validates the authorization request parameters
func (h *AuthorizeHandler) parseAuthorizeRequest(c *gin.Context) (*AuthorizeRequest, error) {
	req := &AuthorizeRequest{
		ClientID:            c.Query("client_id"),
		RedirectURI:         c.Query("redirect_uri"),
		ResponseType:        c.Query("response_type"),
		Scope:               c.Query("scope"),
		State:               c.Query("state"),
		Nonce:               c.Query("nonce"),
		CodeChallenge:       c.Query("code_challenge"),
		CodeChallengeMethod: c.Query("code_challenge_method"),
		ACRValues:           normalizedACRValues(c.Query("acr_values")),
	}

	// This endpoint cannot carry a resource (RFC 8707) to the code; it refuses
	// one rather than mint an unbound token (resource_indicator.go).
	if len(c.QueryArray(paramResource)) > 0 {
		return nil, fmt.Errorf("resource is not supported on this endpoint; use /oauth/authorize")
	}

	// Validate required parameters
	if req.ClientID == "" {
		return nil, fmt.Errorf("client_id is required")
	}
	if req.RedirectURI == "" {
		return nil, fmt.Errorf("redirect_uri is required")
	}
	if req.ResponseType == "" {
		return nil, fmt.Errorf("response_type is required")
	}

	// Set default code challenge method to S256 if not specified
	if req.CodeChallenge != "" && req.CodeChallengeMethod == "" {
		req.CodeChallengeMethod = "plain"
	}

	return req, nil
}

// validateRedirectURI validates that the redirect URI is registered for the client
func (h *AuthorizeHandler) validateRedirectURI(client *OAuthClient, redirectURI string) bool {
	return redirectRegistered(client, redirectURI)
}

// redirectRegistered reports whether redirectURI is, character for character,
// one of the client's registered redirect URIs. The one exception is a public
// client's loopback registration without a port: any port is accepted on it
// (loopbackPortRedirect).
func redirectRegistered(client *OAuthClient, redirectURI string) bool {
	if client == nil || redirectURI == "" {
		return false
	}
	for _, registeredURI := range client.RedirectURIs {
		if registeredURI == redirectURI {
			return true
		}
		if !client.isConfidential() && loopbackPortRedirect(registeredURI, redirectURI) {
			return true
		}
	}
	return false
}

// loopbackPortRedirect is RFC 8252 §7.3: a native application listens on
// whatever port the system gives it, so a loopback IP address registered with
// no port matches the same address and path on any port. Everything else is
// compared as text. "localhost" and a registration that names a port match
// exactly only.
func loopbackPortRedirect(registered, requested string) bool {
	for _, origin := range []string{"http://127.0.0.1", "http://[::1]"} {
		path, ok := strings.CutPrefix(registered, origin)
		if !ok || !strings.HasPrefix(path, "/") {
			continue
		}
		rest, ok := strings.CutPrefix(requested, origin+":")
		if !ok {
			return false
		}
		port, ok := strings.CutSuffix(rest, path)
		n, err := strconv.Atoi(port)
		return ok && err == nil && n > 0 && n <= 65535 && strconv.Itoa(n) == port
	}
	return false
}

// validateResponseType validates that the response type is supported by the client.
func (h *AuthorizeHandler) validateResponseType(client *OAuthClient, responseType string) bool {
	return responseTypeAllowedForClient(client, responseType)
}

// responseTypeAllowedForClient reports whether the requested response_type is
// registered for the client.
//
// Package-level for the same reason scopeAllowedForClient is: /authorize/v2
// enforced this through the method above while the primary /authorize handler
// enforced nothing, and two copies of a rule are two chances for one of them
// to be the one nobody calls. One function, both call sites.
//
// An empty response_type in the REQUEST is not allowed: it is required
// (RFC 6749 §4.1.1) and no client registers "", so falling through on it would
// turn a malformed request into an authorized one.
//
// An empty response_types on the CLIENT is a different thing and must not be
// read as "nothing is allowed". `oauth_clients.response_types` is JSONB with
// no column default, so a row written by anything that does not set it — and
// nothing stops one — reads back as an empty slice. Refusing those would turn
// a missing value into an outage for that client, which is a worse failure
// than the one this check exists to prevent. RFC 7591 §2 makes the default
// ["code"], and internal/oauth/dcr.go already applies exactly that when a
// dynamically registered client omits it; this is the same rule at the
// enforcement point. The console's Applications page sends ["code"]
// explicitly, and every seeded client carries it, so this branch is for rows
// that predate or bypass those paths.
func responseTypeAllowedForClient(client *OAuthClient, responseType string) bool {
	if client == nil || responseType == "" {
		return false
	}
	registered := client.ResponseTypes
	if len(registered) == 0 {
		registered = []string{"code"}
	}
	for _, rt := range registered {
		if rt == responseType {
			return true
		}
	}
	return false
}

// validateScope validates that the requested scopes are allowed for the client
func (h *AuthorizeHandler) validateScope(client *OAuthClient, scope string) bool {
	return scopeAllowedForClient(client, scope)
}

// scopeAllowedForClient reports whether every space-delimited scope in the
// request is registered for the client. An empty request is allowed (the
// client is asking for no scope in particular).
//
// Package-level so every grant can enforce the same rule — client_credentials
// previously minted the caller-supplied scope verbatim with no check at all,
// letting any confidential client self-escalate to arbitrary scopes.
func scopeAllowedForClient(client *OAuthClient, scope string) bool {
	if scope == "" {
		return true
	}
	if client == nil {
		return false
	}
	for _, requested := range strings.Split(scope, " ") {
		if requested == "" {
			continue
		}
		allowed := false
		for _, allowedScope := range client.Scopes {
			if allowedScope == requested {
				allowed = true
				break
			}
		}
		if !allowed {
			return false
		}
	}
	return true
}

// validatePKCEParameters validates PKCE parameters per RFC 7636
func (h *AuthorizeHandler) validatePKCEParameters(client *OAuthClient, req *AuthorizeRequest) error {
	// The rule itself lives in pkce_policy.go, shared with /oauth/authorize
	// (service.go, handleAuthorize) — which enforced no part of it while this
	// spelling sat here, and with the consent, SSO and native-init paths.
	//
	// Two things changed when it moved: a confidential client the operator
	// marked pkce_required is now held to the same requirement (this function
	// read only client.Type and never the flag), and the "plain" and format
	// checks apply on every path rather than only this one.
	return validatePKCERequest(client, req.CodeChallenge, req.CodeChallengeMethod, h.service.isProduction())
}

// storeAuthorizationRequest stores the authorization request in Redis for later use
func (h *AuthorizeHandler) storeAuthorizationRequest(ctx context.Context, sessionID string, req *AuthorizeRequest, client *OAuthClient) error {
	key := "auth_request:" + sessionID

	data := map[string]interface{}{
		"client_id":             req.ClientID,
		"redirect_uri":          req.RedirectURI,
		"response_type":         req.ResponseType,
		"scope":                 req.Scope,
		"state":                 req.State,
		"nonce":                 req.Nonce,
		"code_challenge":        req.CodeChallenge,
		"code_challenge_method": req.CodeChallengeMethod,
		"client_type":           client.Type,
		paramACRValues:          req.ACRValues,
	}

	// Store for 10 minutes
	return h.service.redis.Client.HMSet(ctx, key, data).Err()
}

// redirectToLogin sends the browser to the one login UI, having written the
// session the login endpoint will read.
//
// Both halves were broken. storeAuthorizationRequest writes an HMSet hash
// under "auth_request:<id>", while POST /oauth/login reads a JSON string under
// "login_session:<id>" — so a v2 flow that reached the login step always found
// nothing and failed with "invalid login session". And it redirected to the
// relative path /oauth/login, the server-rendered page that no longer exists.
// The v2 hop therefore never completed for any client; it is repaired here
// rather than left as a second broken path beside the one being deleted.
//
// params is the map the SSO fast path was given: it carries the resume hint
// when a live session exists but the login page has a screen to show.
func (h *AuthorizeHandler) redirectToLogin(c *gin.Context, params map[string]string, sessionID string) {
	paramsJSON, err := json.Marshal(params)
	if err != nil {
		c.JSON(500, gin.H{"error": "server_error"})
		return
	}
	if err := h.service.redis.Client.Set(c.Request.Context(),
		"login_session:"+sessionID, string(paramsJSON), 10*time.Minute).Err(); err != nil {
		c.JSON(500, gin.H{"error": "server_error", "error_description": "could not start the login session"})
		return
	}

	target := loginRedirectURL(h.service.loginURL(), sessionID, params[resumeHintKey] == "1")
	if target == "" {
		c.JSON(500, gin.H{"error": "server_error", "error_description": "login URL is not configured"})
		return
	}
	c.Redirect(302, target)
}

// handleError handles authorization errors and redirects appropriately
func (h *AuthorizeHandler) handleError(c *gin.Context, req *AuthorizeRequest, errorCode error, description string) {
	if req == nil || req.RedirectURI == "" {
		// No redirect URI available, return error response
		c.JSON(400, gin.H{
			"error":             errorCode.Error(),
			"error_description": description,
		})
		return
	}

	// Build error redirect
	redirectURL, err := BuildRedirectURI(req.RedirectURI, "", req.State, errorCode.Error(), description)
	if err != nil {
		h.logger.Error("Failed to build error redirect", zap.Error(err))
		c.JSON(500, gin.H{"error": "server_error"})
		return
	}

	c.Redirect(302, redirectURL)
}

// GenerateAuthorizationCode generates a cryptographically secure authorization code
// Uses crypto/rand for secure random generation
func GenerateAuthorizationCode() (string, error) {
	// Generate 32 random bytes (256 bits)
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("failed to generate authorization code: %w", err)
	}

	// Encode using base64url (URL-safe without padding)
	code := base64.RawURLEncoding.EncodeToString(b)

	// Additional validation to ensure minimum length
	if len(code) < 43 {
		return "", fmt.Errorf("generated code is too short")
	}

	return code, nil
}

// ValidatePKCE validates the PKCE code_verifier against the stored code_challenge
// Implements RFC 7636 validation
func ValidatePKCE(codeVerifier, codeChallenge, codeChallengeMethod string) error {
	// If no PKCE was used (no challenge stored), skip validation
	if codeChallenge == "" && codeVerifier == "" && codeChallengeMethod == "" {
		return nil
	}

	if codeVerifier == "" {
		return fmt.Errorf("code_verifier is required")
	}

	if codeChallenge == "" {
		return fmt.Errorf("code_challenge is required")
	}

	// Validate code_verifier format per RFC 7636
	// Must be 43-128 characters from [A-Z] / [a-z] / [0-9] / "-" / "." / "_" / "~"
	if len(codeVerifier) < 43 || len(codeVerifier) > 128 {
		return fmt.Errorf("code_verifier length must be between 43 and 128 characters")
	}

	for _, c := range codeVerifier {
		if !isValidPKCEChar(c) {
			return fmt.Errorf("code_verifier contains invalid character: %c", c)
		}
	}

	// Validate based on challenge method
	var computedChallenge string
	switch codeChallengeMethod {
	case "S256":
		// SHA-256 hash per RFC 7636 §4.6
		hash := sha256.Sum256([]byte(codeVerifier))
		computedChallenge = base64.RawURLEncoding.EncodeToString(hash[:])
	case "plain":
		// Plain text method (not recommended, but required by RFC 7636)
		computedChallenge = codeVerifier
	default:
		return fmt.Errorf("unsupported code_challenge_method: %s", codeChallengeMethod)
	}

	// Constant-time comparison to prevent timing attacks
	if !constantTimeStringCompare(computedChallenge, codeChallenge) {
		return fmt.Errorf("code_verifier does not match code_challenge")
	}

	return nil
}

// isValidPKCEChar checks if a character is valid in a code_verifier per RFC 7636
func isValidPKCEChar(c rune) bool {
	return (c >= 'A' && c <= 'Z') ||
		(c >= 'a' && c <= 'z') ||
		(c >= '0' && c <= '9') ||
		c == '-' || c == '.' || c == '_' || c == '~'
}

// constantTimeStringCompare performs constant-time string comparison to prevent timing attacks
func constantTimeStringCompare(a, b string) bool {
	if len(a) != len(b) {
		return false
	}

	var result byte
	for i := 0; i < len(a); i++ {
		result |= a[i] ^ b[i]
	}

	return result == 0
}

// BuildRedirectURI builds a redirect URI with authorization code or error
// Implements RFC 6749 §4.1.2 for successful and error responses
func BuildRedirectURI(baseURI, code, state, errorCode, errorDescription string) (string, error) {
	redirectURL, err := url.Parse(baseURI)
	if err != nil {
		return "", fmt.Errorf("invalid redirect_uri: %w", err)
	}

	query := redirectURL.Query()

	// Add state parameter if present (required for security)
	if state != "" {
		query.Set("state", state)
	}

	// Add code or error
	if code != "" {
		query.Set("code", code)
	} else if errorCode != "" {
		query.Set("error", errorCode)
		if errorDescription != "" {
			query.Set("error_description", errorDescription)
		}
	}

	redirectURL.RawQuery = query.Encode()
	return redirectURL.String(), nil
}

// IssueAuthorizationCode creates and stores an authorization code after user consent
// This is called after user authentication and consent
func (h *AuthorizeHandler) IssueAuthorizationCode(ctx context.Context, sessionID, userID string, sessionIDExtra string) (string, error) {
	// Retrieve stored authorization request
	key := "auth_request:" + sessionID
	data, err := h.service.redis.Client.HMGet(ctx, key,
		"client_id", "redirect_uri", "scope", "state", "nonce",
		"code_challenge", "code_challenge_method").Result()
	if err != nil {
		return "", fmt.Errorf("failed to retrieve authorization request: %w", err)
	}

	if data[0] == nil {
		return "", fmt.Errorf("authorization request not found or expired")
	}

	req := &AuthorizeRequest{
		ClientID:            data[0].(string),
		RedirectURI:         data[1].(string),
		Scope:               data[2].(string),
		State:               data[3].(string),
		Nonce:               data[4].(string),
		CodeChallenge:       data[5].(string),
		CodeChallengeMethod: data[6].(string),
	}

	// Generate secure authorization code
	code, err := GenerateAuthorizationCode()
	if err != nil {
		return "", fmt.Errorf("failed to generate authorization code: %w", err)
	}

	// Create authorization code record
	authCode := &AuthorizationCode{
		Code:                code,
		ClientID:            req.ClientID,
		UserID:              userID,
		RedirectURI:         req.RedirectURI,
		Scope:               req.Scope,
		State:               req.State,
		Nonce:               req.Nonce,
		CodeChallenge:       req.CodeChallenge,
		CodeChallengeMethod: req.CodeChallengeMethod,
		ExpiresAt:           time.Now().Add(10 * time.Minute),
		CreatedAt:           time.Now(),
	}

	// Store in database
	if err := h.service.CreateAuthorizationCode(ctx, authCode); err != nil {
		return "", fmt.Errorf("failed to store authorization code: %w", err)
	}

	// Store session_id association for token linkage
	if sessionIDExtra != "" {
		h.service.redis.Client.Set(ctx, "authcode_session:"+code, sessionIDExtra, 5*time.Minute)
	}

	// Clean up the authorization request
	h.service.redis.Client.Del(ctx, key)

	return code, nil
}

// GetStoredAuthorizationRequest retrieves a stored authorization request
func (h *AuthorizeHandler) GetStoredAuthorizationRequest(ctx context.Context, sessionID string) (*AuthorizeRequest, error) {
	key := "auth_request:" + sessionID
	data, err := h.service.redis.Client.HMGet(ctx, key,
		"client_id", "redirect_uri", "response_type", "scope", "state", "nonce",
		"code_challenge", "code_challenge_method").Result()
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve authorization request: %w", err)
	}

	if data[0] == nil {
		return nil, fmt.Errorf("authorization request not found or expired")
	}

	return &AuthorizeRequest{
		ClientID:            data[0].(string),
		RedirectURI:         data[1].(string),
		ResponseType:        data[2].(string),
		Scope:               data[3].(string),
		State:               data[4].(string),
		Nonce:               data[5].(string),
		CodeChallenge:       data[6].(string),
		CodeChallengeMethod: data[7].(string),
	}, nil
}
