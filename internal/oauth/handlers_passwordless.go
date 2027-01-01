// Package oauth - Passwordless authentication OAuth handlers
// Implements passkey, magic link, QR login, and MFA OTP delivery flows.
package oauth

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/logsafe"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/identity"
)

// validUUIDPattern validates UUID format only (RFC 4122)
// Pattern matches: xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx where x is hexadecimal digit
var validUUIDPattern = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)

// isValidBase64URLToken returns true when s is 32..128 characters in the
// URL-safe base64 alphabet (`[A-Za-z0-9_-]`) with up to two trailing `=`
// padding chars. GenerateRandomToken (which mints login_session values
// at /oauth/authorize) uses base64.URLEncoding *with* padding, so a
// 32-byte secret comes back as 44 chars ending in `=`.
func isValidBase64URLToken(s string) bool {
	if n := len(s); n < 32 || n > 128 {
		return false
	}
	// Strip up to two trailing `=` and validate the body.
	end := len(s)
	for end > 0 && s[end-1] == '=' && len(s)-end < 2 {
		end--
	}
	for i := 0; i < end; i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z':
		case c >= 'a' && c <= 'z':
		case c >= '0' && c <= '9':
		case c == '-' || c == '_':
		default:
			return false
		}
	}
	return true
}

// isValidSessionID validates session ID format to prevent Redis-key
// injection attacks. Accepts:
//   - a 36-character UUID (identity sessions, MFA challenge IDs), or
//   - a 32..128-character base64url token (login_session values from
//     /oauth/authorize), optional `=` padding.
//
// Either way, no `:`, `/`, or whitespace can sneak past — both forms
// stay safely inside a Redis key.
//
// Previously this required the UUID format only; that rejected every
// login_session produced by the actual /oauth/authorize handler, so
// downstream flows (QR login, MFA OTP, passkey, magic-link verify)
// 400'd on every legitimate session. See issue #125.
func isValidSessionID(sessionID string) bool {
	if len(sessionID) == 36 && validUUIDPattern.MatchString(sessionID) {
		return true
	}
	return isValidBase64URLToken(sessionID)
}

// handleMFASendOTP triggers SMS or Email OTP delivery during the login MFA flow.
// POST /oauth/mfa-send-otp
func (s *Service) handleMFASendOTP(c *gin.Context) {
	var req struct {
		MFASession string `json:"mfa_session"`
		Method     string `json:"method"` // "sms" or "email"
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": "invalid_request", "error_description": "invalid request body"})
		return
	}

	if req.MFASession == "" {
		c.JSON(400, gin.H{"error": "invalid_request", "error_description": "mfa_session is required"})
		return
	}

	// CRITICAL: Validate mfa_session format to prevent Redis key injection
	if !isValidSessionID(req.MFASession) {
		s.logger.Warn("Invalid mfa_session format detected", zap.String("session", req.MFASession))
		c.JSON(400, gin.H{"error": "invalid_request", "error_description": "invalid mfa_session format"})
		return
	}

	if req.Method != "sms" && req.Method != "email" {
		c.JSON(400, gin.H{"error": "invalid_request", "error_description": "method must be 'sms' or 'email'"})
		return
	}

	// Retrieve MFA session from Redis
	mfaDataJSON, err := s.redis.Client.Get(c.Request.Context(), "mfa_session:"+req.MFASession).Result()
	if err != nil {
		c.JSON(400, gin.H{"error": "invalid_request", "error_description": "invalid or expired MFA session"})
		return
	}

	var mfaData map[string]string
	if err := json.Unmarshal([]byte(mfaDataJSON), &mfaData); err != nil {
		c.JSON(500, gin.H{"error": "server_error", "error_description": "failed to parse MFA session"})
		return
	}

	if !mfaMethodPermitted(mfaData, req.Method) {
		c.JSON(400, gin.H{"error": "invalid_request", "error_description": "this sign-in cannot be completed with " + req.Method})
		return
	}

	userID := mfaData["user_id"]
	if userID == "" {
		c.JSON(400, gin.H{"error": "invalid_request", "error_description": "MFA session missing user identity"})
		return
	}

	clientIP := c.ClientIP()
	userAgent := c.GetHeader("User-Agent")

	ctx := c.Request.Context()

	switch req.Method {
	case "sms":
		_, err = s.identityService.CreateSMSChallenge(ctx, userID, clientIP, userAgent)
	case "email":
		_, err = s.identityService.CreateEmailOTPChallenge(ctx, userID, clientIP, userAgent)
	}

	if err != nil {
		s.logger.Error("Failed to send OTP", zap.String("method", req.Method), zap.String("user_id", userID), zap.Error(err))
		c.JSON(500, gin.H{"error": "server_error", "error_description": "failed to send verification code"})
		return
	}

	s.logAuditEvent(c.Request.Context(), "authentication", "security", "mfa_otp_sent", "success",
		userID, clientIP, userID, "user",
		map[string]interface{}{"method": req.Method})

	c.JSON(200, gin.H{"message": fmt.Sprintf("Verification code sent via %s", req.Method)})
}

// handleNativeLoginInit mints a login_session for native (mobile) app login
// flows. POST /oauth/native/login-init.
//
// The browser authorize flow (handleAuthorize) mints the login_session during a
// 302 redirect to the login UI — which a native RN client can't intercept. This exposes the same capture+validate+store step as a JSON
// endpoint so the app can then drive /oauth/passkey-begin|finish with the
// returned login_session. Public/PKCE only: a code_challenge is required and the
// redirect_uri must be registered for the client (same checks as handleAuthorize).
func (s *Service) handleNativeLoginInit(c *gin.Context) {
	var req struct {
		ClientID            string `json:"client_id"`
		RedirectURI         string `json:"redirect_uri"`
		Scope               string `json:"scope"`
		State               string `json:"state"`
		Nonce               string `json:"nonce"`
		CodeChallenge       string `json:"code_challenge"`
		CodeChallengeMethod string `json:"code_challenge_method"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": "invalid_request", "error_description": "invalid request body"})
		return
	}
	if req.ClientID == "" || req.RedirectURI == "" || req.CodeChallenge == "" {
		c.JSON(400, gin.H{"error": "invalid_request", "error_description": "client_id, redirect_uri and code_challenge are required"})
		return
	}
	method := req.CodeChallengeMethod
	if method == "" {
		method = "S256"
	}

	client, err := s.GetClient(c.Request.Context(), req.ClientID)
	if err != nil {
		c.JSON(400, gin.H{"error": "invalid_client"})
		return
	}
	validRedirect := false
	for _, uri := range client.RedirectURIs {
		if uri == req.RedirectURI {
			validRedirect = true
			break
		}
	}
	if !validRedirect {
		c.JSON(400, gin.H{"error": "invalid_request", "error_description": "redirect_uri not registered for client"})
		return
	}

	// The challenge is required above, unconditionally, because this endpoint
	// exists for native public clients. What was missing is everything else
	// about it: a code_challenge_method this server does not implement, or a
	// challenge that is not a base64url string of the right length, was
	// accepted here and only noticed (if at all) at the token endpoint. Same
	// rule as every other authorization request — pkce_policy.go.
	if perr := validatePKCERequest(client, req.CodeChallenge, method, s.isProduction()); perr != nil {
		c.JSON(400, gin.H{"error": "invalid_request", "error_description": perr.Error()})
		return
	}

	if !scopeAllowedForClient(client, req.Scope) {
		c.JSON(400, gin.H{"error": ErrorInvalidScope, "error_description": "one or more requested scopes are not registered for this client"})
		return
	}

	oauthParams := map[string]string{
		"client_id":             req.ClientID,
		"redirect_uri":          req.RedirectURI,
		"response_type":         "code",
		"scope":                 req.Scope,
		"state":                 req.State,
		"nonce":                 req.Nonce,
		"code_challenge":        req.CodeChallenge,
		"code_challenge_method": method,
	}
	loginSession := GenerateRandomToken(32)
	paramsJSON, _ := json.Marshal(oauthParams)
	if err := s.redis.Client.Set(c.Request.Context(), "login_session:"+loginSession, string(paramsJSON), 10*time.Minute).Err(); err != nil {
		c.JSON(500, gin.H{"error": "server_error", "error_description": "failed to create login session"})
		return
	}
	c.JSON(200, gin.H{"login_session": loginSession})
}

// handlePasskeyBegin starts passkey-first (discoverable credential) authentication.
// POST /oauth/passkey-begin
func (s *Service) handlePasskeyBegin(c *gin.Context) {
	var req struct {
		LoginSession string `json:"login_session"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": "invalid_request", "error_description": "invalid request body"})
		return
	}

	if req.LoginSession == "" {
		c.JSON(400, gin.H{"error": "invalid_request", "error_description": "login_session is required"})
		return
	}

	// CRITICAL: Validate login_session format to prevent Redis key injection
	if !isValidSessionID(req.LoginSession) {
		s.logger.Warn("Invalid login_session format detected", zap.String("session", req.LoginSession))
		c.JSON(400, gin.H{"error": "invalid_request", "error_description": "invalid login_session format"})
		return
	}

	ctx := c.Request.Context()

	// Validate login_session exists in Redis
	_, err := s.redis.Client.Get(ctx, "login_session:"+req.LoginSession).Result()
	if err != nil {
		c.JSON(400, gin.H{"error": "invalid_request", "error_description": "invalid or expired login session"})
		return
	}

	// Begin discoverable (usernameless) WebAuthn authentication
	options, sessionData, err := s.identityService.BeginWebAuthnDiscoverableAuthentication(ctx)
	if err != nil {
		s.logger.Error("Failed to begin passkey authentication", zap.Error(err))
		c.JSON(500, gin.H{"error": "server_error", "error_description": "failed to initiate passkey authentication"})
		return
	}

	// Store the WebAuthn session data in Redis, keyed by login_session
	sessionDataJSON, err := json.Marshal(sessionData)
	if err != nil {
		c.JSON(500, gin.H{"error": "server_error", "error_description": "failed to store passkey session"})
		return
	}
	s.redis.Client.Set(ctx, "passkey_session:"+req.LoginSession, string(sessionDataJSON), 5*time.Minute)

	c.JSON(200, options)
}

// handlePasskeyFinish completes passkey-first authentication and issues an authorization code.
// POST /oauth/passkey-finish
func (s *Service) handlePasskeyFinish(c *gin.Context) {
	var req struct {
		LoginSession string          `json:"login_session"`
		Credential   json.RawMessage `json:"credential"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": "invalid_request", "error_description": "invalid request body"})
		return
	}

	if req.LoginSession == "" || len(req.Credential) == 0 {
		c.JSON(400, gin.H{"error": "invalid_request", "error_description": "login_session and credential are required"})
		return
	}

	// CRITICAL: Validate login_session format to prevent Redis key injection
	if !isValidSessionID(req.LoginSession) {
		s.logger.Warn("Invalid login_session format in passkey finish")
		c.JSON(400, gin.H{"error": "invalid_request", "error_description": "invalid login_session format"})
		return
	}

	ctx := c.Request.Context()

	// Retrieve login_session oauth params from Redis
	paramsJSON, err := s.redis.Client.Get(ctx, "login_session:"+req.LoginSession).Result()
	if err != nil {
		c.JSON(400, gin.H{"error": "invalid_request", "error_description": "invalid or expired login session"})
		return
	}

	var oauthParams map[string]string
	if err := json.Unmarshal([]byte(paramsJSON), &oauthParams); err != nil {
		c.JSON(500, gin.H{"error": "server_error", "error_description": "failed to parse login session"})
		return
	}

	// Retrieve passkey session data from Redis
	sessionDataJSON, err := s.redis.Client.Get(ctx, "passkey_session:"+req.LoginSession).Result()
	if err != nil {
		c.JSON(400, gin.H{"error": "invalid_request", "error_description": "passkey session expired or not found"})
		return
	}

	var sessionData webauthn.SessionData
	if err := json.Unmarshal([]byte(sessionDataJSON), &sessionData); err != nil {
		c.JSON(500, gin.H{"error": "server_error", "error_description": "failed to parse passkey session"})
		return
	}

	// Parse the credential assertion response body
	parsedResponse, err := protocol.ParseCredentialRequestResponseBody(strings.NewReader(string(req.Credential)))
	if err != nil {
		s.logger.Error("Failed to parse passkey credential", zap.Error(err))
		c.JSON(400, gin.H{"error": "invalid_request", "error_description": "invalid passkey credential"})
		return
	}

	// Finish discoverable authentication — returns the authenticated user ID
	// and whether the authenticator verified the person as well.
	userID, userVerified, err := s.identityService.FinishWebAuthnDiscoverableAuthentication(ctx, &sessionData, parsedResponse)
	if err != nil {
		s.logger.Error("Passkey authentication failed", zap.Error(err))
		c.JSON(401, gin.H{"error": "authentication_failed", "error_description": "passkey verification failed"})
		return
	}

	clientIP := c.ClientIP()
	userAgent := c.GetHeader("User-Agent")

	// Country-based login blocking, the same rule the password login applies.
	if err := s.checkCountryBlock(ctx, clientIP, userID, ""); err != nil {
		c.JSON(403, gin.H{
			"error":             "access_denied",
			"error_description": "Authentication is not available from your location.",
		})
		return
	}

	if s.passwordlessNeedsMore(c, userID, oauthParams, "hwk", userVerified) {
		s.redis.Client.Del(ctx, "passkey_session:"+req.LoginSession)
		return
	}

	if s.sessionLimitStops(c, userID, oauthParams, finishedSignIn{methods: passkeyAuthMethods(userVerified)}) {
		s.redis.Client.Del(ctx, "passkey_session:"+req.LoginSession)
		return
	}

	// Create a session for this login
	session, sessionErr := s.identityService.CreateSession(ctx, userID, oauthParams["client_id"], clientIP, userAgent, 24*time.Hour)
	if sessionErr != nil {
		s.logger.Warn("Failed to create session during passkey login", zap.Error(sessionErr))
	}
	if session != nil {
		oauthParams["session_id"] = session.ID
		// Until this was recorded a passkey sign-in left the session with no
		// amr and no mfa_verified_at, so the step-up freshness gate treated
		// it as never verified even when the authenticator had verified the
		// person (#1109).
		s.recordSessionAuthMethods(ctx, session.ID, passkeyAuthMethods(userVerified))
	}

	// Clean up Redis keys
	s.redis.Client.Del(ctx, "login_session:"+req.LoginSession)
	s.redis.Client.Del(ctx, "passkey_session:"+req.LoginSession)

	s.logAuditEvent(c.Request.Context(), "authentication", "security", "passkey_login", "success",
		userID, clientIP, userID, "user",
		map[string]interface{}{"method": "passkey", "user_verified": userVerified})

	s.issueAuthorizationCode(c, oauthParams, userID)
}

// passkeyAuthMethods is the amr (RFC 8176) a passkey-first sign-in records on
// its session.
//
// The assertion proves possession of a key the authenticator holds, "hwk".
// When the authenticator also set the UV flag it verified the person before
// signing, by PIN or biometric: a second factor, knowledge or inherence beside
// possession. WebAuthn does not say which, so neither "pin" nor "fpt" or
// "face" is claimed. "user" records that the person interacted with the
// authenticator, and "mfa" is how this service marks a multi-factor session:
// recordSessionAuthMethods stamps mfa_verified_at from it, which is what the
// step-up freshness gate reads, exactly as for a password and a second factor.
//
// Without UV the authenticator tested presence only, a touch, so the sign-in
// is one factor: "hwk" alone, which leaves the session unstamped and does not
// satisfy a step-up.
func passkeyAuthMethods(userVerified bool) []string {
	if userVerified {
		return []string{"hwk", "user", "mfa"}
	}
	return []string{"hwk"}
}

// handleOAuthMagicLink requests a magic link for passwordless login.
// POST /oauth/magic-link
func (s *Service) handleOAuthMagicLink(c *gin.Context) {
	var req struct {
		Email        string `json:"email"`
		LoginSession string `json:"login_session"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": "invalid_request", "error_description": "invalid request body"})
		return
	}

	if req.Email == "" || req.LoginSession == "" {
		c.JSON(400, gin.H{"error": "invalid_request", "error_description": "email and login_session are required"})
		return
	}

	ctx := c.Request.Context()

	// Validate login_session exists
	_, err := s.redis.Client.Get(ctx, "login_session:"+req.LoginSession).Result()
	if err != nil {
		c.JSON(400, gin.H{"error": "invalid_request", "error_description": "invalid or expired login session"})
		return
	}

	// Rate limiting: max 3 magic link requests per email per 10 minutes
	rateLimitKey := "ml_rate:" + req.Email
	count, _ := s.redis.Client.Incr(ctx, rateLimitKey).Result()
	if count == 1 {
		s.redis.Client.Expire(ctx, rateLimitKey, 10*time.Minute)
	}
	if count > 3 {
		// Always return success to prevent email enumeration
		c.JSON(200, gin.H{"message": "If an account exists with that email, a magic link has been sent."})
		return
	}

	clientIP := c.ClientIP()
	userAgent := c.GetHeader("User-Agent")

	// The link goes back to this organization's own host. It is verified in
	// the organization its request resolves to (VerifyMagicLink), which in a
	// subdomain deployment is the host's: a link to the install's shared
	// issuer would land in the default organization and not be found.
	base := s.issuer
	if org, err := orgctx.From(ctx); err == nil {
		base = s.issuerForOrg(org)
	}

	// Build the redirect URL that the magic link will point to
	redirectURL := base + "/oauth/magic-link-verify?login_session=" + url.QueryEscape(req.LoginSession)

	magicLink, err := s.identityService.CreateMagicLink(ctx, req.Email, "login", redirectURL, clientIP, userAgent)
	if err != nil {
		// Log the error but return success to prevent email enumeration
		s.logger.Debug("Magic link creation failed (may be expected for unknown email)", zap.Error(err))
		c.JSON(200, gin.H{"message": "If an account exists with that email, a magic link has been sent."})
		return
	}

	// Build the one-time verify URL that carries the magic-link token.
	verifyURL := base + "/oauth/magic-link-verify?token=" + url.QueryEscape(magicLink.Token) + "&login_session=" + url.QueryEscape(req.LoginSession)

	// Deliver the link by email. Failures are logged but never surfaced to the
	// caller, so we don't leak whether the account exists.
	if err := s.identityService.SendMagicLinkEmail(ctx, req.Email, verifyURL); err != nil {
		s.logger.Error("Failed to send magic link email", zap.Error(err))
	}

	// CRITICAL: NEVER log magic link tokens in production. Only in an explicitly
	// enabled development build do we echo the verify URL to the log for testing.
	if s.config.DebugOTPsEnabled() && s.config.IsDevelopment() && magicLink.Token != "" {
		s.logger.Info("DEBUG: Magic link verify URL", zap.String("url", verifyURL))
	}

	s.logAuditEvent(c.Request.Context(), "authentication", "security", "magic_link_sent", "success",
		"", clientIP, req.Email, "email",
		map[string]interface{}{"purpose": "login"})

	// Always return the same response regardless of whether the email was found
	c.JSON(200, gin.H{"message": "If an account exists with that email, a magic link has been sent."})
}

// handleMagicLinkVerify handles the browser redirect when the user clicks a magic link.
// GET /oauth/magic-link-verify
func (s *Service) handleMagicLinkVerify(c *gin.Context) {
	token := c.Query("token")
	loginSession := c.Query("login_session")

	if token == "" || loginSession == "" {
		c.Redirect(302, "/login?error=invalid_magic_link")
		return
	}

	// CRITICAL: Validate login_session format to prevent Redis key injection
	if !isValidSessionID(loginSession) {
		s.logger.Warn("Invalid login_session format in magic link verify")
		c.Redirect(302, "/login?error=invalid_magic_link")
		return
	}

	ctx := c.Request.Context()

	// Retrieve oauth params from login_session
	paramsJSON, err := s.redis.Client.Get(ctx, "login_session:"+loginSession).Result()
	if err != nil {
		c.Redirect(302, "/login?error=session_expired")
		return
	}

	var oauthParams map[string]string
	if err := json.Unmarshal([]byte(paramsJSON), &oauthParams); err != nil {
		c.Redirect(302, "/login?error=invalid_magic_link")
		return
	}

	// The pending sign-in is for an application of the organization this
	// request resolved to, as the link must be (VerifyMagicLink looks it up
	// there and nowhere else). A login session is a random id in a store every
	// organization shares and does not say whose it is, and the link was
	// accepted from whichever organization had minted it, so a link, a
	// request and an application of three organizations made one sign-in.
	// Checked before the link is looked at, so a link presented on the wrong
	// host is not spent.
	if _, err := s.GetClient(ctx, oauthParams["client_id"]); err != nil {
		s.logger.Warn("Magic link refused: the pending sign-in is not for an application of this organization",
			zap.String("client_id", logsafe.Clean(oauthParams["client_id"])))
		c.Redirect(302, "/login?error=invalid_magic_link")
		return
	}

	clientIP := c.ClientIP()
	userAgent := c.GetHeader("User-Agent")

	// Verify the magic link token
	userID, _, err := s.identityService.VerifyMagicLink(ctx, token, clientIP, userAgent)
	if err != nil {
		s.logger.Warn("Magic link verification failed", zap.Error(err))
		c.Redirect(302, "/login?error=invalid_magic_link")
		return
	}

	// A magic link proves the mailbox, and nothing else: it is one factor, and
	// this redirect cannot ask for a second. So it signs in only a user whom
	// the password login would let in without one (evaluateMFA, the same
	// decision). A user it would challenge or refuse goes back to the login
	// page for the same pending request, to sign in with their password and
	// second factor. The link is spent either way.
	if reason := s.magicLinkNeedsMore(c, userID, clientIP, userAgent, oauthParams["client_id"]); reason != "" {
		back := url.Values{"login_session": {loginSession}, "error": {reason}}
		c.Redirect(302, "/login?"+back.Encode())
		return
	}

	if s.sessionLimitRedirects(c, userID, oauthParams, finishedSignIn{}) {
		return
	}

	// Create a session for this login
	session, sessionErr := s.identityService.CreateSession(ctx, userID, oauthParams["client_id"], clientIP, userAgent, 24*time.Hour)
	if sessionErr != nil {
		s.logger.Warn("Failed to create session during magic link login", zap.Error(sessionErr))
	}
	if session != nil {
		oauthParams["session_id"] = session.ID
	}

	if !s.assignmentGateAllows(c, oauthParams["client_id"], userID, oauthParams["redirect_uri"]) || !s.accessProxyReturnAllows(c, oauthParams["client_id"], userID, oauthParams["redirect_uri"]) {
		return
	}
	if !s.acrGateAllows(c, oauthParams, userID, true) {
		return
	}

	if s.redirectForConsent(c, oauthParams, userID, oauthParams["session_id"]) {
		s.redis.Client.Del(ctx, "login_session:"+loginSession)
		return
	}

	// Build the authorization code manually (since this is a redirect, not a JSON response)
	code := GenerateRandomToken(32)
	authCode := &AuthorizationCode{
		Code:                code,
		ClientID:            oauthParams["client_id"],
		UserID:              userID,
		RedirectURI:         oauthParams["redirect_uri"],
		Scope:               oauthParams["scope"],
		State:               oauthParams["state"],
		Nonce:               oauthParams["nonce"],
		CodeChallenge:       oauthParams["code_challenge"],
		CodeChallengeMethod: oauthParams["code_challenge_method"],
		Resource:            oauthParams[paramResource],
	}

	if err := s.CreateAuthorizationCode(ctx, authCode); err != nil {
		s.logger.Error("Failed to create authorization code for magic link", zap.Error(err))
		c.Redirect(302, "/login?error=server_error")
		return
	}

	// Store session_id alongside the auth code (same pattern as issueAuthorizationCode)
	if sessionID := oauthParams["session_id"]; sessionID != "" {
		s.redis.Client.Set(ctx, "authcode_session:"+code, sessionID, 5*time.Minute)
	}

	// Clean up login session
	s.redis.Client.Del(ctx, "login_session:"+loginSession)

	// Build redirect URL with the authorization code
	redirectURL, err := url.Parse(oauthParams["redirect_uri"])
	if err != nil {
		c.Redirect(302, "/login?error=invalid_magic_link")
		return
	}
	query := redirectURL.Query()
	query.Set("code", code)
	if oauthParams["state"] != "" {
		query.Set("state", oauthParams["state"])
	}
	redirectURL.RawQuery = query.Encode()

	s.logAuditEvent(c.Request.Context(), "authentication", "security", "magic_link_login", "success",
		userID, clientIP, userID, "user",
		map[string]interface{}{"method": "magic_link"})

	c.Redirect(302, redirectURL.String())
}

// magicLinkNeedsMore reports why a magic link cannot complete this sign-in on
// its own, or "" when it can. It asks evaluateMFA, the password login's
// decision, so the two cannot disagree: a user the password login would
// challenge (a second factor enrolled, a policy, or risk), refuse under an MFA
// policy, or deny outright is refused here, and the refusal is audited. It
// fails closed: a user who cannot be loaded is refused.
func (s *Service) magicLinkNeedsMore(c *gin.Context, userID, clientIP, userAgent, clientID string) string {
	ctx := c.Request.Context()
	user, err := s.identityService.GetUser(ctx, userID)
	if err != nil || user == nil {
		s.logger.Warn("Magic link user could not be loaded; refusing the link", zap.Error(err))
		return "invalid_magic_link"
	}
	ev := s.evaluateMFA(ctx, user, clientIP, userAgent, "", "", false, 0, nil, identity.SignInContext{ClientID: clientID})
	if ev.GraceBegan {
		s.auditMFAGrace(ctx, user.ID, clientIP, "mfa_grace_started", "success", ev)
	}
	reason := ""
	switch {
	case ev.Undecidable:
		// See mfaEvaluation.Undecidable: refused, not downgraded.
		reason = "temporarily_unavailable"
	case ev.EnrollmentRequired:
		reason = "mfa_enrollment_required"
	case ev.Challenge:
		reason = "mfa_required"
	case ev.DenyAccess:
		reason = "high_risk_login"
	default:
		return ""
	}
	s.logAuditEvent(ctx, "authentication", "security", "magic_link_login", "failure",
		user.ID, clientIP, user.ID, "user",
		map[string]interface{}{"method": "magic_link", "reason": reason})
	return reason
}

// handleQRLoginCreate creates a QR login session for mobile-to-desktop authentication.
// POST /oauth/qr-login/create
func (s *Service) handleQRLoginCreate(c *gin.Context) {
	var req struct {
		LoginSession string `json:"login_session"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": "invalid_request", "error_description": "invalid request body"})
		return
	}

	if req.LoginSession == "" {
		c.JSON(400, gin.H{"error": "invalid_request", "error_description": "login_session is required"})
		return
	}

	// CRITICAL: Validate login_session format to prevent Redis key injection
	if !isValidSessionID(req.LoginSession) {
		s.logger.Warn("Invalid login_session format detected", zap.String("session", req.LoginSession))
		c.JSON(400, gin.H{"error": "invalid_request", "error_description": "invalid login_session format"})
		return
	}

	ctx := c.Request.Context()

	// Validate login_session exists
	_, err := s.redis.Client.Get(ctx, "login_session:"+req.LoginSession).Result()
	if err != nil {
		c.JSON(400, gin.H{"error": "invalid_request", "error_description": "invalid or expired login session"})
		return
	}

	clientIP := c.ClientIP()

	browserInfo := map[string]interface{}{
		"login_session": req.LoginSession,
		"ip_address":    clientIP,
		"user_agent":    c.GetHeader("User-Agent"),
	}

	qrSession, err := s.identityService.CreateQRLoginSession(ctx, clientIP, browserInfo)
	if err != nil {
		s.logger.Error("Failed to create QR login session", zap.Error(err))
		c.JSON(500, gin.H{"error": "server_error", "error_description": "failed to create QR login session"})
		return
	}

	// The sign-in this code was drawn for. The poll answers no other: the code is
	// on a screen, where people other than its owner can read it.
	if err := s.redis.Client.Set(ctx, "qr_oauth:"+qrSession.SessionToken, req.LoginSession, time.Until(qrSession.ExpiresAt)).Err(); err != nil {
		s.logger.Error("Failed to bind a QR login session to its sign-in", zap.Error(err))
		c.JSON(503, gin.H{"error": "temporarily_unavailable", "error_description": "failed to create QR login session"})
		return
	}

	qrContent := fmt.Sprintf("openidx://qr-login?session=%s", qrSession.SessionToken)

	c.JSON(200, gin.H{
		"session_token": qrSession.SessionToken,
		"qr_content":    qrContent,
		"expires_at":    qrSession.ExpiresAt,
	})
}

// handleQRLoginPoll polls the QR login session status and completes the login if approved.
// GET /oauth/qr-login/poll
func (s *Service) handleQRLoginPoll(c *gin.Context) {
	sessionToken := c.Query("session_token")
	loginSession := c.Query("login_session")

	if sessionToken == "" || loginSession == "" {
		c.JSON(400, gin.H{"error": "invalid_request", "error_description": "session_token and login_session are required"})
		return
	}

	// CRITICAL: Validate session_token and login_session format to prevent Redis key injection
	if !isValidSessionID(sessionToken) {
		s.logger.Warn("Invalid session_token format in QR login poll")
		c.JSON(400, gin.H{"error": "invalid_request", "error_description": "invalid session_token format"})
		return
	}
	if !isValidSessionID(loginSession) {
		s.logger.Warn("Invalid login_session format in QR login poll")
		c.JSON(400, gin.H{"error": "invalid_request", "error_description": "invalid login_session format"})
		return
	}

	ctx := c.Request.Context()

	// Only the sign-in the code was drawn for may ask about it. Anyone who saw
	// the code could otherwise poll with a sign-in of their own and be the one
	// the owner's approval let in.
	drawnFor, err := s.redis.Client.Get(ctx, "qr_oauth:"+sessionToken).Result()
	if err != nil && !errors.Is(err, redis.Nil) {
		writeServerOrUnavailable(c, err)
		return
	}
	if err != nil || subtle.ConstantTimeCompare([]byte(drawnFor), []byte(loginSession)) != 1 {
		c.JSON(404, gin.H{"error": "not_found", "error_description": "QR login session not found or expired"})
		return
	}

	qrSession, err := s.identityService.GetQRLoginSession(ctx, sessionToken)
	if err != nil {
		c.JSON(404, gin.H{"error": "not_found", "error_description": "QR login session not found or expired"})
		return
	}

	// If not yet approved, return the current status
	if qrSession.Status != "approved" || qrSession.UserID == nil {
		c.JSON(200, gin.H{"status": qrSession.Status})
		return
	}

	// Retrieve OAuth params from the login session
	paramsJSON, err := s.redis.Client.Get(ctx, "login_session:"+loginSession).Result()
	if err != nil {
		c.JSON(400, gin.H{"error": "invalid_request", "error_description": "login session expired"})
		return
	}

	var oauthParams map[string]string
	if err := json.Unmarshal([]byte(paramsJSON), &oauthParams); err != nil {
		c.JSON(500, gin.H{"error": "server_error", "error_description": "failed to parse login session"})
		return
	}

	// One approval, one sign-in.
	userID, err := s.identityService.ConsumeQRLoginSession(ctx, sessionToken)
	if errors.Is(err, identity.ErrQRLoginNotSpendable) {
		c.JSON(404, gin.H{"error": "not_found", "error_description": "QR login session not found or expired"})
		return
	}
	if err != nil {
		writeServerOrUnavailable(c, err)
		return
	}

	clientIP := c.ClientIP()
	userAgent := c.GetHeader("User-Agent")

	if err := s.checkCountryBlock(ctx, clientIP, userID, ""); err != nil {
		c.JSON(403, gin.H{
			"error":             "access_denied",
			"error_description": "Authentication is not available from your location.",
		})
		return
	}
	if s.passwordlessNeedsMore(c, userID, oauthParams, "swk", false) {
		return
	}

	if s.sessionLimitStops(c, userID, oauthParams, finishedSignIn{methods: []string{"swk"}}) {
		s.redis.Client.Del(ctx, "qr_oauth:"+sessionToken)
		return
	}

	// Create a session for this login
	session, sessionErr := s.identityService.CreateSession(ctx, userID, oauthParams["client_id"], clientIP, userAgent, 24*time.Hour)
	if sessionErr != nil {
		s.logger.Warn("Failed to create session during QR login", zap.Error(sessionErr))
	}
	if session != nil {
		oauthParams["session_id"] = session.ID
		// One factor: the signed-in phone that approved the code.
		s.recordSessionAuthMethods(ctx, session.ID, []string{"swk"})
	}

	// Clean up Redis keys
	s.redis.Client.Del(ctx, "login_session:"+loginSession)
	s.redis.Client.Del(ctx, "qr_oauth:"+sessionToken)

	s.logAuditEvent(c.Request.Context(), "authentication", "security", "qr_login", "success",
		userID, clientIP, userID, "user",
		map[string]interface{}{"method": "qr_code"})

	s.issueAuthorizationCode(c, oauthParams, userID)
}
