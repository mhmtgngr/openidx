// Package oauth - SAML single sign-on: from a validated request to a Response.
//
// A SAML sign-on is an authorization request whose relying party is OpenIDX
// itself. The service provider has an application (client_id "saml:<id>"), the
// pending request is completed by the same code as /oauth/authorize -- the
// browser session, or the sign-in page with its password, second factor, risk,
// assignment, device, consent, temporary-password and session-limit rules --
// and what comes back to /saml/idp/sso/resume is an authorization code that
// only this server can redeem: the client has no OAuth registration. The
// session behind the code says who signed in and how, and the Response is
// built from that.
package oauth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/beevik/etree"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/logsafe"
	"github.com/openidx/openidx/internal/common/orgctx"
)

const (
	samlPendingPrefix = "saml_pending:"
	// samlPendingTTL is how long a person has to sign in.
	samlPendingTTL   = 10 * time.Minute
	samlReplayPrefix = "saml_authn_replay:"
	// samlAuthnRequestMaxAge is how old an AuthnRequest may be, before the
	// allowance for clock skew. The replay record outlives it.
	samlAuthnRequestMaxAge = 5 * time.Minute
	samlReplayTTL          = samlAuthnRequestMaxAge + 2*samlMessageClockSkew + 5*time.Minute
	// samlMaxRelayState bounds what is kept and handed back. The bindings say
	// 80 bytes; service providers send URLs.
	samlMaxRelayState = 2048
	samlMaxRequestID  = 256
	// samlMaxEntityID is the longest entity ID SAML Core 8.3.6 allows.
	samlMaxEntityID = 1024
	// samlMaxContextClasses bounds what a RequestedAuthnContext may list.
	samlMaxContextClasses = 32
	// samlMaxBrowserCookies is how many sign-ons one browser may have waiting.
	samlMaxBrowserCookies = 10
)

const samlBrowserCookiePrefix = "openidx_saml_"

// Authentication context classes this IdP can answer truthfully.
const (
	samlClassPPT         = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"
	samlClassPassword    = "urn:oasis:names:tc:SAML:2.0:ac:classes:Password"
	samlClassUnspecified = "urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified"
	samlClassMFA         = "https://refeds.org/profile/mfa"
)

// SAML status codes (SAML Core 3.2.2.2).
const (
	samlStatusRequester           = "urn:oasis:names:tc:SAML:2.0:status:Requester"
	samlStatusResponder           = "urn:oasis:names:tc:SAML:2.0:status:Responder"
	samlStatusNoPassive           = "urn:oasis:names:tc:SAML:2.0:status:NoPassive"
	samlStatusNoAuthnContext      = "urn:oasis:names:tc:SAML:2.0:status:NoAuthnContext"
	samlStatusAuthnFailed         = "urn:oasis:names:tc:SAML:2.0:status:AuthnFailed"
	samlStatusRequestDenied       = "urn:oasis:names:tc:SAML:2.0:status:RequestDenied"
	samlStatusRequestUnsupported  = "urn:oasis:names:tc:SAML:2.0:status:RequestUnsupported"
	samlStatusInvalidNameIDPolicy = "urn:oasis:names:tc:SAML:2.0:status:InvalidNameIDPolicy"
	samlStatusUnsupportedBinding  = "urn:oasis:names:tc:SAML:2.0:status:UnsupportedBinding"
)

// samlClientID is the client_id of a service provider's application.
func samlClientID(spID string) string { return "saml:" + spID }

// samlPendingSignOn is a validated sign-on waiting for the person to sign in.
type samlPendingSignOn struct {
	SPID     string `json:"sp_id"`
	EntityID string `json:"entity_id"`
	OrgID    string `json:"org_id"`
	// RequestID is empty for an IdP-initiated sign-on.
	RequestID    string   `json:"request_id,omitempty"`
	RelayState   string   `json:"relay_state,omitempty"`
	NameIDFormat string   `json:"name_id_format,omitempty"`
	Classes      []string `json:"classes,omitempty"`
	Comparison   string   `json:"comparison,omitempty"`
	ForceAuthn   bool     `json:"force_authn,omitempty"`
	IsPassive    bool     `json:"is_passive,omitempty"`
	// Browser is the SHA-256 of the cookie given to the browser that brought
	// the request. Only that browser may finish it.
	Browser string    `json:"browser"`
	Created time.Time `json:"created"`
	// handle names the kept record, once read back.
	handle string
}

func (p *samlPendingSignOn) authnRequest() *AuthnRequest {
	req := &AuthnRequest{ID: p.RequestID, Issuer: p.EntityID}
	if p.NameIDFormat != "" {
		req.NameIDPolicy = &NameIDPolicy{Format: p.NameIDFormat}
	}
	return req
}

func (p *samlPendingSignOn) action() string {
	if p.RequestID == "" {
		return "sso_unsolicited"
	}
	return "sso"
}

func (s *Service) samlSignOnEnabled() bool { return s.config != nil && s.config.SAMLIdPEnabled }

// samlRequestedAuthn turns a RequestedAuthnContext into what the sign-in must
// prove (an acr value, or ""). ok is false when nothing the request names can
// be answered truthfully.
func samlRequestedAuthn(classes []string, comparison string) (acr string, ok bool) {
	if len(classes) == 0 {
		return "", true
	}
	if comparison != "" && comparison != "exact" && comparison != "minimum" {
		return "", false
	}
	known, password := false, false
	for _, class := range classes {
		switch class {
		case samlClassPPT, samlClassPassword, samlClassUnspecified:
			known, password = true, true
		case samlClassMFA:
			known = true
		}
	}
	if !known {
		return "", false
	}
	if !password {
		return ACRMFA, true
	}
	return "", true
}

// samlAnswerAuthnContext is the class the assertion names, from what the
// session actually proved. ok is false when that meets none of what was asked.
func samlAnswerAuthnContext(a sessionAssurance, classes []string, comparison string) (string, bool) {
	mfa, pwd := slices.Contains(a.Methods, "mfa"), slices.Contains(a.Methods, "pwd")
	if len(classes) == 0 {
		if pwd {
			return samlClassPPT, true
		}
		return samlClassUnspecified, true
	}
	for _, class := range classes {
		switch {
		case class == samlClassMFA && mfa, class == samlClassPPT && pwd,
			class == samlClassPassword && pwd, class == samlClassUnspecified:
			return class, true
		}
	}
	// A second factor is at least as strong as any password class.
	if comparison == "minimum" && mfa {
		if _, ok := samlRequestedAuthn(classes, comparison); ok {
			return samlClassMFA, true
		}
	}
	return "", false
}

// checkAuthnRequestFreshness refuses a request issued too long ago, dated in
// the future, or past its own NotOnOrAfter.
func checkAuthnRequestFreshness(issueInstant, notOnOrAfter string, now time.Time) error {
	issued, err := time.Parse(time.RFC3339, strings.TrimSpace(issueInstant))
	if err != nil {
		return fmt.Errorf("IssueInstant is not a dateTime")
	}
	if issued.After(now.Add(samlMessageClockSkew)) {
		return fmt.Errorf("IssueInstant is in the future")
	}
	if now.Sub(issued) > samlAuthnRequestMaxAge+samlMessageClockSkew {
		return fmt.Errorf("IssueInstant is too old")
	}
	if strings.TrimSpace(notOnOrAfter) != "" {
		limit, err := time.Parse(time.RFC3339, strings.TrimSpace(notOnOrAfter))
		if err != nil {
			return fmt.Errorf("NotOnOrAfter is not a dateTime")
		}
		if !now.Before(limit.Add(samlMessageClockSkew)) {
			return fmt.Errorf("past its NotOnOrAfter")
		}
	}
	return nil
}

// plainText reports whether v is valid UTF-8 of at most max bytes with no
// control characters, so that it comes back from a form exactly as it went in.
func plainText(v string, max int) bool {
	return len(v) <= max && utf8.ValidString(v) && !strings.ContainsFunc(v, unicode.IsControl)
}

// isOwnSSOEndpoint reports whether destination is this IdP's sign-on endpoint,
// as published in its metadata for this host or under its issuer.
func (s *Service) isOwnSSOEndpoint(c *gin.Context, destination string) bool {
	for _, base := range []string{s.getBaseURL(c), s.issuer} {
		if base != "" && destination == strings.TrimRight(base, "/")+"/saml/idp/sso" {
			return true
		}
	}
	return false
}

// claimAuthnRequestID records an AuthnRequest ID from this provider, and fails
// if it was already used.
func (s *Service) claimAuthnRequestID(ctx context.Context, spID, requestID string) error {
	if s.redis == nil || s.redis.Client == nil {
		return fmt.Errorf("no replay store configured")
	}
	sum := sha256.Sum256([]byte(spID + "\x00" + requestID))
	fresh, err := s.redis.Client.SetNX(ctx, samlReplayPrefix+hex.EncodeToString(sum[:]), "1", samlReplayTTL).Result()
	if err != nil {
		return err
	}
	if !fresh {
		return errSAMLMessageReplayed
	}
	return nil
}

// samlApplication reads the application a provider's sign-on rules live on.
func (s *Service) samlApplication(ctx context.Context, spID string) (found, enabled bool, err error) {
	org, err := orgctx.From(ctx)
	if err != nil {
		return false, false, err
	}
	err = s.db.Pool.QueryRow(ctx,
		"SELECT COALESCE(enabled, false) FROM applications WHERE client_id = $1 AND org_id = $2",
		samlClientID(spID), org.ID).Scan(&enabled)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	return true, enabled, nil
}

// samlBaseURL is where the browser steps of a sign-on live: the issuer of the
// request's organization, where the session cookie is.
func (s *Service) samlBaseURL(ctx context.Context) string {
	org, err := orgctx.From(ctx)
	if err != nil {
		return strings.TrimRight(s.issuer, "/")
	}
	return strings.TrimRight(s.issuerForOrg(org), "/")
}

func samlBrowserCookieName(handle string) string {
	sum := sha256.Sum256([]byte(handle))
	return samlBrowserCookiePrefix + hex.EncodeToString(sum[:12])
}

func (s *Service) samlBrowserCookie(c *gin.Context, handle, value string, maxAge int) *http.Cookie {
	return &http.Cookie{
		Name: samlBrowserCookieName(handle), Value: value, Path: "/saml/idp/sso", MaxAge: maxAge,
		Domain:   s.flowCookieDomain(c.Request.Host),
		Secure:   s.consoleCookieSecure(),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	}
}

// trimSAMLBrowserCookies drops the cookies of this browser's other waiting
// sign-ons once there are too many. A page can send a browser here again and
// again, and the cookies must not crowd out the others it holds.
func (s *Service) trimSAMLBrowserCookies(c *gin.Context, handle string) {
	var others []string
	for _, cookie := range c.Request.Cookies() {
		if strings.HasPrefix(cookie.Name, samlBrowserCookiePrefix) && cookie.Name != samlBrowserCookieName(handle) {
			others = append(others, cookie.Name)
		}
	}
	if len(others) < samlMaxBrowserCookies {
		return
	}
	for _, name := range others {
		gone := s.samlBrowserCookie(c, handle, "", -1)
		gone.Name = name
		http.SetCookie(c.Writer, gone)
	}
}

// startSAMLSignOn keeps a validated sign-on, binds it to this browser and
// sends the browser on. The second step is a GET of our own: a SAML request
// posted from another site arrives without the session cookie.
func (s *Service) startSAMLSignOn(c *gin.Context, pending *samlPendingSignOn) {
	ctx := c.Request.Context()
	org, err := orgctx.From(ctx)
	if err != nil {
		s.samlRefuse(c, http.StatusBadRequest, "Unknown service provider")
		return
	}
	handle, secret := GenerateRandomToken(32), GenerateRandomToken(32)
	sum := sha256.Sum256([]byte(secret))
	pending.OrgID, pending.Browser, pending.Created = org.ID, hex.EncodeToString(sum[:]), time.Now()
	data, err := json.Marshal(pending)
	if err == nil {
		err = s.redis.Client.Set(ctx, samlPendingPrefix+handle, data, samlPendingTTL).Err()
	}
	if err != nil {
		s.logger.Error("the SAML sign-on could not be kept", zap.Error(err))
		s.samlRefuse(c, http.StatusServiceUnavailable, "Sign-on is temporarily unavailable")
		return
	}
	http.SetCookie(c.Writer, s.samlBrowserCookie(c, handle, secret, int(samlPendingTTL/time.Second)))
	c.Header("Cache-Control", "no-store")
	c.Redirect(http.StatusSeeOther, s.samlBaseURL(ctx)+"/saml/idp/sso/continue?request="+url.QueryEscape(handle))
}

// pendingSAMLSignOn loads the sign-on handle names, for the browser that
// started it only. It answers the request itself when it returns nil.
func (s *Service) pendingSAMLSignOn(c *gin.Context, handle string) *samlPendingSignOn {
	ctx := c.Request.Context()
	gone := func() *samlPendingSignOn {
		s.samlRefuse(c, http.StatusBadRequest,
			"This sign-on has expired, was already used or was started in another browser. Start again from the application.")
		return nil
	}
	if !s.samlSignOnEnabled() {
		s.samlRefuse(c, http.StatusNotFound, "saml_idp_disabled")
		return nil
	}
	if handle == "" || !isValidBase64URLToken(handle) {
		return gone()
	}
	raw, err := s.redis.Client.Get(ctx, samlPendingPrefix+handle).Result()
	var pending samlPendingSignOn
	if err != nil || json.Unmarshal([]byte(raw), &pending) != nil {
		return gone()
	}
	secret, err := c.Cookie(samlBrowserCookieName(handle))
	sum := sha256.Sum256([]byte(secret))
	if err != nil || subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(pending.Browser)) != 1 {
		s.logger.Warn("refused a SAML sign-on in a browser that did not start it",
			zap.String("client_ip", logsafe.Clean(c.ClientIP())))
		return gone()
	}
	org, err := orgctx.From(ctx)
	if err != nil || org.ID != pending.OrgID {
		return gone()
	}
	pending.handle = handle
	return &pending
}

// samlSignOnTarget re-reads the provider and its application: both may have
// changed while the person was signing in. It answers the request itself when
// it returns nil.
func (s *Service) samlSignOnTarget(c *gin.Context, pending *samlPendingSignOn) *SAMLServiceProvider {
	ctx := c.Request.Context()
	sp, err := s.getSAMLServiceProviderByID(ctx, pending.SPID)
	if err != nil || sp.EntityID != pending.EntityID {
		s.samlRefuse(c, http.StatusBadRequest, "Unknown service provider")
		return nil
	}
	if !sp.Enabled {
		s.samlRefuse(c, http.StatusForbidden, "Service provider is disabled")
		return nil
	}
	found, enabled, err := s.samlApplication(ctx, sp.ID)
	if err != nil {
		writeServerOrUnavailable(c, err)
		return nil
	}
	if !found || !enabled {
		s.denySAMLSignOn(c, sp, pending, "", "application_unavailable", samlStatusResponder, samlStatusRequestDenied)
		return nil
	}
	return sp
}

// handleIdPSSOContinue answers a pending sign-on from the browser session, or
// sends the browser to sign in.
func (s *Service) handleIdPSSOContinue(c *gin.Context) {
	handle := c.Query("request")
	pending := s.pendingSAMLSignOn(c, handle)
	if pending == nil {
		return
	}
	s.trimSAMLBrowserCookies(c, handle)
	sp := s.samlSignOnTarget(c, pending)
	if sp == nil {
		return
	}
	ctx := c.Request.Context()
	acr, ok := samlRequestedAuthn(pending.Classes, pending.Comparison)
	if !ok {
		s.denySAMLSignOn(c, sp, pending, "", "authn_context_unsupported", samlStatusResponder, samlStatusNoAuthnContext)
		return
	}
	params := map[string]string{
		"client_id":     samlClientID(sp.ID),
		"redirect_uri":  s.samlBaseURL(ctx) + "/saml/idp/sso/resume",
		"response_type": "code",
		"scope":         "openid profile email",
		"state":         handle,
		paramACRValues:  acr,
	}
	var prompt authorizePrompt
	switch {
	case pending.IsPassive:
		prompt, params["prompt"] = authorizePrompt{None: true}, "none"
	case pending.ForceAuthn:
		prompt, params["prompt"] = authorizePrompt{Login: true}, "login"
	}

	// The same answer /oauth/authorize gives from a browser session. It is
	// held back, because a refusal goes to the service provider as a SAML
	// status and not to the browser as JSON.
	real := c.Writer
	held := &heldResponse{ResponseWriter: real, header: http.Header{}}
	c.Writer = held
	answered := s.authorizeFromBrowserSession(c, params, prompt, 0, false)
	c.Writer = real

	if answered && held.status == http.StatusForbidden {
		held.copyCookies(real)
		s.denySAMLSignOn(c, sp, pending, "", "access_denied", samlStatusResponder, samlStatusRequestDenied)
		return
	}
	if answered {
		held.writeTo(real)
		return
	}
	held.copyCookies(real)
	if pending.IsPassive {
		s.denySAMLSignOn(c, sp, pending, "", "no_passive", samlStatusResponder, samlStatusNoPassive)
		return
	}
	loginSession := GenerateRandomToken(32)
	data, err := json.Marshal(params)
	if err == nil {
		err = s.redis.Client.Set(ctx, "login_session:"+loginSession, data, samlPendingTTL).Err()
	}
	target := loginRedirectURL(s.loginURL(), loginSession, params[resumeHintKey] == "1")
	if err != nil || target == "" {
		s.samlRefuse(c, http.StatusServiceUnavailable, "Sign-on is temporarily unavailable")
		return
	}
	c.Redirect(http.StatusFound, target)
}

// handleIdPSSOResume is where the sign-in returns: with an authorization code,
// or with the error /oauth/authorize would give a relying party.
func (s *Service) handleIdPSSOResume(c *gin.Context) {
	handle := c.Query("state")
	pending := s.pendingSAMLSignOn(c, handle)
	if pending == nil {
		return
	}
	ctx := c.Request.Context()
	// Once. A second arrival, or two at once, find nothing.
	if n, err := s.redis.Client.Del(ctx, samlPendingPrefix+handle).Result(); err != nil || n != 1 {
		s.samlRefuse(c, http.StatusBadRequest,
			"This sign-on has expired, was already used or was started in another browser. Start again from the application.")
		return
	}
	http.SetCookie(c.Writer, s.samlBrowserCookie(c, handle, "", -1))
	sp := s.samlSignOnTarget(c, pending)
	if sp == nil {
		return
	}

	if code := c.Query("error"); code != "" {
		status := samlStatusAuthnFailed
		switch {
		case code == "access_denied":
			status = samlStatusRequestDenied
		case code == errUnmetAuthnRequired:
			status = samlStatusNoAuthnContext
		case pending.IsPassive:
			status = samlStatusNoPassive
		}
		s.denySAMLSignOn(c, sp, pending, "", "sign_in_refused", samlStatusResponder, status)
		return
	}

	userID, sessionID, err := s.redeemSAMLCode(ctx, c.Query("code"), handle, sp.ID)
	if err != nil {
		s.logger.Warn("SAML sign-on: the sign-in could not be confirmed", zap.Error(err))
		s.logAuditEvent(ctx, "authentication", "saml_idp", pending.action(), "failure",
			"", c.ClientIP(), sp.EntityID, "service_provider", map[string]interface{}{"reason": "sign_in_not_confirmed", "sp_entity_id": sp.EntityID})
		s.samlRefuse(c, http.StatusBadRequest, "The sign-in could not be confirmed. Start again from the application.")
		return
	}
	s.answerSAMLSignOn(c, sp, pending, userID, sessionID)
}

// redeemSAMLCode spends the authorization code the sign-in ended in and says
// which session it came from. Only a code minted for this pending sign-on of
// this provider counts.
func (s *Service) redeemSAMLCode(ctx context.Context, code, handle, spID string) (userID, sessionID string, err error) {
	if code == "" || !isValidBase64URLToken(code) {
		return "", "", errors.New("no authorization code")
	}
	authCode, err := s.ConsumeAuthorizationCode(ctx, code)
	if err != nil {
		return "", "", fmt.Errorf("authorization code: %w", err)
	}
	if authCode.ClientID != samlClientID(spID) || authCode.State != handle ||
		authCode.RedirectURI != s.samlBaseURL(ctx)+"/saml/idp/sso/resume" {
		return "", "", errors.New("the authorization code belongs to another request")
	}
	sessionID, err = s.redis.Client.GetDel(ctx, "authcode_session:"+code).Result()
	if err != nil {
		return "", "", fmt.Errorf("the code names no session: %w", err)
	}
	return authCode.UserID, sessionID, nil
}

// answerSAMLSignOn builds and sends the Response for a signed-in person.
func (s *Service) answerSAMLSignOn(c *gin.Context, sp *SAMLServiceProvider, pending *samlPendingSignOn, userID, sessionID string) {
	ctx := c.Request.Context()
	org, err := orgctx.From(ctx)
	if err != nil {
		writeServerOrUnavailable(c, err)
		return
	}
	user := &SAMLUser{ID: userID, SessionIndex: "_" + strings.ReplaceAll(uuid.New().String(), "-", "")}
	// The session must be live, and the person still allowed to sign in.
	err = s.db.Pool.QueryRow(ctx, `
		SELECT s.started_at, COALESCE(u.email, ''), COALESCE(u.first_name, ''), COALESCE(u.last_name, '')
		  FROM sessions s JOIN users u ON u.id = s.user_id AND u.org_id = s.org_id
		 WHERE s.id = $1 AND s.user_id = $2 AND s.org_id = $3 AND u.enabled = true
		   AND COALESCE(s.revoked, false) = false AND s.expires_at > NOW()`,
		sessionID, userID, org.ID).Scan(&user.AuthnInstant, &user.Email, &user.FirstName, &user.LastName)
	if errors.Is(err, pgx.ErrNoRows) {
		s.denySAMLSignOn(c, sp, pending, userID, "session_ended", samlStatusResponder, samlStatusAuthnFailed)
		return
	}
	if err != nil {
		writeServerOrUnavailable(c, err)
		return
	}
	// ForceAuthn: the sign-in has to be one made for this request. The
	// allowance covers the database clock differing from ours.
	if pending.ForceAuthn && user.AuthnInstant.Before(pending.Created.Add(-10*time.Second)) {
		s.denySAMLSignOn(c, sp, pending, userID, "force_authn_not_met", samlStatusResponder, samlStatusAuthnFailed)
		return
	}
	assurance, err := s.loadSessionAssurance(ctx, sessionID)
	if err != nil {
		writeServerOrUnavailable(c, err)
		return
	}
	class, ok := samlAnswerAuthnContext(assurance, pending.Classes, pending.Comparison)
	if !ok {
		s.denySAMLSignOn(c, sp, pending, userID, "authn_context_unmet", samlStatusResponder, samlStatusNoAuthnContext)
		return
	}
	user.AuthnContextClass = class
	user.DisplayName = strings.TrimSpace(user.FirstName + " " + user.LastName)
	user.Groups = s.getUserGroups(ctx, userID)
	user.Roles = s.getUserRoles(ctx, userID)

	response, nameID, nameIDFormat, err := s.buildSAMLResponseForUser(user, sp, pending.authnRequest())
	if err != nil {
		s.logger.Error("Failed to build SAML Response", zap.Error(err))
		s.logAuditEvent(ctx, "authentication", "saml_idp", pending.action(), "failure",
			userID, c.ClientIP(), sp.EntityID, "service_provider", map[string]interface{}{"reason": "response_build_failed", "sp_entity_id": sp.EntityID})
		s.samlRefuse(c, http.StatusInternalServerError, "Failed to build SAML Response")
		return
	}
	// Record the SAML session so SP-initiated SLO can locate it. Failure here
	// degrades SLO but must not fail SSO.
	if err := s.recordSAMLSession(ctx, userID, sp.ID, sp.EntityID, user.SessionIndex, nameID, nameIDFormat, sessionID); err != nil {
		s.logger.Warn("Failed to record SAML session for SLO",
			zap.String("user_id", userID), zap.String("sp_entity_id", sp.EntityID), zap.Error(err))
	}
	s.logAuditEvent(ctx, "authentication", "saml_idp", pending.action(), "success",
		userID, c.ClientIP(), sp.EntityID, "service_provider",
		map[string]interface{}{
			"sp_entity_id":  sp.EntityID,
			"sp_name":       sp.Name,
			"request_id":    pending.RequestID,
			"session_index": user.SessionIndex,
		})
	s.sendSAMLResponseToSP(c, sp.ACSURL, response, pending.RelayState)
}

// denySAMLSignOn refuses a sign-on. A service provider that sent a request is
// answered with a signed status at its registered ACS URL; an IdP-initiated
// sign-on has no request to answer, so the person gets a page.
func (s *Service) denySAMLSignOn(c *gin.Context, sp *SAMLServiceProvider, pending *samlPendingSignOn, userID, reason, status, detail string) {
	ctx := c.Request.Context()
	// A refusal is the sign-on's one answer: what was kept goes.
	if pending.handle != "" {
		if err := s.redis.Client.Del(ctx, samlPendingPrefix+pending.handle).Err(); err != nil {
			s.samlRefuse(c, http.StatusServiceUnavailable, "Sign-on is temporarily unavailable")
			return
		}
	}
	s.logAuditEvent(ctx, "authentication", "saml_idp", pending.action(), "failure",
		userID, c.ClientIP(), sp.EntityID, "service_provider",
		map[string]interface{}{"reason": reason, "sp_entity_id": sp.EntityID, "request_id": pending.RequestID})
	if pending.RequestID == "" {
		s.samlRefuse(c, http.StatusForbidden, "You cannot sign in to this application.")
		return
	}
	response, err := s.buildSAMLStatusResponse(sp.ACSURL, pending.RequestID, status, detail)
	if err != nil {
		s.logger.Error("Failed to build SAML status Response", zap.Error(err))
		s.samlRefuse(c, http.StatusInternalServerError, "Failed to build SAML Response")
		return
	}
	s.sendSAMLResponseToSP(c, sp.ACSURL, response, pending.RelayState)
}

// buildSAMLStatusResponse is a signed Response that carries a status and no
// assertion.
func (s *Service) buildSAMLStatusResponse(acsURL, inResponseTo, status, detail string) (string, error) {
	doc := etree.NewDocument()
	root := doc.CreateElement("samlp:Response")
	for _, a := range [][2]string{
		{"xmlns:samlp", SAMLProtocolNamespace}, {"xmlns:saml", SAMLAssertionNamespace},
		{"ID", "_" + uuid.New().String()}, {"Version", "2.0"},
		{"IssueInstant", time.Now().UTC().Format(time.RFC3339)},
		{"Destination", acsURL}, {"InResponseTo", inResponseTo},
	} {
		root.CreateAttr(a[0], a[1])
	}
	root.CreateElement("saml:Issuer").SetText(s.issuer)
	code := root.CreateElement("samlp:Status").CreateElement("samlp:StatusCode")
	code.CreateAttr("Value", status)
	code.CreateElement("samlp:StatusCode").CreateAttr("Value", detail)

	signing, err := s.samlSigningContext()
	if err != nil {
		return "", err
	}
	if err := signEnvelopedInPlace(signing, root); err != nil {
		return "", err
	}
	return doc.WriteToString()
}

// --- what the browser sees ---------------------------------------------------

// samlPostScript submits the form. The page's policy admits this script and no
// other; the service's default policy admits none, which would leave the
// person looking at a hidden form.
const samlPostScript = "document.getElementById('saml-post').submit()"

var samlPostCSP = func() string {
	sum := sha256.Sum256([]byte(samlPostScript))
	return "default-src 'none'; script-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) +
		"'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'"
}()

type samlPageText struct{ lang, signingIn, proceed, refused string }

func samlText(c *gin.Context) samlPageText {
	if logoutText(c).Lang == "tr" {
		return samlPageText{"tr", "Oturumunuz açılıyor...", "Devam et", "Oturum açılamadı"}
	}
	return samlPageText{"en", "Signing you in...", "Continue", "Sign-on failed"}
}

const samlPageStyle = `<style>body{font-family:system-ui,sans-serif;background:#f3f4f6;color:#111827;margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center}main{background:#fff;border-radius:8px;padding:32px;max-width:360px;margin:16px;text-align:center}button{padding:10px 24px;border:0;border-radius:6px;background:#1d4ed8;color:#fff;font-size:16px;cursor:pointer}</style>`

// sendSAMLResponseToSP posts a SAML Response to the provider's ACS URL from
// the person's browser. acsURL is the registered one.
func (s *Service) sendSAMLResponseToSP(c *gin.Context, acsURL, samlResponse, relayState string) {
	text := samlText(c)
	var page bytes.Buffer
	page.WriteString(`<!DOCTYPE html><html lang="` + text.lang + `"><head><meta charset="utf-8"><title>` + text.signingIn + `</title>`)
	page.WriteString(samlPageStyle)
	page.WriteString(`</head><body><main><h1>` + text.signingIn + `</h1>`)
	page.WriteString(`<form id="saml-post" method="POST" action="` + html.EscapeString(acsURL) + `">`)
	page.WriteString(`<input type="hidden" name="SAMLResponse" value="` + html.EscapeString(base64.StdEncoding.EncodeToString([]byte(samlResponse))) + `" />`)
	page.WriteString(`<input type="hidden" name="RelayState" value="` + html.EscapeString(relayState) + `" />`)
	page.WriteString(`<button type="submit">` + text.proceed + `</button></form>`)
	page.WriteString(`</main><script>` + samlPostScript + `</script></body></html>`)

	c.Header("Cache-Control", "no-store")
	c.Header("Pragma", "no-cache")
	c.Header("Content-Security-Policy", samlPostCSP)
	c.Data(http.StatusOK, "text/html; charset=utf-8", page.Bytes())
}

// samlRefuse answers a sign-on that cannot be answered to the service
// provider: a page for a browser, {"error": ...} for anything else.
func (s *Service) samlRefuse(c *gin.Context, status int, message string) {
	c.Header("Cache-Control", "no-store")
	if !strings.Contains(c.GetHeader("Accept"), "text/html") {
		c.JSON(status, gin.H{"error": message})
		return
	}
	text := samlText(c)
	c.Header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")
	c.Data(status, "text/html; charset=utf-8", []byte(`<!DOCTYPE html><html lang="`+text.lang+
		`"><head><meta charset="utf-8"><title>`+text.refused+`</title>`+samlPageStyle+
		`</head><body><main><h1>`+text.refused+`</h1><p>`+html.EscapeString(message)+`</p></main></body></html>`))
}

// heldResponse keeps a handler's answer until the caller has decided whether
// to send it.
type heldResponse struct {
	gin.ResponseWriter
	header http.Header
	status int
	body   bytes.Buffer
}

func (h *heldResponse) Header() http.Header  { return h.header }
func (h *heldResponse) WriteHeader(code int) { h.status = code }
func (h *heldResponse) WriteHeaderNow()      {}
func (h *heldResponse) Status() int {
	if h.status == 0 {
		return http.StatusOK
	}
	return h.status
}
func (h *heldResponse) Written() bool                     { return false }
func (h *heldResponse) Size() int                         { return h.body.Len() }
func (h *heldResponse) Write(b []byte) (int, error)       { return h.body.Write(b) }
func (h *heldResponse) WriteString(v string) (int, error) { return h.body.WriteString(v) }

// copyCookies keeps the cookie changes of an answer that is not sent.
func (h *heldResponse) copyCookies(w gin.ResponseWriter) {
	for _, v := range h.header.Values("Set-Cookie") {
		w.Header().Add("Set-Cookie", v)
	}
}

func (h *heldResponse) writeTo(w gin.ResponseWriter) {
	for k, v := range h.header {
		for _, one := range v {
			w.Header().Add(k, one)
		}
	}
	w.WriteHeader(h.Status())
	_, _ = w.Write(h.body.Bytes())
	w.WriteHeaderNow()
}
