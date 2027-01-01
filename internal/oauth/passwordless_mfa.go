package oauth

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/identity"
)

// passwordlessNeedsMore decides whether a passkey or QR sign-in may complete
// for userID now. It asks evaluateMFA, the password login's decision, so a
// policy or the risk engine binds whichever way a person signs in. It returns
// true when it has answered the request itself: with the same second-factor or
// enrollment answer the password login gives, or with a refusal.
//
// verifiedPasskey is a passkey whose authenticator also verified the person.
// That is two factors already, so it is challenged further only by a policy
// that names methods and does not name passkeys.
func (s *Service) passwordlessNeedsMore(c *gin.Context, userID string, oauthParams map[string]string, firstFactor string, verifiedPasskey bool) bool {
	ctx := c.Request.Context()
	clientIP, userAgent := c.ClientIP(), c.GetHeader("User-Agent")
	refuse := func(status int, code, description string) bool {
		s.logAuditEvent(ctx, "authentication", "security", "passwordless_login", "failure",
			userID, clientIP, userID, "user", map[string]interface{}{"method": firstFactor, "reason": code})
		c.JSON(status, gin.H{"error": code, "error_description": description})
		return true
	}
	unavailable := func() bool {
		c.Header("Retry-After", "30")
		return refuse(http.StatusServiceUnavailable, ErrorTemporarilyUnavailable,
			"The sign-in policy could not be evaluated. Try again in a moment.")
	}

	user, err := s.identityService.GetUser(ctx, userID)
	if err != nil || user == nil {
		s.logger.Warn("Passwordless sign-in: the user could not be loaded; refusing", zap.Error(err))
		return unavailable()
	}
	if !user.Enabled {
		return refuse(http.StatusForbidden, "access_denied", "user_inactive")
	}

	var fingerprint string
	var deviceTrusted bool
	if s.riskService != nil {
		fingerprint = s.riskService.ComputeDeviceFingerprint(clientIP, userAgent)
		deviceTrusted = s.riskService.IsDeviceTrusted(ctx, userID, fingerprint)
		// The password sign-in asks the same question; see handleLogin.
		if s.deviceTrustGateBlocks(oauthParams["client_id"], deviceTrusted) {
			deviceID, _, _ := s.riskService.RegisterDevice(ctx, userID, fingerprint, clientIP, userAgent, "")
			if !s.requestDeviceTrust(ctx, userID, deviceID, fingerprint, clientIP, userAgent) {
				return refuse(http.StatusForbidden, "device_not_trusted", deviceNotTrustedMessage)
			}
			deviceTrusted = true
		}
	}
	ev := s.evaluateMFA(ctx, user, clientIP, userAgent, fingerprint, "", deviceTrusted, 0, nil,
		identity.SignInContext{ClientID: oauthParams["client_id"]})
	if ev.Undecidable {
		return unavailable()
	}
	if verifiedPasskey && (len(ev.RequiredMethods) == 0 || slices.Contains(ev.RequiredMethods, "webauthn")) {
		return false
	}
	if ev.GraceBegan {
		s.auditMFAGrace(ctx, userID, clientIP, "mfa_grace_started", "success", ev)
	}
	if ev.EnrollmentDue != nil {
		if due, err := json.Marshal(ev.EnrollmentDue); err == nil {
			oauthParams[paramMFAEnrollmentDue] = string(due)
		}
	}
	oauthParams[paramFirstFactor] = firstFactor

	switch {
	case ev.Challenge:
		methods := narrowMFAMethodsForACR(oauthParams, ev.Methods)
		if firstFactor == "hwk" {
			// The same key again would prove possession twice, not two factors.
			methods = slices.DeleteFunc(slices.Clone(methods), func(m string) bool { return m == "webauthn" })
		}
		// "swk" is a phone's QR approval, which rests on that phone's token:
		// a push after it has to prove the device.
		if firstFactor == "swk" {
			oauthParams[paramRequireDeviceProof] = "1"
			if !s.hasProvenPush(ctx, userID) {
				methods = slices.DeleteFunc(slices.Clone(methods), func(m string) bool { return m == "push" })
			}
		}
		if len(methods) == 0 {
			return refuse(http.StatusForbidden, "mfa_required",
				"This passkey did not check your PIN or biometric. Sign in with your password, then use the passkey as the second factor.")
		}
		mfaSession, err := s.createMFASession(ctx, userID, oauthParams, ev.RiskScore, fingerprint, "", methods)
		if err != nil {
			writeServerOrUnavailable(c, err)
			return true
		}
		body := gin.H{
			"mfa_required":      true,
			"mfa_session":       mfaSession,
			"mfa_methods":       methods,
			"risk_score":        ev.RiskScore,
			"risk_level":        ev.RiskLevel,
			"risk_factors":      ev.RiskFactors,
			"device_trusted":    deviceTrusted,
			"can_trust_browser": !ev.BrowserTrusted,
		}
		if ev.EnrollmentDue != nil {
			body["mfa_enrollment_due"] = ev.EnrollmentDue
		}
		if ev.PushUnseen != nil {
			body["mfa_push_unseen"] = ev.PushUnseen
		}
		c.JSON(http.StatusOK, body)
		return true
	case ev.EnrollmentRequired:
		if session, methods, ok := s.offerInlineEnrollment(ctx, user, oauthParams, ev, firstFactor); ok {
			s.auditMFAGrace(ctx, userID, clientIP, "mfa_enrollment_required", "enroll", ev)
			c.JSON(http.StatusOK, gin.H{"mfa_enrollment_required": true, "enroll_session": session, "methods": methods})
			return true
		}
		s.auditMFAGrace(ctx, userID, clientIP, "mfa_enrollment_required", "failure", ev)
		return refuse(http.StatusForbidden, "mfa_enrollment_required",
			"Your organization requires one of these sign-in methods: "+strings.Join(ev.RequiredMethods, ", ")+
				". Ask an administrator for a bypass code, sign in with your password and add one.")
	case ev.DenyAccess:
		return refuse(http.StatusForbidden, "high_risk_login", "This sign-in was refused because of its risk.")
	}
	return false
}

// redirectForConsent sends a browser that signed in through a redirect (single
// sign-on, a magic link) to the consent screen when the application asks for
// consent the user has not given. The login page shows that screen, and
// resumes the request from the browser session just set. It returns true when
// it has answered the request.
//
// A native client completes its own sign-in and has no such page.
func (s *Service) redirectForConsent(c *gin.Context, oauthParams map[string]string, userID, sessionID string) bool {
	ctx := c.Request.Context()
	if s.nativeClient(ctx, oauthParams["client_id"]) != nil {
		return false
	}
	required, err := s.consentRequired(ctx, oauthParams["client_id"], userID, oauthParams["scope"])
	if err != nil {
		writeServerOrUnavailable(c, err)
		return true
	}
	if !required {
		return false
	}
	if sessionID == "" {
		ssoRefuse(c, externalErrUnavailable, "")
		return true
	}
	stash := make(map[string]string, len(oauthParams))
	for k, v := range oauthParams {
		switch k {
		// The person has just signed in, which is what these two ask for.
		case "session_id", "prompt", "max_age":
		default:
			stash[k] = v
		}
	}
	stash[resumeHintKey] = "1"
	raw, err := json.Marshal(stash)
	if err != nil {
		writeServerOrUnavailable(c, err)
		return true
	}
	login := GenerateRandomToken(32)
	if err := s.redis.Client.Set(ctx, "login_session:"+login, string(raw), 10*time.Minute).Err(); err != nil {
		writeServerOrUnavailable(c, err)
		return true
	}
	s.setBrowserSessionCookie(c, sessionID)
	c.Redirect(http.StatusFound, "/login?"+url.Values{"login_session": {login}, "resume": {"1"}}.Encode())
	return true
}
