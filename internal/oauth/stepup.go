// Package oauth - Step-up authentication handlers
// Provides mid-session re-authentication via step-up challenges, allowing
// applications to require additional verification for high-value operations.
package oauth

import (
	"context"
	"crypto/rsa"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/golang-jwt/jwt/v5"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/stepup"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/identity"

	"github.com/openidx/openidx/internal/common/logsafe"
)

// handleStepUpChallenge creates a step-up challenge for mid-session re-authentication.
// POST /oauth/stepup-challenge
func (s *Service) handleStepUpChallenge(c *gin.Context) {
	userID := c.GetString("user_id")
	sessionID := c.GetString("session_id")

	if userID == "" || sessionID == "" {
		c.JSON(http.StatusUnauthorized, gin.H{
			"error":             "unauthorized",
			"error_description": "valid session required for step-up authentication",
		})
		return
	}

	var req struct {
		Reason string `json:"reason"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		// Body is optional; default reason if missing or malformed
		req.Reason = ""
	}
	if req.Reason == "" {
		req.Reason = "manual"
	}

	ctx := c.Request.Context()

	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "server_error"})
		return
	}

	// Insert step-up challenge with 5-minute expiry
	var challengeID string
	var expiresAt time.Time
	err = s.db.Pool.QueryRow(ctx, `
		INSERT INTO stepup_challenges (id, user_id, session_id, reason, status, created_at, expires_at, org_id)
		VALUES (gen_random_uuid(), $1, $2, $3, 'pending', NOW(), NOW() + INTERVAL '5 minutes', $4)
		RETURNING id, expires_at`,
		userID, sessionID, req.Reason, org.ID,
	).Scan(&challengeID, &expiresAt)
	if err != nil {
		s.logger.Error("Failed to create step-up challenge",
			zap.String("user_id", userID),
			zap.Error(err),
		)
		c.JSON(http.StatusInternalServerError, gin.H{
			"error":             "server_error",
			"error_description": "failed to create step-up challenge",
		})
		return
	}

	// Determine available MFA methods from the real enrollment tables via the
	// identity service (mfa_totp, mfa_sms, mfa_email_otp, mfa_push_devices,
	// mfa_webauthn). The previous lookup read user_mfa_methods, a view that only
	// legacy SQL files defined and the migration runner never creates, so it
	// errored on every call and each challenge advertised an empty method list.
	// A lookup failure still yields an empty list — never a skipped step-up —
	// because verification below independently requires a real factor check.
	availableMethods := []string{}
	if s.identityService != nil {
		enrolled, mErr := s.identityService.GetUserMFAMethods(ctx, userID)
		if mErr != nil {
			s.logger.Warn("Failed to look up MFA methods for step-up",
				zap.String("user_id", logsafe.Clean(userID)),
				zap.Error(mErr),
			)
		} else {
			for _, m := range []string{"totp", "sms", "email", "push", "webauthn"} {
				if enrolled[m] && (m != "push" || s.pushCanStepUp(ctx, userID, sessionID)) {
					availableMethods = append(availableMethods, m)
				}
			}
		}
	}

	// If identity service is available, assess risk and filter methods accordingly
	if s.identityService != nil {
		lc := &identity.LoginContext{
			UserID:    userID,
			IPAddress: c.ClientIP(),
			UserAgent: c.GetHeader("User-Agent"),
		}
		assessment, riskErr := s.identityService.AssessLoginRisk(ctx, lc)
		if riskErr == nil && assessment != nil && len(assessment.AllowedMethods) > 0 {
			// Intersect available methods with risk-allowed methods
			allowedSet := make(map[string]bool)
			for _, m := range assessment.AllowedMethods {
				allowedSet[m] = true
			}
			filtered := []string{}
			for _, m := range availableMethods {
				if allowedSet[m] {
					filtered = append(filtered, m)
				}
			}
			availableMethods = filtered
		}
	}

	clientIP := c.ClientIP()
	s.logAuditEvent(c.Request.Context(), "authentication", "security", "step_up_challenge_created", "success",
		userID, clientIP, userID, "user",
		map[string]interface{}{"challenge_id": challengeID, "reason": req.Reason})

	c.JSON(http.StatusOK, gin.H{
		"challenge_id":      challengeID,
		"available_methods": availableMethods,
		"expires_at":        expiresAt.UTC().Format(time.RFC3339),
		"reason":            req.Reason,
	})
}

// handleStepUpVerify verifies a step-up challenge and issues a short-lived step-up token.
// POST /oauth/stepup-verify
func (s *Service) handleStepUpVerify(c *gin.Context) {
	userID := c.GetString("user_id")
	if userID == "" {
		c.JSON(http.StatusUnauthorized, gin.H{
			"error":             "unauthorized",
			"error_description": "valid session required",
		})
		return
	}

	var req struct {
		ChallengeID string `json:"challenge_id"`
		Method      string `json:"method"`
		Code        string `json:"code"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"error":             "invalid_request",
			"error_description": "invalid request body",
		})
		return
	}

	if req.ChallengeID == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"error":             "invalid_request",
			"error_description": "challenge_id is required",
		})
		return
	}

	ctx := c.Request.Context()

	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "server_error"})
		return
	}

	// Look up the challenge
	var challengeUserID, challengeSessionID, status, reason string
	var expiresAt time.Time
	err = s.db.Pool.QueryRow(ctx, `
		SELECT id, user_id, session_id, status, expires_at
		FROM stepup_challenges WHERE id = $1 AND org_id = $2`,
		req.ChallengeID, org.ID,
	).Scan(&req.ChallengeID, &challengeUserID, &challengeSessionID, &status, &expiresAt)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{
			"error":             "not_found",
			"error_description": "challenge not found",
		})
		return
	}

	// Validate user ownership
	if challengeUserID != userID {
		c.JSON(http.StatusForbidden, gin.H{
			"error":             "forbidden",
			"error_description": "challenge does not belong to current user",
		})
		return
	}

	// Validate status
	if status != "pending" {
		c.JSON(http.StatusBadRequest, gin.H{
			"error":             "invalid_request",
			"error_description": "challenge is not in pending state",
		})
		return
	}

	// Validate expiry
	if time.Now().After(expiresAt) {
		c.JSON(http.StatusBadRequest, gin.H{
			"error":             "expired",
			"error_description": "step-up challenge has expired",
		})
		return
	}

	// The submitted factor MUST actually verify before the challenge is
	// completed and a step-up token issued. Previously this handler marked the
	// challenge completed and minted a signed step_up JWT without ever checking
	// req.Code — any authenticated session could rubber-stamp a step-up.
	if req.Method == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"error":             "invalid_request",
			"error_description": "method is required",
		})
		return
	}
	verified, verifyErr := s.verifyStepUpFactor(ctx, userID, req.Method, req.Code, c.ClientIP(), c.GetHeader("User-Agent"))
	if verifyErr != nil || !verified {
		// Sanitize request-derived values before logging so a CR/LF in the body
		// cannot forge or split log entries (CWE-117 log injection).
		errMsg := ""
		if verifyErr != nil {
			errMsg = logsafe.Clean(verifyErr.Error())
		}
		s.logger.Warn("Step-up verification failed",
			zap.String("user_id", logsafe.Clean(userID)),
			zap.String("challenge_id", logsafe.Clean(req.ChallengeID)),
			zap.String("method", logsafe.Clean(req.Method)),
			zap.String("error", errMsg),
		)
		// Carry the caller's org into the detached write: audit_events is behind
		// the FORCE-RLS belt, and a bare context.Background both loses the
		// tenant (the row would fall back to the default org) and leaves
		// app.org_id empty, which the policy refuses outright.
		auditCtx := orgctx.With(context.Background(), orgctx.Org{ID: auditOrgID(c.Request.Context())})
		clientIP := c.ClientIP()
		go func() {
			ctx, cancel := context.WithTimeout(auditCtx, 5*time.Second)
			defer cancel()
			s.logAuditEvent(ctx, "authentication", "security", "step_up_failed", "failure",
				userID, clientIP, userID, "user",
				map[string]interface{}{"challenge_id": req.ChallengeID, "method": req.Method})
		}()
		c.JSON(http.StatusUnauthorized, gin.H{
			"error":             "invalid_mfa_code",
			"error_description": "verification failed",
		})
		return
	}

	// Retrieve the reason for the step-up token claims
	_ = s.db.Pool.QueryRow(ctx, `SELECT reason FROM stepup_challenges WHERE id = $1 AND org_id = $2`, req.ChallengeID, org.ID).Scan(&reason)

	// Mark challenge as completed now that the factor is verified
	_, err = s.db.Pool.Exec(ctx, `
		UPDATE stepup_challenges SET status = 'completed', completed_at = NOW() WHERE id = $1 AND org_id = $2`,
		req.ChallengeID, org.ID,
	)
	if err != nil {
		s.logger.Error("Failed to complete step-up challenge",
			zap.String("challenge_id", req.ChallengeID),
			zap.Error(err),
		)
		c.JSON(http.StatusInternalServerError, gin.H{
			"error":             "server_error",
			"error_description": "failed to complete step-up challenge",
		})
		return
	}

	// Record the fresh factor on the session itself. THIS is what gives
	// step-up an effect.
	//
	// Until v1.34.0 the only output of a successful step-up was the JWT minted
	// below, and nothing in the product ever asked for that JWT: no handler,
	// no middleware, no gate read it. A user could complete a challenge, be
	// told "verified", and find the action they were stepping up FOR just as
	// permitted or refused as before. Stamping sessions.mfa_verified_at (v186)
	// is what the freshness gate at PAM launch and admin writes reads, so
	// answering the challenge is now the thing that lets the caller through.
	//
	// Best-effort by design: the factor WAS verified, and refusing a verified
	// step-up because one UPDATE failed would deny the user the very thing
	// they just proved they were entitled to. A lost stamp means being asked
	// again, which is the safe direction to fail.
	if stampErr := stepup.Stamp(ctx, s.db, org.ID, challengeSessionID); stampErr != nil {
		s.logger.Warn("step-up verified but session freshness not recorded",
			zap.String("challenge_id", req.ChallengeID),
			zap.Error(stampErr))
	}

	// Generate a short-lived step-up JWT (5 minutes)
	signKid, signKey := s.signingKey()
	stepUpToken, err := generateStepUpToken(signKid, signKey, userID, reason, s.issuer)
	if err != nil {
		s.logger.Error("Failed to generate step-up token",
			zap.String("user_id", userID),
			zap.Error(err),
		)
		c.JSON(http.StatusInternalServerError, gin.H{
			"error":             "server_error",
			"error_description": "failed to generate step-up token",
		})
		return
	}

	clientIP := c.ClientIP()
	s.logAuditEvent(c.Request.Context(), "authentication", "security", "step_up_verified", "success",
		userID, clientIP, userID, "user",
		map[string]interface{}{"challenge_id": req.ChallengeID, "method": req.Method})

	c.JSON(http.StatusOK, gin.H{
		"status":        "verified",
		"challenge_id":  req.ChallengeID,
		"step_up_token": stepUpToken,
	})
}

// handleStepUpStatus checks the status of a step-up challenge.
// GET /oauth/stepup-status/:id
func (s *Service) handleStepUpStatus(c *gin.Context) {
	userID := c.GetString("user_id")
	if userID == "" {
		c.JSON(http.StatusUnauthorized, gin.H{
			"error":             "unauthorized",
			"error_description": "valid session required",
		})
		return
	}

	challengeID := c.Param("id")
	if challengeID == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"error":             "invalid_request",
			"error_description": "challenge id is required",
		})
		return
	}

	ctx := c.Request.Context()

	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "server_error"})
		return
	}

	var challengeUserID, status, reason string
	var expiresAt time.Time
	err = s.db.Pool.QueryRow(ctx, `
		SELECT user_id, status, reason, expires_at
		FROM stepup_challenges WHERE id = $1 AND org_id = $2`,
		challengeID, org.ID,
	).Scan(&challengeUserID, &status, &reason, &expiresAt)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{
			"error":             "not_found",
			"error_description": "challenge not found",
		})
		return
	}

	// Validate user ownership
	if challengeUserID != userID {
		c.JSON(http.StatusForbidden, gin.H{
			"error":             "forbidden",
			"error_description": "challenge does not belong to current user",
		})
		return
	}

	// If pending and expired, report as expired
	if status == "pending" && time.Now().After(expiresAt) {
		status = "expired"
	}

	c.JSON(http.StatusOK, gin.H{
		"challenge_id": challengeID,
		"status":       status,
		"expires_at":   expiresAt.UTC().Format(time.RFC3339),
		"reason":       reason,
	})
}

// sanitizeForLog strips CR/LF from user-supplied values before they are written
// to logs, preventing forged or split log entries (CWE-117 log injection).

// hasProvenPush reports whether push can raise this user's assurance: an error
// reads as no.
func (s *Service) hasProvenPush(ctx context.Context, userID string) bool {
	has, err := s.identityService.HasProvenPushDevice(ctx, userID)
	if err != nil {
		s.logger.Warn("could not check the user's push devices; push is not offered",
			zap.String("user_id", logsafe.Clean(userID)), zap.Error(err))
	}
	return has
}

// pushCanStepUp reports whether push can raise this session: not where a phone
// is all it was opened with (stepUpKeyVerification refuses it too).
func (s *Service) pushCanStepUp(ctx context.Context, userID, sessionID string) bool {
	a, err := s.loadSessionAssurance(ctx, sessionID)
	if err != nil {
		s.logger.Warn("could not read how the session was opened; push is not offered",
			zap.String("user_id", logsafe.Clean(userID)), zap.Error(err))
		return false
	}
	return keyOnlyFactor(a.Methods) != "swk" && s.hasProvenPush(ctx, userID)
}

// verifyStepUpFactor verifies an MFA factor for step-up authentication using the
// same verifiers as the primary login MFA flow (handleMFAVerify). It returns true
// only when the supplied credential is genuinely valid for the user, so a step-up
// token is never issued without a real second-factor check.
func (s *Service) verifyStepUpFactor(ctx context.Context, userID, method, code, clientIP, userAgent string) (bool, error) {
	switch method {
	case "totp":
		return s.identityService.VerifyTOTP(ctx, userID, code)
	case "backup":
		return s.identityService.VerifyBackupCode(ctx, userID, code)
	case "bypass":
		return s.identityService.VerifyBypassCode(ctx, userID, code, clientIP, userAgent)
	case "sms", "email":
		if err := s.identityService.VerifyOTP(ctx, userID, method, code); err != nil {
			return false, err
		}
		return true, nil
	case "webauthn":
		user, err := s.identityService.GetUser(ctx, userID)
		if err != nil {
			return false, err
		}
		parsed, err := protocol.ParseCredentialRequestResponseBody(strings.NewReader(code))
		if err != nil {
			return false, err
		}
		if _, err := s.identityService.FinishWebAuthnAuthentication(ctx, user.UserName, parsed); err != nil {
			return false, err
		}
		return true, nil
	case "push":
		challenge, err := s.identityService.GetPushMFAChallenge(ctx, code)
		if err != nil {
			return false, err
		}
		// The bearer raising the step-up can raise and answer a prompt itself,
		// so only an approval that proved the device counts.
		if challenge.UserID != userID || challenge.Status != "approved" || !challenge.DeviceProven ||
			time.Now().After(challenge.ExpiresAt) {
			return false, nil
		}
		return s.identityService.SpendPushMFAChallenge(ctx, challenge.ID, userID)
	default:
		return false, fmt.Errorf("unsupported MFA method: %s", method)
	}
}

// generateStepUpToken signs a five-minute step-up assertion with the key the
// service signs everything else with, under THAT key's kid. It used to stamp
// the legacy kid "openidx-key-1" as a literal while signing with whatever
// key was active, so on any install whose active key was not the legacy one
// -- every fresh install, and every install after its first rotation -- the
// token named a key that had not signed it, and a JWKS verifier would either
// fail to find the kid or find the wrong key. Nothing in the tree verified
// this token, which is why that was latent; it is still a token the product
// hands out, and a token that misnames its own key is wrong on its face.
func generateStepUpToken(kid string, privateKey *rsa.PrivateKey, userID, reason, issuer string) (string, error) {
	now := time.Now()
	claims := jwt.MapClaims{
		"sub":     userID,
		"step_up": true,
		"reason":  reason,
		"iss":     issuer,
		"iat":     now.Unix(),
		"exp":     now.Add(5 * time.Minute).Unix(),
	}

	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = kid
	return token.SignedString(privateKey)
}
