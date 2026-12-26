package oauth

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/logsafe"
	"github.com/openidx/openidx/internal/identity"
)

// A PASSWORD SOMEONE ELSE CHOSE IS GOOD FOR ONE SIGN-IN.
//
// password_must_change was stored, and read by nobody: a password an
// administrator set stayed good for as long as its owner left it. A sign-in
// that used the password now stops, once everything else is proven, until the
// person chooses a new one. A passkey, a sign-in link or a provider does not
// use the password, so those are not asked.

const passwordChangePrefix = "password_change:"

// passwordChangeStops holds a finished sign-in whose password must be changed.
// It returns true when it has written the response.
func (s *Service) passwordChangeStops(c *gin.Context, userID string, oauthParams map[string]string, done finishedSignIn) bool {
	if !slices.Contains(done.methods, "pwd") {
		return false
	}
	ctx := c.Request.Context()
	must, err := s.identityService.MustChangePassword(ctx, userID)
	if err == nil && !must {
		return false
	}
	var held string
	if err == nil {
		held, err = s.holdSignIn(ctx, passwordChangePrefix, userID, oauthParams, done)
	}
	if err != nil {
		s.logger.Error("the sign-in could not be held for a password change", zap.Error(err))
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"error":             ErrorTemporarilyUnavailable,
			"error_description": "The sign-in could not be completed. Try again in a moment.",
		})
		return true
	}
	c.JSON(http.StatusOK, gin.H{"password_change_required": true, "password_change_session": held})
	return true
}

// handleLoginChangePassword is POST /oauth/login/change-password: the new
// password of a held sign-in, which it then completes. A refused password
// leaves the sign-in held, for another try.
func (s *Service) handleLoginChangePassword(c *gin.Context) {
	var req struct {
		Session string `json:"password_change_session" binding:"required"`
		Current string `json:"current_password" binding:"required"`
		New     string `json:"new_password" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "error_description": "The current and the new password are required."})
		return
	}
	expired := func() {
		c.JSON(http.StatusBadRequest, gin.H{"error": "login_session_expired", "error_description": "Login session has expired. Please sign in again."})
	}
	refuse := func(why string) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "password_change_refused", "error_description": why})
	}

	ctx := c.Request.Context()
	key := passwordChangePrefix + req.Session
	raw, err := s.redis.Client.Get(ctx, key).Result()
	var oauthParams map[string]string
	if err != nil || json.Unmarshal([]byte(raw), &oauthParams) != nil || oauthParams[pendingUserID] == "" {
		expired()
		return
	}
	userID := oauthParams[pendingUserID]
	if req.New == req.Current {
		refuse("Choose a password different from the current one.")
		return
	}

	// No session is kept: whoever else knew the old password may hold one.
	warnings, err := s.identityService.ChangeOwnPassword(identity.ContextWithActor(ctx, userID, c.ClientIP()),
		userID, req.Current, req.New, "")
	var refused *identity.PasswordChangeError
	if errors.As(err, &refused) {
		refuse(refused.Message)
		return
	}
	if err != nil {
		writeServerOrUnavailable(c, err)
		return
	}
	if len(warnings) > 0 {
		s.logger.Warn("the password was changed at sign-in, but not everything followed",
			logsafe.String("user_id", userID), zap.Strings("warnings", warnings))
	}

	// The held sign-in completes once.
	if n, err := s.redis.Client.Del(ctx, key).Result(); err != nil || n == 0 {
		expired()
		return
	}
	s.completeHeldSignIn(c, userID, oauthParams)
}
