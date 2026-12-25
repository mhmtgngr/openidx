package middleware

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/revocation"
)

// RefuseRevokedTokens refuses a bearer token that was revoked, or whose user
// had every token revoked (password reset, disabled account, sign out
// everywhere). A signature stays valid until the token expires, so verifying
// it does not answer this question.
//
// The claims are read without verifying them: the answer can only refuse, and
// the authentication middleware still verifies the token. Anything that is not
// a JWT (an API key, an internal service token) passes to that middleware.
// When Redis cannot answer, the request is refused; see
// revocation.IsAccessTokenRevoked.
//
// It never calls c.Next, so it can run inside another handler.
func RefuseRevokedTokens(client redis.UniversalClient, logger *zap.Logger) gin.HandlerFunc {
	parser := jwt.NewParser()
	return func(c *gin.Context) {
		scheme, token, ok := strings.Cut(c.GetHeader("Authorization"), " ")
		if !ok || !strings.EqualFold(scheme, "bearer") {
			return
		}
		claims := jwt.MapClaims{}
		if _, _, err := parser.ParseUnverified(token, claims); err != nil {
			return
		}
		var at revocation.IssuedAt
		if iat, ok := claims["iat"].(float64); ok {
			at.Seconds = int64(iat)
		}
		if us, ok := claims[revocation.GrantedAtClaim].(float64); ok && us > 0 {
			at.GrantedMicros = int64(us)
		}
		sub, _ := claims["sub"].(string)
		revoked, err := revocation.IsAccessTokenRevoked(c.Request.Context(), client, token, sub, at)
		if err != nil {
			logger.Error("Cannot check whether a token was revoked", zap.Error(err))
			c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "token status unavailable"})
			return
		}
		if revoked {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "token revoked"})
		}
	}
}
