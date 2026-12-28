package middleware

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/revocation"
)

const revocationRecordKey = "openidx.revocation_record"

type revocationRecord struct {
	client redis.UniversalClient
	logger *zap.Logger
}

// RevocationRecord gives the token verifiers of a router the Redis that holds
// what was revoked. Mount it before them; RefuseIfRevoked does the asking.
func RevocationRecord(client redis.UniversalClient, logger *zap.Logger) gin.HandlerFunc {
	record := revocationRecord{client: client, logger: logger}
	return func(c *gin.Context) { c.Set(revocationRecordKey, record) }
}

// TokenRevoked reports whether an access token was revoked, or its user had
// every token revoked (password reset, disabled account, sign out everywhere).
// A signature stays valid until the token expires, so every verifier asks this
// once it has verified the claims. An error means Redis could not answer, and
// the caller refuses the token; see revocation.IsAccessTokenRevoked.
//
// A router without RevocationRecord does not ask:
// TestEveryServiceAsksWhetherATokenWasRevoked keeps it mounted in each service.
func TokenRevoked(c *gin.Context, token string, claims map[string]interface{}) (bool, error) {
	value, _ := c.Get(revocationRecordKey)
	record, ok := value.(revocationRecord)
	if !ok {
		return false, nil
	}
	var at revocation.IssuedAt
	if iat, ok := claims["iat"].(float64); ok {
		at.Seconds = int64(iat)
	}
	if us, ok := claims[revocation.GrantedAtClaim].(float64); ok && us > 0 {
		at.GrantedMicros = int64(us)
	}
	at.SessionID, _ = claims["sid"].(string)
	sub, _ := claims["sub"].(string)
	revoked, err := revocation.IsAccessTokenRevoked(c.Request.Context(), record.client, token, sub, at)
	if err != nil {
		record.logger.Error("Cannot check whether a token was revoked", zap.Error(err))
	}
	return revoked, err
}

// RefuseIfRevoked answers a request whose token TokenRevoked refuses, and
// reports that it did.
func RefuseIfRevoked(c *gin.Context, token string, claims map[string]interface{}) bool {
	revoked, err := TokenRevoked(c, token, claims)
	switch {
	case err != nil:
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "token status unavailable"})
	case revoked:
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "token revoked"})
	default:
		return false
	}
	return true
}
