package access

// Request limits of the access service (design slice 3b): a limit per proxy
// session on an application host, and per client address on the /access/.auth/
// endpoints. Both are fixed windows in Redis, counted on the rate-limit
// database, and both apply only when the rate limiter is on
// (config.EnableRateLimit). A Redis error allows the request and is logged: the
// limiter does not refuse what it cannot count. The counters are keyed by a hash
// of the session, service account or address, never by the value itself.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

// Request limits per window. The design names no values: these are the
// maintainer's to set, and tests lower them.
var (
	// appSessionRequestLimit is how many requests one proxy session, one service
	// account, or one address of a route without sign-in may make per window.
	appSessionRequestLimit = 3000
	// appAuthRequestLimit is how many requests one client address may make to
	// the /access/.auth/ endpoints per window.
	appAuthRequestLimit = 120
	// appRateWindow is the length of the fixed window.
	appRateWindow = time.Minute
)

// countRequest counts one request under key in the current window and reports
// whether it is within limit. retryAfter is the whole seconds until the window
// ends, for the Retry-After header. A Redis error, or no rate-limit database,
// allows the request.
func (s *Service) countRequest(ctx context.Context, key string, limit int) (allowed bool, retryAfter int) {
	rdb := s.redis.RateLimitDB()
	if rdb == nil {
		return true, 0
	}
	windowSecs := int64(appRateWindow / time.Second)
	if windowSecs < 1 {
		windowSecs = 1
	}
	now := time.Now().Unix()
	counter := fmt.Sprintf("ratelimit:%s:%d", key, now/windowSecs)
	n, err := rdb.Incr(ctx, counter).Result()
	if err != nil {
		s.logger.Warn("the application rate limit could not count a request; it is allowed",
			zap.String("limit", key), zap.Error(err))
		return true, 0
	}
	if n == 1 {
		if err := rdb.Expire(ctx, counter, time.Duration(windowSecs+1)*time.Second).Err(); err != nil {
			s.logger.Warn("the application rate limit could not set a window's expiry", zap.Error(err))
		}
	}
	if n > int64(limit) {
		return false, int(windowSecs - now%windowSecs)
	}
	return true, 0
}

// refuseOverRequestLimit answers 429 and reports true when the request, counted
// under kind and id, is over limit. The limiter is off unless the configuration
// turns it on.
func (s *Service) refuseOverRequestLimit(c *gin.Context, kind, id string, limit int) bool {
	if s.config == nil || !s.config.EnableRateLimit {
		return false
	}
	sum := sha256.Sum256([]byte(id))
	allowed, retryAfter := s.countRequest(c.Request.Context(), kind+":"+hex.EncodeToString(sum[:6]), limit)
	if allowed {
		return false
	}
	c.Header("Retry-After", strconv.Itoa(retryAfter))
	c.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{"error": "rate limit exceeded", "code": "rate_limited"})
	return true
}

// OwnLimitPrefixes are the paths limitAuthRequests counts. The service router's
// general limit leaves them alone: it is lower and shared with the API, so it
// refused a sign-in before the limit written for signing in was reached.
func OwnLimitPrefixes() []string { return []string{"/access/.auth/"} }

// limitAuthRequests is the rate limit of the /access/.auth/ endpoints: per client
// address, before any of their handlers runs.
func (s *Service) limitAuthRequests(c *gin.Context) {
	if s.refuseOverRequestLimit(c, "appauth", c.ClientIP(), appAuthRequestLimit) {
		return
	}
	c.Next()
}
