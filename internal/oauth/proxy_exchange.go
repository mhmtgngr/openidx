package oauth

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/openidx/openidx/internal/common/middleware"
)

// IsProxyCodeExchange returns the check that a request is access-service's own
// call to the token endpoint, which it proves with INTERNAL_SERVICE_TOKEN. The
// person's sign-in was already counted at the login endpoint, by their own
// address; the code being exchanged is single-use and bound to a verifier that
// access-service holds. Without a configured token nothing matches.
func IsProxyCodeExchange(token string) func(*gin.Context) bool {
	return func(c *gin.Context) bool {
		return c.Request.Method == http.MethodPost && c.Request.URL.Path == "/oauth/token" &&
			middleware.ValidInternalToken(c.GetHeader(middleware.InternalTokenHeader), token)
	}
}
