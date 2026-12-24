package access

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/middleware"
)

// SIGN-OUT IS SERVED ON A HOST WHOSE ROUTE CANNOT BE READ.
//
// Ending a session needs the cookie and the session store, not the route. With
// the database down HostHandler cannot tell whose host a request is for and
// refuses it; a person who signs out then must still have the session ended,
// or the token keeps working once the database answers again.

// isSignOut reports whether r is the sign-out request.
func isSignOut(r *http.Request) bool {
	return r.Method == http.MethodPost && r.URL.Path == reservedPrefix+"logout"
}

// newSignOutChain serves sign-out and nothing else, behind the middleware of
// the application-host chain. handleLogout makes its own checks, the same
// origin among them.
func (s *Service) newSignOutChain(log *zap.Logger, chain ...gin.HandlerFunc) *gin.Engine {
	r := gin.New()
	middleware.ConfigureTrustedProxies(r, log)
	r.Use(applicationHSTS)
	r.Use(chain...)
	r.Use(middleware.ScrubRequestOnPanic)
	r.POST(reservedPrefix+"logout", s.handleLogout)
	return r
}
