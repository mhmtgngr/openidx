package middleware

import (
	"github.com/gin-gonic/gin"
)

// UseRecovery recovers a panic on a service's router. gin's recovery writes the
// request to the log in debug mode, and on a broken connection in every mode,
// masking Authorization alone. ScrubRequestOnPanic, directly inside it, empties
// the headers and the query while a panic unwinds, so no cookie, key or token
// is in that dump.
func UseRecovery(router gin.IRoutes) {
	router.Use(gin.Recovery(), ScrubRequestOnPanic)
}

// ScrubRequestOnPanic empties what a recovery's dump of a panicking request
// would write of its credentials: the headers and the query. Mount it directly
// inside the recovery. The panic goes on unchanged.
func ScrubRequestOnPanic(c *gin.Context) {
	returned := false
	defer func() {
		if !returned {
			clear(c.Request.Header)
			c.Request.RequestURI, c.Request.URL.RawQuery = "", ""
		}
	}()
	c.Next()
	returned = true
}
