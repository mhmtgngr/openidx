package middleware

import (
	"net/http"
	"slices"

	"github.com/gin-gonic/gin"
)

// CORSAllowlist lets pages of the listed origins read this service's answers.
// Unlike CORS it does not refuse a request from another origin: the browser
// keeps the answer from that page, and the service's own checks judge the
// request. A lone "*" lists every origin.
func CORSAllowlist(origins []string) gin.HandlerFunc {
	all := slices.Contains(origins, "*")
	return func(c *gin.Context) {
		h := c.Writer.Header()
		origin := c.GetHeader("Origin")
		if !all {
			h.Add("Vary", "Origin")
		}
		if all || (origin != "" && slices.Contains(origins, origin)) {
			if all {
				origin = "*"
			}
			h.Set("Access-Control-Allow-Origin", origin)
			h.Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
			h.Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		}
		if c.Request.Method == http.MethodOptions {
			c.AbortWithStatus(http.StatusNoContent)
			return
		}
		c.Next()
	}
}
