package wsticket

import (
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
)

// Handler answers a request for a ticket: {"path": "<the socket's path>"}. It
// goes behind the authentication the socket itself has, and issues for the
// token that request carried. prefix is the part of the API the service serves.
func Handler(rdb func() *redis.Client, prefix string) gin.HandlerFunc {
	return func(c *gin.Context) {
		var body struct {
			Path string `json:"path" binding:"required"`
		}
		if err := c.ShouldBindJSON(&body); err != nil || len(body.Path) > MaxPath || !strings.HasPrefix(body.Path, prefix) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "path must be a WebSocket path under " + prefix})
			return
		}
		token, _ := strings.CutPrefix(c.GetHeader("Authorization"), "Bearer ")
		ticket, err := Issue(c.Request.Context(), rdb(), token, body.Path)
		if err != nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": ErrUnavailable.Error()})
			return
		}
		c.Header("Cache-Control", "no-store")
		c.JSON(http.StatusOK, gin.H{"ticket": ticket, "expires_in": int(TTL.Seconds())})
	}
}

// Refuse writes the answer to a handshake whose ticket did not redeem.
func Refuse(c *gin.Context, err error) {
	status := http.StatusUnauthorized
	msg := ErrInvalid.Error()
	if !errors.Is(err, ErrInvalid) {
		status, msg = http.StatusServiceUnavailable, ErrUnavailable.Error()
	}
	c.AbortWithStatusJSON(status, gin.H{"error": msg})
}
