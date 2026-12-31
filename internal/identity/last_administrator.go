package identity

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/openidx/openidx/internal/jitgrant"
)

// writeLastAdministrator answers 409 when err refuses a change that would leave
// the organization without an administrator, and reports whether it did.
func writeLastAdministrator(c *gin.Context, err error) bool {
	if !errors.Is(err, jitgrant.ErrLastAdministrator) {
		return false
	}
	c.JSON(http.StatusConflict, gin.H{"error": jitgrant.ErrLastAdministrator.Error(), "code": "last_administrator"})
	return true
}
