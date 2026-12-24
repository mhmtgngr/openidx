package main

import (
	"github.com/gin-gonic/gin"

	"github.com/openidx/openidx/internal/access"
)

// useRecovery recovers a panic on the service's router. gin's recovery writes
// the request to the log in debug mode, and on a broken connection in every
// mode, masking Authorization alone. access.ScrubRequestOnPanic, directly
// inside it, empties the headers and the query while a panic unwinds, so no
// cookie, key or token is in that dump.
func useRecovery(router *gin.Engine) {
	router.Use(gin.Recovery(), access.ScrubRequestOnPanic())
}
