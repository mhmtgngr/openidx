package governance

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/openidx/openidx/internal/common/middleware"
)

// noStepUp are the governance writes an administrator makes as any signed-in
// user does, not with admin authority: their own access requests, and the
// evaluate routes, which change nothing. Every other write is gated, one added
// tomorrow included. Deciding a request or a review item grants or removes
// someone's access, so those are gated although ordinary approvers and
// reviewers, whom the gate does not concern, make them too.
var noStepUp = map[string]bool{
	http.MethodPost + " /api/v1/governance/requests":                true,
	http.MethodPost + " /api/v1/governance/requests/:id/cancel":     true,
	http.MethodPost + " /api/v1/governance/requests/:id/credential": true,
	http.MethodPost + " /api/v1/governance/requests/:id/return":     true,
	http.MethodPost + " /api/v1/governance/policies/:id/evaluate":   true,
	http.MethodPost + " /api/v1/governance/abac-policies/evaluate":  true,
}

// adminStepUp is the MFA-freshness gate (STEPUP_GATE, middleware.RequireFreshMFA)
// that admin-api mounts on every admin write, on this service's. With the gate
// off it makes no query; reads, machine credentials and callers without an
// admin role are never gated.
func (s *Service) adminStepUp() gin.HandlerFunc {
	cfg := middleware.StepUpConfig{Source: "governance"}
	if s.config != nil {
		cfg.Gate, cfg.MaxAge = s.config.StepUpGate, s.config.StepUpMaxAge
	}
	gate := middleware.RequireFreshMFA(s.db, cfg, middleware.UnifiedStepUpRecorder(s.db, s.logger), s.logger)
	return func(c *gin.Context) {
		if noStepUp[c.Request.Method+" "+c.FullPath()] {
			c.Next()
			return
		}
		gate(c)
	}
}
