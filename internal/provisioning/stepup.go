package provisioning

import (
	"github.com/gin-gonic/gin"

	"github.com/openidx/openidx/internal/common/middleware"
)

// adminStepUp is the MFA-freshness gate (STEPUP_GATE, middleware.RequireFreshMFA)
// that admin-api mounts on every admin write, on this service's: provisioning
// rules, outbound SCIM targets and the SCIM server. With the gate off it makes
// no query; reads and machine credentials are never gated.
func (s *Service) adminStepUp() gin.HandlerFunc {
	cfg := middleware.StepUpConfig{Source: "provisioning"}
	if s.config != nil {
		cfg.Gate, cfg.MaxAge = s.config.StepUpGate, s.config.StepUpMaxAge
	}
	return middleware.RequireFreshMFA(s.db, cfg, middleware.UnifiedStepUpRecorder(s.db, s.logger), s.logger)
}
