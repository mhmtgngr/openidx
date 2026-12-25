package opa

import (
	"context"
	"time"

	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/config"
	"github.com/openidx/openidx/internal/common/health"
)

// RequireAtStart waits for the policy engine to answer with a decision when
// OPA is in the request path (ENABLE_OPA_AUTHZ). In production, with OPA
// enforcing, a service that would refuse every request does not start; otherwise
// it logs a warning and goes on, so that a late OPA does not crash-loop a
// development stack or an install that only observes.
func RequireAtStart(cfg *config.Config, log *zap.Logger) {
	if !cfg.EnableOPAAuthz || cfg.OPAURL == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	err := health.WaitForDependency(ctx, log, "opa", 10, 3*time.Second, NewClient(cfg.OPAURL, log).CheckPolicy)
	switch {
	case err == nil:
	case cfg.IsProduction() && cfg.OPADecides():
		log.Fatal("OPA has no usable policy at startup", zap.Error(err))
	default:
		log.Warn("OPA has no usable policy at startup; continuing", zap.Error(err))
	}
}
