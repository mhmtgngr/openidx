package middleware

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/database"
	"github.com/openidx/openidx/internal/common/logsafe"
	"github.com/openidx/openidx/internal/common/orgctx"
)

// UnifiedStepUpRecorder is the StepUpRecorder of a service that does not link
// the access service's audit writer: it files the gate's decision in
// unified_audit_events, in the request's organization, where admin-api's own
// decisions are, so one query finds every administrative write that was
// refused or would have been.
func UnifiedStepUpRecorder(db *database.PostgresDB, logger *zap.Logger) StepUpRecorder {
	if logger == nil {
		logger = zap.NewNop()
	}
	return func(ctx context.Context, source, eventType, routeID, userID, actorIP string, details map[string]interface{}) error {
		if db == nil || db.Pool == nil {
			return errors.New("no database handle")
		}
		detailsJSON, err := json.Marshal(details)
		if err != nil {
			return err
		}
		orgID, resolved := orgctx.AuditOrgID(ctx)
		if !resolved {
			logger.Warn("step-up decision has no org context; filed under the primary organization",
				logsafe.String("source", source), logsafe.String("event_type", eventType))
		}
		_, err = db.Pool.Exec(ctx, `
			INSERT INTO unified_audit_events (id, org_id, source, event_type, route_id, user_id, actor_ip, details, created_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())
		`, uuid.New().String(), orgID, source, eventType, orNull(routeID), orNull(userID), actorIP, detailsJSON)
		return err
	}
}

// orNull keeps an absent id NULL: these columns are not all text, and an empty
// string is not a UUID.
func orNull(id string) *string {
	if id == "" {
		return nil
	}
	return &id
}
