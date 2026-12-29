package access

import (
	"context"
	"encoding/json"
	"net"
	"strconv"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/logsafe"
	"github.com/openidx/openidx/internal/common/orgctx"
)

// pamHostTarget is the data of an entry's host.v1 config.
type pamHostTarget struct {
	Address  string `json:"address"`
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
}

type pamOverlayEntry struct {
	id, org, service, host string
	port                   int
}

// reconcilePamHostTargets points the host.v1 config of every PAM entry on the
// overlay at the address its row holds, and audits each one it changes. An
// entry whose address was edited before an edit moved the config still has the
// old one. A missing config is not created here, and a row's address that may
// not be reached is not written to the controller.
func (rec *ZitiReconciler) reconcilePamHostTargets(ctx context.Context, zm *ZitiManager) {
	rows, err := rec.db.Pool.Query(orgctx.WithBypassRLS(ctx),
		//orgscope:ignore install-wide Ziti reconcile; each row carries its own org_id, which every write below is bound to
		`SELECT id::text, org_id::text, ziti_service_name, COALESCE(hostname,''), COALESCE(port,0)
		   FROM pam_entries WHERE reach_mode = 'ziti' AND ziti_service_name IS NOT NULL`)
	if err != nil {
		rec.logger.Warn("reconcile: PAM host targets: entry query failed", zap.Error(err))
		return
	}
	var entries []pamOverlayEntry
	for rows.Next() {
		var e pamOverlayEntry
		if err := rows.Scan(&e.id, &e.org, &e.service, &e.host, &e.port); err != nil {
			rows.Close()
			rec.logger.Warn("reconcile: PAM host targets: scan failed", zap.Error(err))
			return
		}
		if isPamZitiServiceName(e.service) && e.host != "" && e.port != 0 {
			entries = append(entries, e)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		rec.logger.Warn("reconcile: PAM host targets: entry query failed", zap.Error(err))
		return
	}
	if len(entries) == 0 {
		return
	}
	configs, err := listAllPaged[struct {
		Name string          `json:"name"`
		Data json.RawMessage `json:"data"`
	}](zm, "configs")
	if err != nil {
		rec.logger.Warn("reconcile: PAM host targets: config list failed", zap.Error(err))
		return
	}
	held := map[string]pamHostTarget{}
	for _, c := range configs {
		var t pamHostTarget
		// Configs of other types have other shapes.
		if json.Unmarshal(c.Data, &t) == nil {
			held[c.Name] = t
		}
	}
	for _, e := range entries {
		was, ok := held[hostConfigName(e.service)]
		if !ok || was == (pamHostTarget{Address: e.host, Port: e.port, Protocol: "tcp"}) {
			continue
		}
		if err := rec.repairPamHostTarget(orgctx.WithBypassRLS(ctx), zm, e, was); err != nil {
			rec.logger.Warn("reconcile: PAM host target not repaired",
				logsafe.String("entry_id", e.id), logsafe.String("error", err.Error()))
		}
	}
}

// repairPamHostTarget writes the row's address to the controller while holding
// the row, as an edit does (pointOverlayAtEntry), and records the change.
func (rec *ZitiReconciler) repairPamHostTarget(ctx context.Context, zm *ZitiManager, e pamOverlayEntry, was pamHostTarget) error {
	tx, err := rec.db.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	var host string
	var port int
	if err := tx.QueryRow(ctx, `
		SELECT COALESCE(hostname,''), COALESCE(port,0) FROM pam_entries
		 WHERE id = $1 AND org_id = $2 AND reach_mode = 'ziti' AND ziti_service_name = $3 FOR NO KEY UPDATE`,
		e.id, e.org, e.service).Scan(&host, &port); err != nil {
		return err
	}
	if err := pamTargetRefusal(ctx, host, true); err != nil {
		return err
	}
	if err := zm.retargetHostService(ctx, e.service, host, port); err != nil {
		return err
	}
	from := net.JoinHostPort(was.Address, strconv.Itoa(was.Port))
	to := net.JoinHostPort(host, strconv.Itoa(port))
	rec.logger.Info("AUDIT",
		zap.String("service", "access-service"), zap.String("category", "pam"),
		zap.String("action", "pam.overlay_target_repaired"), logsafe.String("entry_id", e.id),
		logsafe.String("from", from), logsafe.String("to", to))
	details, _ := json.Marshal(map[string]interface{}{
		"entry_id": e.id, "service_name": e.service, "from": from, "to": to,
	})
	if _, err := tx.Exec(ctx, `
		INSERT INTO unified_audit_events (id, org_id, source, event_type, user_id, details, created_at)
		VALUES ($1, $2, 'access-service', 'pam.overlay_target_repaired', NULL, $3, NOW())`,
		uuid.New().String(), e.org, details); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
