// Which broker tunnels may stay, for every control that ends a PAM session.
//
// A tunnel names a connection and a broker account, not a session. The ledger
// rows of its connection say which sessions could have opened it:
//
//   - a session with its own broker account: a tunnel of that account;
//   - a session under the shared account: a tunnel of the shared account,
//     whoever of its users that is;
//   - any session: a tunnel with no account name, which a share key opened to
//     watch it.
//
// A tunnel an active session accounts for stays. One that only an ended
// session accounts for is cut. One that none does (a connection made or
// opened by hand on the broker) is not OpenIDX's to cut.
//
// Two active sessions under one account on one connection account for each
// other's tunnels, so ending one ends the others (cutPamEntrySessionRows).
// Under a user's own account those are all theirs: an entry launched twice.
// Under the shared account they can be another user's, so a user alone cannot
// end theirs beside one (endPamSessionOnRequest), and the disconnect sweep
// waits for the last.
package access

import (
	"context"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/orgctx"
)

// pamLedgerRow is one session row of a broker connection.
type pamLedgerRow struct {
	id, orgID, userID, connID, guacUser string
	active                              bool
}

// pamTunnelEndedBy returns the ended session a tunnel has to be cut for, or
// nil when it may stay. With anyAccount an ended session of the shared account
// is taken for any tunnel no active one accounts for, for a control that is
// asked to cut the session now: the shared account may have been renamed since.
func pamTunnelEndedBy(a GuacActiveSession, rows []pamLedgerRow, sharedAccount string, anyAccount bool) *pamLedgerRow {
	var ended *pamLedgerRow
	for i := range rows {
		r := &rows[i]
		if r.connID != a.ConnectionIdentifier {
			continue
		}
		account := r.guacUser
		if account == "" {
			account = sharedAccount
		}
		if a.Username != "" && !strings.EqualFold(account, a.Username) &&
			(r.active || r.guacUser != "" || !anyAccount) {
			continue
		}
		if r.active {
			return nil
		}
		if ended == nil {
			ended = r
		}
	}
	return ended
}

// pamLedgerOf reads the session rows, newest first, of connections of one
// broker, in any organization: the broker serves them all.
func (s *Service) pamLedgerOf(ctx context.Context, ziti bool, connIDs []string, activeOnly bool) ([]pamLedgerRow, error) {
	rows, err := s.db.Pool.Query(orgctx.WithBypassRLS(ctx),
		//orgscope:ignore a broker connection is install-wide; the rows only decide which of its tunnels are cut, and each is acted on under its own org
		`SELECT s.id::text, s.org_id::text, COALESCE(s.user_id::text, ''), s.guac_connection_id,
		        COALESCE(s.guac_username, ''), s.status = 'active'
		   FROM pam_entry_sessions s
		   JOIN pam_entries e ON e.id = s.entry_id AND e.org_id = s.org_id
		  WHERE s.guac_connection_id = ANY($1) AND (COALESCE(s.broker, e.reach_mode, '') = 'ziti') = $2
		    AND (s.status = 'active' OR NOT $3)
		  ORDER BY s.started_at DESC`, connIDs, ziti, activeOnly)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []pamLedgerRow
	for rows.Next() {
		var r pamLedgerRow
		if err := rows.Scan(&r.id, &r.orgID, &r.userID, &r.connID, &r.guacUser, &r.active); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// pamRowsBeside reads what a session being ended shares its connection with.
// ledger is the session itself, as ended, and the active sessions whose
// tunnels stay; together is the ones under the same account, its own or the
// shared one, which end with it. The sessions in ending are left out of both.
func (s *Service) pamRowsBeside(ctx context.Context, orgID string, g pamSessionRow, ending map[string]bool) (ledger, together []pamLedgerRow, err error) {
	rows, err := s.pamLedgerOf(ctx, g.reach == "ziti", []string{g.connID}, true)
	if err != nil {
		return nil, nil, err
	}
	ledger = []pamLedgerRow{{connID: g.connID, guacUser: g.guacUser}}
	for _, r := range rows {
		switch {
		case ending[r.id]:
		case !strings.EqualFold(g.guacUser, r.guacUser):
			ledger = append(ledger, r)
		case r.orgID == orgID:
			together = append(together, r)
		}
	}
	return ledger, together, nil
}

// endPamRowWithoutCut marks an active session ended that the broker no longer
// serves, or that an administrator gives up on, and publishes and audits it.
// It reports false when the row was not marked.
func (s *Service) endPamRowWithoutCut(ctx context.Context, orgID, rowID, reason, actorID string) bool {
	octx := orgctx.With(ctx, orgctx.Org{ID: orgID})
	var userID string
	err := s.db.Pool.QueryRow(octx,
		`UPDATE pam_entry_sessions SET status = 'ended', ended_at = NOW()
		  WHERE id = $1 AND org_id = $2 AND status = 'active'
		  RETURNING COALESCE(user_id::text, '')`, rowID, orgID).Scan(&userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return true // ended by someone else meanwhile
	}
	if err != nil {
		s.logger.Warn("a PAM session row was not marked ended", zap.String("session_id", rowID), zap.Error(err))
		return false
	}
	s.pamSessionEnded(orgID, rowID, reason, actorID)
	if s.auditService != nil {
		if err := s.auditService.RecordEvent(octx, "openidx", "pam.session_ended", "", userID, "",
			map[string]interface{}{"session_id": rowID, "reason": reason, "actor_id": actorID}); err != nil {
			s.logger.Warn("could not audit an ended PAM session", zap.Error(err))
		}
	}
	return true
}
