// Which of a broker's active connections an organization may see and act on.
//
// A Guacamole broker serves every organization and knows none of them: its
// activeConnections API names a connection identifier and the broker account.
// Whose connection that is comes from OpenIDX's own records for the same
// broker: the PAM session ledger and, on the direct broker, the route
// connections. A connection those records give to one organization is that
// organization's. One they give to none, or to more than one, is an
// administrator of the install's only; one they give to another is not the
// caller's.
package access

import (
	"context"

	"github.com/gin-gonic/gin"

	"github.com/openidx/openidx/internal/common/middleware"
	"github.com/openidx/openidx/internal/common/orgctx"
)

// guacConnectionOwners maps each connection identifier of one broker to the
// organizations OpenIDX's records give it to. An identifier with a live record
// (an active session, or a route connection) is owned by those alone: an old
// session row claims nothing from them.
func (s *Service) guacConnectionOwners(ctx context.Context, broker string, ids []string) (map[string]map[string]bool, error) {
	rows, err := s.db.Pool.Query(orgctx.WithBypassRLS(ctx),
		//orgscope:ignore ownership lookup across organizations, so that another organization's connection is told from an unrecorded one; only the caller's own is ever returned to them
		`SELECT pes.guac_connection_id, pes.org_id::text, pes.status = 'active'
		   FROM pam_entry_sessions pes
		   JOIN pam_entries e ON e.id = pes.entry_id AND e.org_id = pes.org_id
		  WHERE pes.guac_connection_id = ANY($1) AND (COALESCE(pes.broker, e.reach_mode, '') = 'ziti') = $2
		  UNION
		 SELECT gc.guacamole_connection_id, gc.org_id::text, TRUE
		   FROM guacamole_connections gc
		   JOIN proxy_routes pr ON pr.id = gc.route_id AND pr.org_id = gc.org_id
		  WHERE gc.guacamole_connection_id = ANY($1) AND NOT $2`, ids, broker == "ziti")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	live, past := map[string]map[string]bool{}, map[string]map[string]bool{}
	for rows.Next() {
		var id, org string
		var active bool
		if err := rows.Scan(&id, &org, &active); err != nil {
			return nil, err
		}
		into := past
		if active {
			into = live
		}
		if into[id] == nil {
			into[id] = map[string]bool{}
		}
		into[id][org] = true
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for id, orgs := range past {
		if live[id] == nil {
			live[id] = orgs
		}
	}
	return live, nil
}

// visibleGuacSessions keeps the sessions of one broker the caller may see.
func (s *Service) visibleGuacSessions(c *gin.Context, broker string, sessions []GuacActiveSession) ([]GuacActiveSession, error) {
	if len(sessions) == 0 {
		return sessions, nil
	}
	ctx := c.Request.Context()
	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(sessions))
	for _, sess := range sessions {
		ids = append(ids, sess.ConnectionIdentifier)
	}
	owners, err := s.guacConnectionOwners(ctx, broker, ids)
	if err != nil {
		return nil, err
	}
	var installAdmin *bool
	out := []GuacActiveSession{}
	for _, sess := range sessions {
		orgs := owners[sess.ConnectionIdentifier]
		if len(orgs) != 1 {
			if installAdmin == nil {
				ok, err := middleware.IsInstallAdministrator(c, s.db)
				if err != nil {
					return nil, err
				}
				installAdmin = &ok
			}
			if *installAdmin {
				out = append(out, sess)
			}
			continue
		}
		if orgs[org.ID] {
			out = append(out, sess)
		}
	}
	return out, nil
}

// callersActiveSession is brokerHolding for a caller: an active connection that
// is not theirs to see answers as one no broker runs.
func (s *Service) callersActiveSession(c *gin.Context, activeConnID string) (*GuacamoleClient, GuacActiveSession, error) {
	gc, held, err := s.brokerHolding(c.Request.Context(), activeConnID)
	if err != nil {
		return nil, GuacActiveSession{}, err
	}
	visible, err := s.visibleGuacSessions(c, held.Broker, []GuacActiveSession{held})
	if err != nil {
		return nil, GuacActiveSession{}, err
	}
	if len(visible) == 0 {
		return nil, GuacActiveSession{}, errNoSuchActiveSession
	}
	return gc, held, nil
}
