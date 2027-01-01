package migrations

// Migration v294 -- a PAM session records the broker it was launched through.
// The two brokers number their connections independently, and an entry's reach
// mode can change after the launch. Active rows are backfilled from the
// entry's current reach mode. An ended row without one is read by that mode
// too, and is given it when the entry's reach changes (pam_ziti.go). The
// column is covered by the table's row-level security.

const (
	pamSessionBrokerUp = `-- Migration 294: pam_entry_sessions.broker.
ALTER TABLE pam_entry_sessions ADD COLUMN IF NOT EXISTS broker VARCHAR(16);
UPDATE pam_entry_sessions s
   SET broker = CASE WHEN e.reach_mode = 'ziti' THEN 'ziti' ELSE 'direct' END
  FROM pam_entries e
 WHERE e.id = s.entry_id AND e.org_id = s.org_id AND s.broker IS NULL
   AND s.status = 'active' AND COALESCE(s.guac_connection_id, '') <> '';
`

	pamSessionBrokerDown = `-- Rollback 294.
ALTER TABLE pam_entry_sessions DROP COLUMN IF EXISTS broker;
`
)
