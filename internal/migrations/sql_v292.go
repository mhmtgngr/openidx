package migrations

// Migration v292 -- a revoked or retired device stays one. The grace-period
// sweep used to suspend rows of any status, which let such a device use its old
// credential and enrol again. Only rows that stored facts prove were revoked or
// retired are set back.
//
//   - retired_at is written by a retire and nothing lifts it.
//   - a revoke is proved by its audit event, unless an administrator reinstated
//     the device afterwards. The row must also show the sweep: suspended with no
//     quarantine, or the sweep's own event after the revoke. The sweep's event
//     is matched by agent_id alone (agent_id is unique): the sweep has no tenant
//     and its events are filed under the primary organization.
//   - a row that enrolled after the revoke and before any sweep (or with no
//     sweep at all) was let back in on purpose, as re-enrolment once did, and
//     is left alone.

const (
	revokedDevicesRestoredUp = `-- Migration 292: revoked and retired devices stay that way.
WITH restored AS (
    UPDATE enrolled_agents
       SET status = 'retired', compliance_status = 'unknown'
     WHERE retired_at IS NOT NULL AND status <> 'retired'
 RETURNING org_id, known_device_id
)
UPDATE known_devices kd SET trusted = false
  FROM restored r
 WHERE kd.id = r.known_device_id AND kd.org_id = r.org_id;

WITH revoke_events AS (
    SELECT ea.agent_id, MAX(e.created_at) AS revoked_at
      FROM enrolled_agents ea
      JOIN unified_audit_events e
        ON e.org_id = ea.org_id AND e.details->>'agent_id' = ea.agent_id
     WHERE ea.status NOT IN ('revoked', 'retired')
       AND e.event_type IN ('agent.revoked', 'device.revoked')
       AND COALESCE(e.details->>'outcome', '') <> 'failure'
     GROUP BY ea.agent_id
), restored AS (
    UPDATE enrolled_agents ea
       SET status = 'revoked', compliance_status = 'unknown'
      FROM revoke_events r
     WHERE ea.agent_id = r.agent_id
       AND (ea.reinstated_at IS NULL OR ea.reinstated_at < r.revoked_at)
       AND ((ea.status = 'suspended' AND ea.quarantined_at IS NULL)
            OR EXISTS (SELECT 1 FROM unified_audit_events s
                        WHERE s.event_type = 'agent.suspended'
                          AND s.details->>'agent_id' = ea.agent_id
                          AND s.details->>'detail' = 'grace period expired'
                          AND s.created_at > r.revoked_at))
       AND NOT EXISTS (
           SELECT 1 FROM unified_audit_events n
            WHERE n.event_type = 'agent.enrolled'
              AND n.details->>'agent_id' = ea.agent_id
              AND n.details->>'outcome' = 'success'
              AND n.created_at > r.revoked_at
              AND NOT EXISTS (SELECT 1 FROM unified_audit_events s
                               WHERE s.event_type = 'agent.suspended'
                                 AND s.details->>'agent_id' = ea.agent_id
                                 AND s.details->>'detail' = 'grace period expired'
                                 AND s.created_at > r.revoked_at
                                 AND s.created_at <= n.created_at))
 RETURNING ea.org_id, ea.known_device_id
)
UPDATE known_devices kd SET trusted = false
  FROM restored r
 WHERE kd.id = r.known_device_id AND kd.org_id = r.org_id;
`

	// The rows set back are the administrator's own decisions; there is
	// nothing to undo.
	revokedDevicesRestoredDown = `-- Rollback 292.
SELECT 1;
`
)
