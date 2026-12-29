package migrations

// Migration 281: a device that signs every request.
//
// Migration 227 made a device with a key sign its reports. The other agent
// routes still took the token alone, and a signed report could be sent again
// for five minutes.
//
// enrolled_agents.device_signs_requests_at is when the device was first seen
// to sign a request to one of those other routes; from then on they need its
// signature too. NULL is an agent that has not, and is served as before.
//
// agent_request_signatures holds the signatures already used, until they
// expire, so that every replica refuses a second use.

var agentSignedRequestsUp = `-- Migration 281: every agent request signed, and only once.
ALTER TABLE enrolled_agents ADD COLUMN IF NOT EXISTS device_signs_requests_at TIMESTAMPTZ;

CREATE TABLE IF NOT EXISTS agent_request_signatures (
    agent_id     VARCHAR(64) NOT NULL REFERENCES enrolled_agents(agent_id) ON DELETE CASCADE,
    signature_id VARCHAR(64) NOT NULL,
    org_id       UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    expires_at   TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (agent_id, signature_id)
);

DROP POLICY IF EXISTS pol_agent_request_signatures_org_scope ON agent_request_signatures;
CREATE POLICY pol_agent_request_signatures_org_scope ON agent_request_signatures
  USING (org_id = NULLIF(current_setting('app.org_id', true), '')::uuid)
  WITH CHECK (org_id = NULLIF(current_setting('app.org_id', true), '')::uuid);
ALTER TABLE agent_request_signatures ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_request_signatures FORCE  ROW LEVEL SECURITY;

GRANT SELECT, INSERT, UPDATE, DELETE ON agent_request_signatures TO openidx_app;
`

var agentSignedRequestsDown = `-- Rollback migration 281.
DROP TABLE IF EXISTS agent_request_signatures;
ALTER TABLE enrolled_agents DROP COLUMN IF EXISTS device_signs_requests_at;
`
