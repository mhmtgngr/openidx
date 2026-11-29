package migrations

// Migration 267: a card the assistant offered.
//
// The connect assistant never opens anything itself. It hands the person a
// card for a place on their own map ("PRTG Server 1 · RDP [Connect]") and the
// person's own click calls the existing endpoint, which applies every gate it
// always did. The card is recorded so the click can be tied to it:
//
//   - agentic_intents: one offered card. It belongs to one organization and
//     one person, names what it is for (kind) and the place (target_id, a map
//     node id such as pam:<uuid>), lives five minutes and is used once. It
//     authorizes nothing; it is the record of what was offered and what came
//     of it.
//   - applications.aliases: the other names people use for an application
//     ("bordro", "ik"), matched by the assistant's search.
//   - pam_entry_sessions.assist_intent_id: the card a session came from, when
//     it came from one.
//   - Row level security as every tenant table: forced, scoped on app.org_id.

var assistIntentsUp = `-- Migration 267: assistant cards (intents), application aliases.
CREATE TABLE IF NOT EXISTS agentic_intents (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id      UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session_id  UUID,
    kind        VARCHAR(16) NOT NULL CHECK (kind IN ('connect','request_access','fix','step_up','enroll_device')),
    target_id   VARCHAR(80) NOT NULL,
    status      VARCHAR(12) NOT NULL DEFAULT 'offered' CHECK (status IN ('offered','used','expired')),
    expires_at  TIMESTAMPTZ NOT NULL,
    used_at     TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_agentic_intents_user ON agentic_intents (org_id, user_id, created_at DESC);
GRANT SELECT, INSERT, UPDATE, DELETE ON agentic_intents TO openidx_app;
DROP POLICY IF EXISTS pol_agentic_intents_org_scope ON agentic_intents;
CREATE POLICY pol_agentic_intents_org_scope ON agentic_intents
  USING (org_id = NULLIF(current_setting('app.org_id', true), '')::uuid)
  WITH CHECK (org_id = NULLIF(current_setting('app.org_id', true), '')::uuid);
ALTER TABLE agentic_intents ENABLE ROW LEVEL SECURITY;
ALTER TABLE agentic_intents FORCE  ROW LEVEL SECURITY;
ALTER TABLE applications ADD COLUMN IF NOT EXISTS aliases TEXT[] NOT NULL DEFAULT '{}';
ALTER TABLE pam_entry_sessions ADD COLUMN IF NOT EXISTS assist_intent_id UUID;
`

var assistIntentsDown = `-- Rollback migration 267.
ALTER TABLE pam_entry_sessions DROP COLUMN IF EXISTS assist_intent_id;
ALTER TABLE applications DROP COLUMN IF EXISTS aliases;
DROP TABLE IF EXISTS agentic_intents;
`
