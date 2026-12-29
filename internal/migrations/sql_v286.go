package migrations

// Migration 286: command rules for privileged SSH sessions, and the approvals
// a rule asks for (issue #976).
//
// A rule applies to every entry, one entry, a folder (and what is under it) or
// entries with a tag, and optionally only to users holding a role or in a
// group. An approval is one held command line of one session: its command is
// stored with secrets masked, and it releases nothing else (a launch approval
// is a row of pam_entry_access_requests, a different table on purpose).

var sshCommandPolicyUp = `-- Migration 286: SSH command rules and command approvals.
CREATE TABLE IF NOT EXISTS ssh_command_rules (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id        UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name          TEXT NOT NULL,
    scope_type    TEXT NOT NULL DEFAULT 'all' CHECK (scope_type IN ('all', 'entry', 'folder', 'tag')),
    scope_value   TEXT NOT NULL DEFAULT '',
    subject_type  TEXT NOT NULL DEFAULT '' CHECK (subject_type IN ('', 'role', 'group')),
    subject_value TEXT NOT NULL DEFAULT '',
    match_type    TEXT NOT NULL CHECK (match_type IN ('prefix', 'regex')),
    pattern       TEXT NOT NULL CHECK (length(pattern) BETWEEN 1 AND 300),
    action        TEXT NOT NULL CHECK (action IN ('block', 'alert', 'require_approval', 'allow')),
    priority      INTEGER NOT NULL DEFAULT 100,
    enabled       BOOLEAN NOT NULL DEFAULT true,
    created_by    UUID,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_ssh_command_rules_org ON ssh_command_rules (org_id, priority);

CREATE TABLE IF NOT EXISTS ssh_command_approvals (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id       UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    session_id   UUID NOT NULL,
    entry_id     UUID NOT NULL,
    requester_id UUID NOT NULL,
    rule_name    TEXT NOT NULL DEFAULT '',
    command      TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'denied', 'cancelled', 'expired')),
    approver_id  UUID,
    decided_at   TIMESTAMPTZ,
    expires_at   TIMESTAMPTZ NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_ssh_command_approvals_pending
    ON ssh_command_approvals (org_id, created_at) WHERE status = 'pending';

DROP POLICY IF EXISTS pol_ssh_command_rules_org_scope ON ssh_command_rules;
CREATE POLICY pol_ssh_command_rules_org_scope ON ssh_command_rules
  USING (org_id = NULLIF(current_setting('app.org_id', true), '')::uuid)
  WITH CHECK (org_id = NULLIF(current_setting('app.org_id', true), '')::uuid);
ALTER TABLE ssh_command_rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE ssh_command_rules FORCE  ROW LEVEL SECURITY;

DROP POLICY IF EXISTS pol_ssh_command_approvals_org_scope ON ssh_command_approvals;
CREATE POLICY pol_ssh_command_approvals_org_scope ON ssh_command_approvals
  USING (org_id = NULLIF(current_setting('app.org_id', true), '')::uuid)
  WITH CHECK (org_id = NULLIF(current_setting('app.org_id', true), '')::uuid);
ALTER TABLE ssh_command_approvals ENABLE ROW LEVEL SECURITY;
ALTER TABLE ssh_command_approvals FORCE  ROW LEVEL SECURITY;

GRANT SELECT, INSERT, UPDATE, DELETE ON ssh_command_rules, ssh_command_approvals TO openidx_app;
`

var sshCommandPolicyDown = `-- Rollback migration 286.
DROP TABLE IF EXISTS ssh_command_approvals;
DROP TABLE IF EXISTS ssh_command_rules;
`
