package migrations

// Migration 280: an organization's rules for staff remote support.
//
// Whether the person at the device must allow a session used to be a field the
// operator filled in, off by default. It is the organization's choice now; no
// row means the defaults, which ask for consent.

var remoteSupportPolicyUp = `-- Migration 280: remote support policy per organization.
CREATE TABLE IF NOT EXISTS remote_support_policies (
    org_id             UUID PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
    consent_required   BOOLEAN NOT NULL DEFAULT true,
    recording_required BOOLEAN NOT NULL DEFAULT false,
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_by         UUID
);

DROP POLICY IF EXISTS pol_remote_support_policies_org_scope ON remote_support_policies;
CREATE POLICY pol_remote_support_policies_org_scope ON remote_support_policies
  USING (org_id = NULLIF(current_setting('app.org_id', true), '')::uuid)
  WITH CHECK (org_id = NULLIF(current_setting('app.org_id', true), '')::uuid);
ALTER TABLE remote_support_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE remote_support_policies FORCE  ROW LEVEL SECURITY;

GRANT SELECT, INSERT, UPDATE, DELETE ON remote_support_policies TO openidx_app;
`

var remoteSupportPolicyDown = `-- Rollback migration 280.
DROP TABLE IF EXISTS remote_support_policies;
`
