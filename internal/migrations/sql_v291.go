package migrations

// Migration v291 -- what attestation and certification campaigns record when
// something is decided without, or for, the person expected to. The columns are
// covered by their tables' row-level security.

const (
	campaignRecordsUp = `-- Migration 291: campaign records.
ALTER TABLE attestation_items ADD COLUMN IF NOT EXISTS decided_by UUID REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE attestation_items ADD COLUMN IF NOT EXISTS escalated_at TIMESTAMPTZ;
-- Set on the campaigns that exist now, when due dates began to be acted on.
ALTER TABLE attestation_campaigns ADD COLUMN IF NOT EXISTS unenforced_before TIMESTAMPTZ DEFAULT NOW();
ALTER TABLE attestation_campaigns ALTER COLUMN unenforced_before DROP DEFAULT;
ALTER TABLE campaign_runs ADD COLUMN IF NOT EXISTS reviewer_replaced BOOLEAN NOT NULL DEFAULT false;
`

	campaignRecordsDown = `-- Rollback 291.
ALTER TABLE attestation_items DROP COLUMN IF EXISTS decided_by;
ALTER TABLE attestation_items DROP COLUMN IF EXISTS escalated_at;
ALTER TABLE attestation_campaigns DROP COLUMN IF EXISTS unenforced_before;
ALTER TABLE campaign_runs DROP COLUMN IF EXISTS reviewer_replaced;
`
)
