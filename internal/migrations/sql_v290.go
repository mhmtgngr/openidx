package migrations

// Migration v290 -- the reviewer an attestation campaign with the
// specific_user strategy names. Until now the strategy could be chosen but
// there was nowhere to say who. The column is covered by the table's existing
// row-level security.

var attestationReviewerUp = `-- Migration 290: attestation_campaigns.reviewer_id.
ALTER TABLE attestation_campaigns ADD COLUMN IF NOT EXISTS reviewer_id UUID REFERENCES users(id) ON DELETE SET NULL;`

var attestationReviewerDown = `-- Rollback 290.
ALTER TABLE attestation_campaigns DROP COLUMN IF EXISTS reviewer_id;`
