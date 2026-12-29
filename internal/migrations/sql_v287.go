package migrations

// Migration 287: TPM attestation of the device key, observed
// (internal/access/agent_tpm.go). Both tables are already org-scoped under
// FORCE RLS; the new columns are under those policies.

var agentTPMAttestationUp = `-- Migration 287: what a device's TPM attested.
ALTER TABLE enrolled_agents ADD COLUMN IF NOT EXISTS tpm_challenge JSONB;
ALTER TABLE enrolled_agents ADD COLUMN IF NOT EXISTS tpm_attestation JSONB;
ALTER TABLE org_agent_settings ADD COLUMN IF NOT EXISTS tpm_ek_roots TEXT;
`

var agentTPMAttestationDown = `-- Rollback migration 287.
ALTER TABLE org_agent_settings DROP COLUMN IF EXISTS tpm_ek_roots;
ALTER TABLE enrolled_agents DROP COLUMN IF EXISTS tpm_attestation;
ALTER TABLE enrolled_agents DROP COLUMN IF EXISTS tpm_challenge;
`
