package migrations

// Migration v293 -- a push approval proves the device. The columns are covered
// by their tables' row-level security.

const (
	pushDeviceSecretUp = `-- Migration 293: push device secret.
ALTER TABLE mfa_push_devices ADD COLUMN IF NOT EXISTS secret_hash TEXT;
ALTER TABLE mfa_push_challenges ADD COLUMN IF NOT EXISTS device_proven BOOLEAN NOT NULL DEFAULT false;
`

	pushDeviceSecretDown = `-- Rollback 293.
ALTER TABLE mfa_push_devices DROP COLUMN IF EXISTS secret_hash;
ALTER TABLE mfa_push_challenges DROP COLUMN IF EXISTS device_proven;
`
)
