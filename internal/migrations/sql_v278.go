package migrations

// Migration 278: unused backup codes kept as plain SHA-256 are removed.
//
// Codes issued before the move to bcrypt were stored as an unsalted SHA-256 of
// forty random bits, which whoever reads the table can reverse. They stayed
// good until used. Whoever still held one now has fewer codes, or none, and
// makes a new set from the profile page. Used rows are kept as a record.

var dropUnsaltedBackupCodesUp = `-- Migration 278: remove unused unsalted backup codes.
DELETE FROM mfa_backup_codes
 WHERE code_hash ~ '^[0-9a-f]{64}$' AND NOT COALESCE(used, false);
`

var dropUnsaltedBackupCodesDown = `-- Rollback migration 278. The removed codes are not restored.
SELECT 1;
`
