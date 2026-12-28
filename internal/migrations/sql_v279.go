package migrations

// Migration 279: a device can be held in quarantine.
//
// The kill switch may quarantine a user's devices. The row is suspended, which
// takes its overlay attributes, and quarantined_at records that an
// administrator did it: enrolling again does not lift it, unlike a suspension
// by the grace-period sweep. Reinstating the device clears it.

var deviceQuarantineUp = `-- Migration 279: when an administrator quarantined a device.
ALTER TABLE enrolled_agents ADD COLUMN IF NOT EXISTS quarantined_at TIMESTAMPTZ;
`

var deviceQuarantineDown = `-- Rollback migration 279. Quarantined devices stay suspended.
ALTER TABLE enrolled_agents DROP COLUMN IF EXISTS quarantined_at;
`
