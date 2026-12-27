package migrations

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Migration 231 took the app.bypass_rls clause out of every policy: any session
// can set a GUC, so a policy that honors one lets the application role see
// every organization. A policy written after it must not bring the clause back.
func TestNoLaterMigrationBringsTheBypassSettingBack(t *testing.T) {
	const removedIn = 231
	later := 0
	for _, m := range All() {
		if m.Version <= removedIn {
			continue
		}
		later++
		require.NotContains(t, m.UpSQL, "app.bypass_rls", "migration %d", m.Version)
	}
	require.NotZero(t, later)
}
