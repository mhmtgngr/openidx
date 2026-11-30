package migrations

import (
	"strings"
	"testing"
)

func TestMigrationV271MCPConfirmShape(t *testing.T) {
	var mig *Migration
	for _, m := range allMigrations() {
		if m.Version == 271 {
			mig = m
		}
	}
	if mig == nil {
		t.Fatal("migration 271 is not registered")
	}
	for _, want := range []string{
		"ADD COLUMN IF NOT EXISTS payload JSONB NOT NULL DEFAULT '{}'",
		"ADD COLUMN IF NOT EXISTS acting_client TEXT",
		"CHECK (status IN ('offered','used','expired','declined'))",
	} {
		if !strings.Contains(mig.UpSQL, want) {
			t.Errorf("v271 up lacks %q", want)
		}
	}
	for _, want := range []string{
		"UPDATE agentic_intents SET status = 'expired' WHERE status = 'declined'",
		"CHECK (status IN ('offered','used','expired'))",
		"DROP COLUMN IF EXISTS acting_client",
		"DROP COLUMN IF EXISTS payload",
	} {
		if !strings.Contains(mig.DownSQL, want) {
			t.Errorf("v271 down lacks %q", want)
		}
	}
	if strings.Contains(mig.UpSQL, "DO $$") || strings.Contains(mig.DownSQL, "DO $$") {
		t.Error("a migration may not use DO $$")
	}
}
