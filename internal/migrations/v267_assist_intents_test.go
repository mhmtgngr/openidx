package migrations

import (
	"strings"
	"testing"
)

func TestMigrationV267AssistIntentsShape(t *testing.T) {
	var mig *Migration
	for _, m := range allMigrations() {
		if m.Version == 267 {
			mig = m
		}
	}
	if mig == nil {
		t.Fatal("migration 267 is not registered")
	}
	for _, want := range []string{
		"CREATE TABLE IF NOT EXISTS agentic_intents",
		"REFERENCES users(id) ON DELETE CASCADE",
		"CHECK (kind IN ('connect','request_access','fix','step_up','enroll_device'))",
		"CHECK (status IN ('offered','used','expired'))",
		"CREATE INDEX IF NOT EXISTS idx_agentic_intents_user ON agentic_intents (org_id, user_id, created_at DESC)",
		"GRANT SELECT, INSERT, UPDATE, DELETE ON agentic_intents TO openidx_app",
		"CREATE POLICY pol_agentic_intents_org_scope ON agentic_intents",
		"ENABLE ROW LEVEL SECURITY",
		"FORCE  ROW LEVEL SECURITY",
		"ALTER TABLE applications ADD COLUMN IF NOT EXISTS aliases TEXT[] NOT NULL DEFAULT '{}'",
		"ALTER TABLE pam_entry_sessions ADD COLUMN IF NOT EXISTS assist_intent_id UUID",
	} {
		if !strings.Contains(mig.UpSQL, want) {
			t.Errorf("v267 up lacks %q", want)
		}
	}
	for _, want := range []string{
		"DROP TABLE IF EXISTS agentic_intents",
		"ALTER TABLE applications DROP COLUMN IF EXISTS aliases",
		"ALTER TABLE pam_entry_sessions DROP COLUMN IF EXISTS assist_intent_id",
	} {
		if !strings.Contains(mig.DownSQL, want) {
			t.Errorf("v267 down lacks %q", want)
		}
	}
	if strings.Contains(mig.UpSQL, "DO $$") || strings.Contains(mig.DownSQL, "DO $$") {
		t.Error("a migration may not use DO $$ (the splitter cannot handle it)")
	}
}
