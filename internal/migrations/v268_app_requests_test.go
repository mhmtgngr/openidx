package migrations

import (
	"strings"
	"testing"
)

func TestMigrationV268AppRequestsShape(t *testing.T) {
	var mig *Migration
	for _, m := range allMigrations() {
		if m.Version == 268 {
			mig = m
		}
	}
	if mig == nil {
		t.Fatal("migration 268 is not registered")
	}
	for _, want := range []string{
		"CHECK (kind IN ('rollout_pause', 'rollout_advance', 'access_open', 'app_request'))",
		"CHECK (kind IN ('connect','request_access','fix','step_up','enroll_device','app_request'))",
	} {
		if !strings.Contains(mig.UpSQL, want) {
			t.Errorf("v268 up lacks %q", want)
		}
	}
	for _, want := range []string{
		"DELETE FROM agentic_proposals WHERE kind = 'app_request'",
		"DELETE FROM agentic_intents WHERE kind = 'app_request'",
		"CHECK (kind IN ('rollout_pause', 'rollout_advance', 'access_open'))",
		"CHECK (kind IN ('connect','request_access','fix','step_up','enroll_device'))",
	} {
		if !strings.Contains(mig.DownSQL, want) {
			t.Errorf("v268 down lacks %q", want)
		}
	}
	if strings.Contains(mig.UpSQL, "DO $$") || strings.Contains(mig.DownSQL, "DO $$") {
		t.Error("a migration may not use DO $$")
	}
}
