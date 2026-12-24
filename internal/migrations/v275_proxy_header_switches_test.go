package migrations

import (
	"strings"
	"testing"
)

func TestMigrationV275ProxyHeaderSwitchesShape(t *testing.T) {
	var mig *Migration
	for _, m := range allMigrations() {
		if m.Version == 275 {
			mig = m
		}
	}
	if mig == nil {
		t.Fatal("migration 275 is not registered")
	}
	for _, want := range []string{
		"ADD COLUMN IF NOT EXISTS frame_ancestors_off BOOLEAN NOT NULL DEFAULT false",
		"ADD COLUMN IF NOT EXISTS nosniff_off BOOLEAN NOT NULL DEFAULT false",
	} {
		if !strings.Contains(mig.UpSQL, want) {
			t.Errorf("v275 up does not contain %q", want)
		}
	}
	for _, want := range []string{
		"DROP COLUMN IF EXISTS frame_ancestors_off",
		"DROP COLUMN IF EXISTS nosniff_off",
	} {
		if !strings.Contains(mig.DownSQL, want) {
			t.Errorf("v275 down does not contain %q", want)
		}
	}
}
