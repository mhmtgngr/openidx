package migrations

import (
	"strings"
	"testing"
)

func TestMigrationV274CORSPreflightModeShape(t *testing.T) {
	var mig *Migration
	for _, m := range allMigrations() {
		if m.Version == 274 {
			mig = m
		}
	}
	if mig == nil {
		t.Fatal("migration 274 is not registered")
	}
	if !strings.Contains(mig.UpSQL, "cors_preflight_mode TEXT NOT NULL DEFAULT 'refuse'") {
		t.Error("v274 up does not add proxy_routes.cors_preflight_mode NOT NULL DEFAULT 'refuse'")
	}
	if !strings.Contains(mig.UpSQL, "CHECK (cors_preflight_mode IN ('refuse', 'proxy', 'forward'))") {
		t.Error("v274 up does not hold the column to the three modes")
	}
	if !strings.Contains(mig.DownSQL, "DROP COLUMN IF EXISTS cors_preflight_mode") {
		t.Error("v274 down does not drop cors_preflight_mode")
	}
}
