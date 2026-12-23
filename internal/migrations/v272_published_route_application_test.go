package migrations

import (
	"strings"
	"testing"
)

func TestMigrationV272PublishedRouteApplicationShape(t *testing.T) {
	var mig *Migration
	for _, m := range allMigrations() {
		if m.Version == 272 {
			mig = m
		}
	}
	if mig == nil {
		t.Fatal("migration 272 is not registered")
	}
	if strings.Contains(mig.UpSQL, "DO $$") || strings.Contains(mig.DownSQL, "DO $$") {
		t.Error("v272 uses a DO block; the shape rule forbids it")
	}
	if !strings.Contains(mig.UpSQL, "ADD COLUMN IF NOT EXISTS requires_application BOOLEAN NOT NULL DEFAULT false") {
		t.Error("v272 up does not add proxy_routes.requires_application NOT NULL DEFAULT false")
	}
	if !strings.Contains(mig.DownSQL, "DROP COLUMN IF EXISTS requires_application") {
		t.Error("v272 down does not drop requires_application")
	}
	if !strings.Contains(mig.DownSQL, "DELETE FROM migration_notes WHERE migration = 272") {
		t.Error("v272 down does not remove its own migration notes before migration_notes is dropped")
	}
}
