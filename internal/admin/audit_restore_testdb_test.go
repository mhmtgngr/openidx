package admin

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/orgctx"
)

// A restore puts back the whole archive or says it did not. It used to skip an
// event it could not store and report success with a smaller number.
func TestAnAuditArchiveIsRestoredWholeOrNotAtAll(t *testing.T) {
	db, cleanup := setupPAMTestDB(t)
	if db == nil {
		return
	}
	defer cleanup()
	gin.SetMode(gin.TestMode)
	const org = "00000000-0000-0000-0000-000000000010"
	ctx := orgctx.With(context.Background(), orgctx.Org{ID: org})
	s := &Service{db: db, logger: zap.NewNop()}

	restore := func(events ...map[string]any) int {
		t.Helper()
		path := filepath.Join(t.TempDir(), "a.json.gz")
		f, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		gz := gzip.NewWriter(f)
		if err := json.NewEncoder(gz).Encode(events); err != nil {
			t.Fatal(err)
		}
		gz.Close()
		f.Close()
		id := uuid.NewString()
		if _, err := db.Pool.Exec(ctx, `
			INSERT INTO audit_archives (id, name, date_range_start, date_range_end, status, file_path, org_id)
			VALUES ($1, 'a', NOW(), NOW(), 'completed', $2, $3::uuid)`, id, path, org); err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Params = gin.Params{{Key: "id", Value: id}}
		c.Set("roles", []string{"admin"})
		c.Request = httptest.NewRequest(http.MethodPost, "/", nil).WithContext(ctx)
		s.handleRestoreAuditArchive(c)
		return w.Code
	}
	event := func(at string) map[string]any {
		return map[string]any{"id": uuid.NewString(), "timestamp": at, "event_type": "authentication",
			"category": "security", "action": "login", "outcome": "success", "actor_id": "u", "actor_type": "user",
			"actor_ip": "203.0.113.9", "target_id": "u", "target_type": "user", "resource_id": "u",
			"details": map[string]any{}, "session_id": "s", "request_id": "r"}
	}
	stored := func(e map[string]any) (n int) {
		if err := db.Pool.QueryRow(ctx, "SELECT COUNT(*) FROM audit_events WHERE id = $1", e["id"]).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	good, bad := event("2026-01-02T03:04:05Z"), event("not a time")
	if got := restore(good, bad); got != http.StatusInternalServerError {
		t.Errorf("an archive with an event that cannot be stored: %d, want 500", got)
	}
	if stored(good) != 0 {
		t.Error("part of the archive was restored")
	}
	if got := restore(good); got != http.StatusOK || stored(good) != 1 {
		t.Errorf("a sound archive: %d, %d stored", got, stored(good))
	}
}
