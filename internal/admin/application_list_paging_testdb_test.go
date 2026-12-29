package admin

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/orgctx"
)

// A caller that names no page size gets a whole page, not one application; a
// size above the cap still gets the cap.
func TestListApplicationsDefaultPageSize(t *testing.T) {
	db, cleanup := setupPAMTestDB(t)
	if db == nil {
		return
	}
	defer cleanup()
	gin.SetMode(gin.TestMode)

	const org = "00000000-0000-0000-0000-0000000000c7"
	seedCtx := orgctx.WithBypassRLS(context.Background())
	if _, err := db.Pool.Exec(seedCtx,
		`INSERT INTO organizations (id, name, slug) VALUES ($1, 'Org paging', 'org-paging')`, org); err != nil {
		t.Fatalf("seed organization: %v", err)
	}
	if _, err := db.Pool.Exec(seedCtx,
		`INSERT INTO applications (client_id, name, type, enabled, org_id)
		 SELECT 'paging-' || n, 'App ' || n, 'web', true, $1 FROM generate_series(1, 105) n`, org); err != nil {
		t.Fatalf("seed applications: %v", err)
	}
	s := &Service{db: db, logger: zap.NewNop()}

	for _, tc := range []struct {
		query string
		want  int
	}{
		{"", 20},
		{"?limit=abc", 20},
		{"?limit=0", 20},
		{"?limit=-5", 20},
		{"?limit=1", 1},
		{"?limit=500", 100},
		{"?limit=100&offset=100", 5},
	} {
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest("GET", "/api/v1/applications"+tc.query, nil).
			WithContext(orgctx.With(context.Background(), orgctx.Org{ID: org}))
		s.handleListApplications(c)

		var apps []Application
		if err := json.Unmarshal(rec.Body.Bytes(), &apps); err != nil {
			t.Fatalf("%q: decode %s: %v", tc.query, rec.Body.String(), err)
		}
		if len(apps) != tc.want {
			t.Errorf("%q answered %d applications, want %d", tc.query, len(apps), tc.want)
		}
		if got := rec.Header().Get("X-Total-Count"); got != fmt.Sprint(105) {
			t.Errorf("%q total = %s, want 105", tc.query, got)
		}
	}
}
