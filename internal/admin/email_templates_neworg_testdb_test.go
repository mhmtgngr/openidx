package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/email"
	"github.com/openidx/openidx/internal/migrations"
)

// An organization created after migration v129 opened an empty Email Templates
// page, and saved branding was never read back by a mail.
func TestANewOrganizationsEmailPage(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, cleanup := setupPAMTestDB(t)
	if db == nil {
		return
	}
	defer cleanup()
	ctx := context.Background()
	if err := migrations.NewMigrator(db.Pool.Raw(), zap.NewNop()).MigrateTo(ctx, -1); err != nil {
		t.Fatal(err)
	}
	org := uuid.NewString()
	if _, err := db.Pool.Exec(ctx, `INSERT INTO organizations (id, name, slug) VALUES ($1, 'New', $2)`, org, "new-"+org[:8]); err != nil {
		t.Fatal(err)
	}
	s := &Service{db: db, logger: zap.NewNop()}
	call := func(h gin.HandlerFunc, method, body string) (int, []byte) {
		t.Helper()
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(method, "/", strings.NewReader(body)).WithContext(orgctx.With(ctx, orgctx.Org{ID: org}))
		c.Set("roles", []string{"admin"})
		h(c)
		return w.Code, w.Body.Bytes()
	}
	list := func() map[string]EmailTemplate {
		t.Helper()
		code, body := call(s.handleListEmailTemplates, http.MethodGet, "")
		var out struct{ Data []EmailTemplate }
		if err := json.Unmarshal(body, &out); err != nil || code != http.StatusOK {
			t.Fatalf("list: %d %s", code, body)
		}
		bySlug := map[string]EmailTemplate{}
		for _, tmpl := range out.Data {
			bySlug[tmpl.Slug] = tmpl
		}
		return bySlug
	}

	got := list()
	if len(got) != len(email.StoredDefaults) {
		t.Fatalf("the page shows %d templates, want %d", len(got), len(email.StoredDefaults))
	}
	for slug, want := range email.StoredDefaults {
		if (email.TemplateText{Subject: got[slug].Subject, HTML: got[slug].HTMLBody, Text: got[slug].TextBody}) != want {
			t.Errorf("%s does not hold the default text, so it would count as edited", slug)
		}
	}

	// Opening the page again leaves an edit alone.
	if _, err := db.Pool.Exec(ctx, `UPDATE email_templates SET subject = 'Ours' WHERE id = $1`, got["welcome"].ID); err != nil {
		t.Fatal(err)
	}
	if again := list(); again["welcome"].Subject != "Ours" || len(again) != len(got) {
		t.Errorf("opening the page changed the templates: %+v", again["welcome"])
	}

	// Branding: the default is the look a mail has, a bad value is refused.
	var b EmailBranding
	if code, body := call(s.handleGetEmailBranding, http.MethodGet, ""); code != http.StatusOK || json.Unmarshal(body, &b) != nil || b.PrimaryColor != email.DefaultBranding.PrimaryColor {
		t.Errorf("default branding: %d %s", code, body)
	}
	if code, body := call(s.handleUpdateEmailBranding, http.MethodPut, `{"primary_color":"red"}`); code != http.StatusBadRequest {
		t.Errorf("a bad colour was saved: %d %s", code, body)
	}
	if code, body := call(s.handleUpdateEmailBranding, http.MethodPut, `{"primary_color":"#112233"}`); code != http.StatusOK {
		t.Errorf("save branding: %d %s", code, body)
	}
	if code, body := call(s.handleGetEmailBranding, http.MethodGet, ""); code != http.StatusOK || json.Unmarshal(body, &b) != nil || b.PrimaryColor != "#112233" {
		t.Errorf("saved branding: %d %s", code, body)
	}
}
