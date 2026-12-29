package identity

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/config"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/common/secretcrypt"
	"github.com/openidx/openidx/internal/migrations"
)

// client_secret is write-only on the provider API: create and update store
// it encrypted, an update without it keeps the stored one, and no answer or
// audit row carries it.
func TestIdentityProviderClientSecretIsWriteOnly(t *testing.T) {
	db, cleanup := setupTestDB(t)
	if db == nil {
		return
	}
	defer cleanup()
	ctx := context.Background()
	if err := migrations.NewMigrator(db.Pool.Raw(), zap.NewNop()).MigrateTo(ctx, -1); err != nil {
		t.Fatalf("migrate to latest: %v", err)
	}
	cipher, err := secretcrypt.New("idp-secret-handler-key-32-bytes!")
	if err != nil {
		t.Fatal(err)
	}
	s := &Service{db: db, cfg: &config.Config{}, logger: zap.NewNop(), idpCipher: cipher}
	octx := orgctx.With(ctx, orgctx.Org{ID: "00000000-0000-0000-0000-000000000010"})

	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Request = c.Request.WithContext(orgctx.With(c.Request.Context(), orgctx.Org{ID: "00000000-0000-0000-0000-000000000010"}))
		c.Next()
	})
	r.GET("/providers", s.handleListIdentityProviders)
	r.POST("/providers", s.handleCreateIdentityProvider)
	r.GET("/providers/:id", s.handleGetIdentityProvider)
	r.PUT("/providers/:id", s.handleUpdateIdentityProvider)

	var answers []string
	call := func(method, path, body string, want int) string {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("%s %s: %d %s, want %d", method, path, w.Code, w.Body.String(), want)
		}
		answers = append(answers, w.Body.String())
		return w.Body.String()
	}
	const first, second = "typed-first-secret", "typed-second-secret"
	body := func(extra string) string {
		return `{"name":"write-only","provider_type":"oidc","issuer_url":"https://idp.example.org","client_id":"cid","scopes":["openid"],"enabled":true` + extra + `}`
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(call(http.MethodPost, "/providers", body(`,"client_secret":"`+first+`"`), http.StatusCreated)), &created); err != nil {
		t.Fatal(err)
	}
	stored := func(what, want string) string {
		t.Helper()
		var at string
		if err := db.Pool.QueryRow(octx, `SELECT client_secret FROM identity_providers WHERE id = $1`, created.ID).Scan(&at); err != nil {
			t.Fatal(err)
		}
		got, err := cipher.Decrypt(at)
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("%s: stored secret %q, want %q", what, got, want)
		}
		if want != "" && strings.Contains(at, want) {
			t.Errorf("%s: the secret is stored in the clear", what)
		}
		return at
	}
	before := stored("after create", first)

	path := "/providers/" + created.ID
	call(http.MethodPut, path, body(""), http.StatusOK)
	if after := stored("update without a secret", first); after != before {
		t.Error("an update without a secret rewrote the stored value")
	}
	call(http.MethodPut, path, body(`,"client_secret":null`), http.StatusOK)
	stored("update with a null secret", first)
	call(http.MethodPut, path, body(`,"client_secret":"`+second+`"`), http.StatusOK)
	stored("update with a new secret", second)
	call(http.MethodPut, path, body(`,"client_secret":42`), http.StatusBadRequest)
	stored("a refused update", second)

	// The stored secret is not sent to an address it was not entered for.
	elsewhere := strings.Replace(body(""), "idp.example.org", "other.example.org", 1)
	for what, b := range map[string]string{
		"issuer":    elsewhere,
		"discovery": body(`,"discovery_url":"https://other.example.org/.well-known/openid-configuration"`),
	} {
		if got := call(http.MethodPut, path, b, http.StatusBadRequest); !strings.Contains(got, "client_secret_required") {
			t.Errorf("a changed %s URL without the secret: %s", what, got)
		}
	}
	if got := call(http.MethodGet, path, "", http.StatusOK); strings.Contains(got, "other.example.org") {
		t.Errorf("a refused update changed the provider: %s", got)
	}
	stored("a refused address change", second)
	call(http.MethodPut, path, strings.Replace(elsewhere, `"enabled":true`, `"enabled":true,"client_secret":"`+first+`"`, 1), http.StatusOK)
	stored("a new address with its secret", first)
	call(http.MethodGet, "/providers", "", http.StatusOK)
	call(http.MethodPut, path, strings.Replace(elsewhere, `"enabled":true`, `"enabled":true,"client_secret":""`, 1), http.StatusOK)
	stored("update with an empty secret", "")
	call(http.MethodPut, path, body(""), http.StatusOK)
	stored("a new address with no secret stored", "")

	for _, a := range answers {
		if strings.Contains(a, first) || strings.Contains(a, second) || strings.Contains(a, `"client_secret"`) {
			t.Errorf("an answer carries the secret: %s", a)
		}
	}
	var leaked int
	if err := db.Pool.QueryRow(orgctx.WithBypassRLS(ctx),
		`SELECT COUNT(*) FROM audit_events a WHERE a::text LIKE '%typed-%-secret%'`).Scan(&leaked); err != nil {
		t.Fatal(err)
	}
	if leaked != 0 {
		t.Errorf("%d audit rows carry the secret", leaked)
	}
}
