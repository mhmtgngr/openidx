package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/apikeys"
	"github.com/openidx/openidx/internal/common/database"
	"github.com/openidx/openidx/internal/common/middleware"
	"github.com/openidx/openidx/internal/common/orgctx"
)

// rotationKeys is the API key service as cmd/admin-api adapts it.
type rotationKeys struct {
	APIKeyManager
	svc *apikeys.Service
}

func (r rotationKeys) CreateAPIKey(ctx context.Context, name string, userID, sa *string, scopes []string, exp *time.Time) (string, interface{}, error) {
	return r.svc.CreateAPIKey(ctx, name, userID, sa, scopes, exp)
}

func (r rotationKeys) RotateServiceAccountKey(ctx context.Context, sa string) (string, interface{}, error) {
	return r.svc.RotateServiceAccountKey(ctx, sa)
}

// Rotating a service account's key ends the old ones, including one a service
// has cached, and the new key keeps the limits of the key it replaces.
func TestRotatingAServiceAccountKeyEndsTheOldOnes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, cleanup := setupPAMTestDB(t)
	if db == nil {
		return
	}
	t.Cleanup(cleanup)
	mr := miniredis.RunT(t)
	keys := apikeys.NewService(db, &database.RedisClient{Client: redis.NewClient(&redis.Options{Addr: mr.Addr()})}, zap.NewNop())
	ctx := orgctx.With(context.Background(), orgctx.Org{ID: middleware.DefaultOrgID})
	sa, err := keys.CreateServiceAccount(ctx, "rotation-"+time.Now().Format("150405.000000"), "", "")
	if err != nil {
		t.Fatal(err)
	}
	s := &Service{db: db, logger: zap.NewNop(), apiKeyService: rotationKeys{svc: keys}}
	router := gin.New()
	router.Use(func(c *gin.Context) { c.Request = c.Request.WithContext(ctx) })
	router.POST("/service-accounts/:id/api-keys", s.handleCreateServiceAccountAPIKey)
	router.POST("/service-accounts/:id/rotate-key", s.handleRotateServiceAccountKey)
	post := func(path, body string) (int, map[string]interface{}) {
		req := httptest.NewRequest(http.MethodPost, "/service-accounts/"+sa.ID+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		var out map[string]interface{}
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}

	if status, out := post("/api-keys", `{"name":"bad","scopes":["everything"]}`); status != 400 {
		t.Errorf("a scope that names nothing: %d %v, want 400", status, out)
	}
	var old []string
	for _, scope := range []string{"read:groups", "read:users"} {
		status, out := post("/api-keys", `{"name":"k","scopes":["`+scope+`"]}`)
		key, _ := out["key"].(string)
		if status != 201 || key == "" {
			t.Fatalf("create: %d %v", status, out)
		}
		if _, err := keys.ValidateAPIKey(ctx, key); err != nil { // and caches it
			t.Fatal(err)
		}
		old = append(old, key)
	}

	status, out := post("/rotate-key", "")
	replacement, _ := out["plaintext"].(string)
	if status != 200 || replacement == "" {
		t.Fatalf("rotate: %d %v", status, out)
	}
	for i, key := range old {
		if _, err := keys.ValidateAPIKey(ctx, key); err == nil {
			t.Errorf("old key %d still works after the rotation", i)
		}
	}
	info, err := keys.ValidateAPIKey(ctx, replacement)
	if err != nil {
		t.Fatalf("the new key: %v", err)
	}
	if len(info.Scopes) != 1 || info.Scopes[0] != "read:users" || info.ServiceAccountID != sa.ID {
		t.Errorf("the new key has scopes %v of account %s, want the newest old key's read:users", info.Scopes, info.ServiceAccountID)
	}

	// A cached answer does not outlive the key.
	soon := time.Now().Add(30 * time.Second)
	short, _, err := keys.CreateAPIKey(ctx, "short", nil, &sa.ID, nil, &soon)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keys.ValidateAPIKey(ctx, short); err != nil {
		t.Fatal(err)
	}
	mr.FastForward(31 * time.Second)
	for _, k := range mr.Keys() {
		if ttl := mr.TTL(k); strings.HasPrefix(k, "apikey:") && ttl <= 0 {
			t.Errorf("%s has no expiry", k)
		}
	}
	if n := len(mr.Keys()); n != 1 { // the replacement's entry alone
		t.Errorf("%d cached keys after the short one expired, want 1: %v", n, mr.Keys())
	}
}
