package middleware

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/openidx/openidx/internal/common/opa"
)

func TestOPAObserveLogsWhatItWouldRefuseAndRefusesNothing(t *testing.T) {
	gin.SetMode(gin.TestMode)
	opaServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"result":{"allow":false}}`))
	}))
	defer opaServer.Close()

	call := func(gate gin.HandlerFunc) int {
		r := gin.New()
		r.GET("/x", gate, func(c *gin.Context) { c.Status(http.StatusOK) })
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/x", nil))
		return w.Code
	}
	core, logs := observer.New(zap.InfoLevel)
	client := opa.NewClient(opaServer.URL, zap.NewNop())
	assert.Equal(t, http.StatusForbidden, call(OPAAuthz(client, zap.NewNop(), false)))
	assert.Equal(t, http.StatusOK, call(OPAObserve(client, zap.New(core))))
	assert.Equal(t, 1, logs.FilterMessage("OPA would deny request (observe)").Len())

	gone := opa.NewClient("http://127.0.0.1:1", zap.NewNop())
	assert.Equal(t, http.StatusForbidden, call(OPAAuthz(gone, zap.NewNop(), false)))
	assert.Equal(t, http.StatusOK, call(OPAObserve(gone, zap.NewNop())))
}

func TestOPAIsToldWhoIsAMachine(t *testing.T) {
	gin.SetMode(gin.TestMode)
	var got opa.UserContext
	opaServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct{ Input opa.Input }
		_ = json.NewDecoder(r.Body).Decode(&body)
		got = body.Input.User
		_, _ = w.Write([]byte(`{"result":{"allow":true}}`))
	}))
	defer opaServer.Close()
	t.Setenv("OPA_DECISION_CACHE_TTL_SECONDS", "0")

	for name, tc := range map[string]struct {
		set                    map[string]string
		authenticated, machine bool
	}{
		"a person":              {map[string]string{"user_id": "u-1"}, true, false},
		"an application":        {map[string]string{"user_id": ""}, true, true},
		"a service account key": {map[string]string{"service_account_id": "sa-1"}, true, true},
		"nobody":                {nil, false, false},
	} {
		t.Run(name, func(t *testing.T) {
			r := gin.New()
			r.GET("/x", func(c *gin.Context) {
				for k, v := range tc.set {
					c.Set(k, v)
				}
			}, OPAAuthz(opa.NewClient(opaServer.URL, zap.NewNop()), zap.NewNop(), false))
			r.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/x", nil))
			assert.Equal(t, tc.authenticated, got.Authenticated)
			assert.Equal(t, tc.machine, got.Machine)
		})
	}
}
