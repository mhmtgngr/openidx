package opa

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"go.uber.org/zap"
)

func TestCheckPolicyNeedsADecision(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		body   string
		ok     bool
	}{
		"a policy that refuses nobody's request": {200, `{"result":{"allow":false,"deny":[]}}`, true},
		"no policy loaded":                       {200, `{}`, false},
		"another package loaded":                 {200, `{"result":{}}`, false},
		"a policy that allows everyone":          {200, `{"result":{"allow":true}}`, false},
		"deny as an object, not a list":          {200, `{"result":{"allow":false,"deny":{}}}`, false},
		"an error":                               {500, `{}`, false},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				assert.Equal(t, "/v1/data/openidx/authz", r.URL.Path)
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			err := NewClient(srv.URL, zap.NewNop()).CheckPolicy(context.Background())
			assert.Equal(t, tc.ok, err == nil, "%v", err)
		})
	}
}
