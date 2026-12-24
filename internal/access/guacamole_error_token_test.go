package access

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/resilience"
)

// Guacamole takes its session token in the query string, and net/http puts the
// whole address in the error of a request that fails. The error is logged,
// stored and shown, so it must name the broker and not the token.
func TestAFailedGuacamoleRequestDoesNotShowTheToken(t *testing.T) {
	const token, renewed = "BROKERTOKEN1", "BROKERTOKEN2"

	client := func(h http.HandlerFunc) (*GuacamoleClient, *httptest.Server) {
		srv := httptest.NewServer(h)
		t.Cleanup(srv.Close)
		return &GuacamoleClient{
			baseURL:    srv.URL,
			dataSource: "postgresql",
			authToken:  token,
			httpClient: resilience.NewResilientHTTPClient(srv.Client(), guacBreaker("test", zap.NewNop())),
			logger:     zap.NewNop(),
		}, srv
	}
	drop := func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }

	for name, call := range map[string]func() (*GuacamoleClient, error){
		"the connection is dropped": func() (*GuacamoleClient, error) {
			gc, _ := client(drop)
			_, err := gc.CreateConnection("app", "ssh", "192.0.2.1", 22, nil)
			return gc, err
		},
		"the retry after a renewed token is dropped": func() (*GuacamoleClient, error) {
			gc, _ := client(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/api/tokens":
					_, _ = w.Write([]byte(`{"authToken":"` + renewed + `","dataSource":"postgresql"}`))
				case r.URL.Query().Get("token") == token:
					w.WriteHeader(http.StatusForbidden)
				default:
					drop(w, r)
				}
			})
			_, err := gc.CreateConnection("app", "ssh", "192.0.2.1", 22, nil)
			if gc.authToken != renewed {
				t.Errorf("token = %q; the retry was not reached", gc.authToken)
			}
			return gc, err
		},
		"the owner's share key request is dropped": func() (*GuacamoleClient, error) {
			gc, _ := client(drop)
			_, err := gc.mintShareKeyAsOwner(context.Background(), token, "active", "1")
			return gc, err
		},
	} {
		t.Run(name, func(t *testing.T) {
			gc, err := call()
			if err == nil {
				t.Fatal("no error")
			}
			for _, secret := range []string{token, renewed} {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("the error shows the token: %v", err)
				}
			}
			// What an operator needs is still there: which broker, and why.
			if !strings.Contains(err.Error(), gc.baseURL+"/api/session/data/postgresql") {
				t.Errorf("the error does not name the address: %v", err)
			}
			var ue *url.Error
			if !errors.As(err, &ue) || ue.Err == nil {
				t.Errorf("the cause is lost: %v", err)
			}
		})
	}

	t.Run("the address cannot be parsed", func(t *testing.T) {
		gc, _ := client(drop)
		_, _, err := gc.apiRequest(http.MethodGet, "/connections/\x7f", nil)
		if err == nil || strings.Contains(err.Error(), token) {
			t.Errorf("err = %v; want an error without the token", err)
		}
	})
}
