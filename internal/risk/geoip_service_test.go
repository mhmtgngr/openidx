package risk

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/database"
)

// The operator's own service is asked when there is one, and an answer without
// a country is a failure that is asked again, not a place kept for a day.
func TestGeoIPLookupAsksTheConfiguredService(t *testing.T) {
	answer, status, asked := `{"status":"fail","message":"quota"}`, http.StatusOK, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		if r.URL.Path != "/geo/203.0.113.7" {
			t.Errorf("asked %s", r.URL.Path)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(answer))
	}))
	defer srv.Close()
	mini := miniredis.RunT(t)
	s := NewService(nil, &database.RedisClient{Client: redis.NewClient(&redis.Options{Addr: mini.Addr()})}, zap.NewNop())
	s.SetGeoIPService(srv.URL + "/geo/")

	if got, err := s.GeoIPLookup(context.Background(), "203.0.113.7"); err == nil {
		t.Errorf("an answer without a country was taken: %+v", got)
	}
	answer, status = `{"country_code":"TR"}`, http.StatusTooManyRequests
	if got, err := s.GeoIPLookup(context.Background(), "203.0.113.7"); err == nil {
		t.Errorf("a refusal was taken: %+v", got)
	}
	answer, status = `{"country_code":"TR","country":"Türkiye","city":"Ankara"}`, http.StatusOK
	for range 2 {
		got, err := s.GeoIPLookup(context.Background(), "203.0.113.7")
		if err != nil || got.CountryCode != "TR" || got.City != "Ankara" {
			t.Fatalf("%+v, %v", got, err)
		}
	}
	if asked != 3 {
		t.Errorf("asked %d times, want 3: only the good answer is kept", asked)
	}
}
