package access

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/config"
)

// Continuous verification with an unknown country ends a session only where the
// inline policy is false whatever the country is.
func TestAnInlinePolicyWithAnUnknownCountry(t *testing.T) {
	svc := &Service{logger: zap.NewNop()}
	// The device is trusted; geo.country is unknown.
	for policy, kept := range map[string]bool{
		`geo.country in ["TR"]`:                                                    true,
		`geo.country != "RU"`:                                                      true,
		`not geo.country == "RU"`:                                                  true,
		`device.trusted == true and geo.country in ["TR"]`:                         true,
		`device.trusted == false and geo.country in ["TR"]`:                        false,
		`geo.country in ["TR"] and device.trusted == false`:                        false,
		`device.trusted == false or geo.country in ["TR"]`:                         true,
		`geo.country in ["TR"] or device.trusted == true`:                          true,
		`not (device.trusted == true or geo.country == "RU")`:                      false,
		`not (device.trusted == false and geo.country == "RU")`:                    true,
		`device.trusted == false and (geo.country == "RU" or geo.country == "TR")`: false,
		`geo.country == "TR" and geo.country == "DE"`:                              true,
		`device.trusted == false`:                                                  false,
	} {
		ac := liveRequestContext(&ProxyRoute{InlinePolicy: policy}, "", "")
		ac.forRequest, ac.GeoUnknown = false, true
		if got := svc.judgeRouteContext(ac, 0, true).Allowed; got != kept {
			t.Errorf("%s: allowed=%v, want %v", policy, got, kept)
		}
	}
}

// Only a sign of an unhealthy location service counts against it.
func TestWhichLocationAnswersCountAsFailures(t *testing.T) {
	for status, answered := range map[int]bool{
		400: true, 404: true, 422: true,
		302: false, 401: false, 403: false, 408: false, 429: false, 500: false, 503: false,
	} {
		geo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
		s := &Service{config: &config.Config{GeoIPServiceURL: geo.URL}}
		if _, _, got := s.fetchGeoIP(context.Background(), "192.0.2.1"); got != answered {
			t.Errorf("status %d: answered=%v, want %v", status, got, answered)
		}
		geo.Close()
	}
}
