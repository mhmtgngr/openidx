package desktoppam

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// seen is one request as the fake server got it.
type seen struct {
	path, auth string
	body       map[string]any
}

func diagnoseServer(t *testing.T, status int, answer string) (*httptest.Server, *[]seen) {
	t.Helper()
	var got []seen
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		got = append(got, seen{r.URL.Path, r.Header.Get("Authorization"), body})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(answer))
	}))
	t.Cleanup(srv.Close)
	return srv, &got
}

const targetAnswer = `{
  "target": {"id": "pam:e1", "name": "PRTG Server 1"},
  "verdict": {
    "healthy": false,
    "causes": [{"code": "POSTURE_FAIL"}, {"code": "CREDENTIAL_MISSING"}],
    "ladder": [
      {"stage": "network", "state": "pass"},
      {"stage": "device_trust", "state": "fail", "causes": ["POSTURE_FAIL"]},
      {"stage": "person", "state": "skipped"}
    ]
  },
  "first_failing_stage": "device_trust",
  "agent_id": "agent-1",
  "reported_at": "2026-12-01T10:00:00Z"
}`

func TestDiagnoseTargetAsksAboutThePlaceFromThisDevice(t *testing.T) {
	srv, got := diagnoseServer(t, http.StatusOK, targetAnswer)
	d, err := DiagnoseTarget(context.Background(), srv.URL, "tok", "e1", "agent-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(*got) != 1 {
		t.Fatalf("%d requests", len(*got))
	}
	r := (*got)[0]
	if r.path != "/api/v1/access/my/diagnose/target" || r.auth != "Bearer tok" ||
		r.body["target"] != "pam:e1" || r.body["agent_id"] != "agent-1" {
		t.Errorf("request = %+v", r)
	}
	if d.Name != "PRTG Server 1" || d.Healthy || len(d.Ladder) != 3 ||
		d.Ladder[1].Stage != "device_trust" || d.Ladder[1].State != "fail" || d.Ladder[1].Causes[0] != "POSTURE_FAIL" {
		t.Errorf("diagnosis = %+v", d)
	}
	if len(d.Causes) != 2 || d.Causes[0] != "POSTURE_FAIL" || d.Causes[1] != "CREDENTIAL_MISSING" {
		t.Errorf("causes = %v", d.Causes)
	}
	want := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	if d.ReportedAt == nil || !d.ReportedAt.Equal(want) {
		t.Errorf("reported_at = %v", d.ReportedAt)
	}
}

func TestDiagnoseDeviceAsksAboutThisDevice(t *testing.T) {
	srv, got := diagnoseServer(t, http.StatusOK,
		`{"agent_id":"agent-1","verdict":{"healthy":true,"causes":[]},"generated_at":"2026-12-01T10:00:31Z"}`)
	d, err := DiagnoseDevice(context.Background(), srv.URL, "tok", "agent-1")
	if err != nil {
		t.Fatal(err)
	}
	r := (*got)[0]
	if r.path != "/api/v1/access/my/diagnose" || r.body["agent_id"] != "agent-1" || r.auth != "Bearer tok" {
		t.Errorf("request = %+v", r)
	}
	if !d.Healthy || d.ReportedAt != nil || d.Name != "" {
		t.Errorf("diagnosis = %+v", d)
	}
}

func TestDiagnoseRefusalsComeBackAsErrors(t *testing.T) {
	srv, _ := diagnoseServer(t, http.StatusUnauthorized, `{"error":"authentication required"}`)
	if _, err := DiagnoseTarget(context.Background(), srv.URL, "tok", "e1", "agent-1"); !errors.Is(err, ErrNotSignedIn) {
		t.Errorf("401: %v", err)
	}
	srv404, _ := diagnoseServer(t, http.StatusNotFound, `{"error":"no such destination"}`)
	if _, err := DiagnoseTarget(context.Background(), srv404.URL, "tok", "e1", "agent-1"); err == nil {
		t.Error("404 is not an answer")
	}
}
