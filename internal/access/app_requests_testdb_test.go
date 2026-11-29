package access

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/openidx/openidx/internal/common/orgctx"
)

// appRequestCall drives one app-request endpoint as userID with roles.
func appRequestCall(s *Service, method, path, userID string, roles []string, body any, params gin.Params,
	h func(*Service, *gin.Context)) (int, map[string]any) {
	raw, _ := json.Marshal(body)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	req := httptest.NewRequest(method, path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	c.Request = req.WithContext(orgctx.With(req.Context(), orgctx.Org{ID: assistOrgA}))
	c.Set("user_id", userID)
	c.Set("roles", roles)
	c.Params = params
	h(s, c)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func askForApp(s *Service, userID string, body map[string]any) (int, map[string]any) {
	return appRequestCall(s, http.MethodPost, "/api/v1/access/my/app-requests", userID, []string{"user"}, body, nil,
		(*Service).handleMyAppRequestCreate)
}

func TestAppRequests(t *testing.T) {
	s, cleanup := newAssistService(t)
	defer cleanup()
	ctx := orgctx.WithBypassRLS(context.Background())
	count := func(q string, args ...any) (n int) {
		t.Helper()
		if err := s.db.Pool.QueryRow(ctx, q, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	pending := func() int {
		return count(`SELECT count(*) FROM agentic_proposals WHERE kind = 'app_request' AND status = 'pending'`)
	}

	t.Run("APersonAsksForAnApp", func(t *testing.T) {
		code, out := askForApp(s, assistUser, map[string]any{"name": "Bordro Sistemi", "url": "https://bordro.example.org", "reason": "maaş bordrosu"})
		if code != http.StatusAccepted || out["status"] != "received" {
			t.Fatalf("ask: %d %v", code, out)
		}
		if pending() != 1 {
			t.Errorf("pending = %d, want 1", pending())
		}
	})

	t.Run("TheSameNameFromAnotherPersonJoinsTheFirst", func(t *testing.T) {
		code, out := askForApp(s, assistOther, map[string]any{"name": "  bordro   SİSTEMİ "})
		if code != http.StatusAccepted || out["status"] != "received" {
			t.Fatalf("ask: %d %v", code, out)
		}
		if pending() != 1 {
			t.Errorf("a second request for the same name opened another: %d", pending())
		}
		if n := count(`SELECT jsonb_array_length(params->'requesters') FROM agentic_proposals WHERE kind = 'app_request'`); n != 2 {
			t.Errorf("requesters = %d, want 2", n)
		}
		// Asking again is the same answer and adds no one.
		askForApp(s, assistOther, map[string]any{"name": "Bordro Sistemi"})
		if n := count(`SELECT jsonb_array_length(params->'requesters') FROM agentic_proposals WHERE kind = 'app_request'`); n != 2 {
			t.Errorf("a repeat added a requester: %d", n)
		}
	})

	t.Run("TheAnswerIsTheSameForAPlaceThatExistsButIsHidden", func(t *testing.T) {
		code, out := askForApp(s, assistUser, map[string]any{"name": "Secret Server"})
		if code != http.StatusAccepted || len(out) != 1 || out["status"] != "received" {
			t.Errorf("hidden place: %d %v", code, out)
		}
	})

	t.Run("BadInput", func(t *testing.T) {
		for _, body := range []map[string]any{
			{"name": ""}, {"name": "x"}, {"name": strings.Repeat("a", 101)},
			{"name": "Wiki", "url": "javascript:alert(1)"}, {"name": "Wiki", "url": "ftp://x"},
			{"name": "Wiki", "reason": strings.Repeat("r", 501)},
		} {
			if code, _ := askForApp(s, assistUser, body); code != http.StatusBadRequest {
				t.Errorf("%v answered %d", body, code)
			}
		}
	})

	t.Run("ThreeADay", func(t *testing.T) {
		// assistUser has asked twice (Bordro, Secret Server); one more is allowed.
		if code, _ := askForApp(s, assistUser, map[string]any{"name": "Grafana"}); code != http.StatusAccepted {
			t.Fatalf("third: %d", code)
		}
		if code, _ := askForApp(s, assistUser, map[string]any{"name": "Jira"}); code != http.StatusTooManyRequests {
			t.Errorf("fourth answered %d, want 429", code)
		}
	})

	t.Run("MyRequestsShowOnlyMine", func(t *testing.T) {
		code, out := appRequestCall(s, http.MethodGet, "/api/v1/access/my/app-requests", assistOther, []string{"user"}, nil, nil,
			(*Service).handleMyAppRequests)
		reqs, _ := out["requests"].([]any)
		if code != http.StatusOK || len(reqs) != 1 {
			t.Fatalf("mine: %d %v", code, out)
		}
		first := reqs[0].(map[string]any)
		if first["name"] != "Bordro Sistemi" || first["status"] != "pending" {
			t.Errorf("request = %v", first)
		}
		if _, leaks := first["requesters"]; leaks {
			t.Error("a person sees who else asked")
		}
		c, _ := assistContext("/api/v1/access/my/entitlements", assistOther, []string{"user"})
		ent, err := s.myEntitlements(c, assistOrgA, assistOther)
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := ent["app_requests"].([]myAppRequest); len(got) != 1 || got[0].Name != "Bordro Sistemi" {
			t.Errorf("entitlements app_requests = %v", ent["app_requests"])
		}
	})

	var bordroID string
	t.Run("TheOperatorSeesTheQueue", func(t *testing.T) {
		code, out := appRequestCall(s, http.MethodGet, "/api/v1/access/app-requests", assistOther, []string{"admin"}, nil, nil,
			(*Service).handleAppRequestQueue)
		reqs, _ := out["requests"].([]any)
		if code != http.StatusOK || len(reqs) != 3 {
			t.Fatalf("queue: %d %v", code, out)
		}
		for _, r := range reqs {
			m := r.(map[string]any)
			if m["name"] == "Bordro Sistemi" {
				bordroID, _ = m["id"].(string)
				if m["url"] != "https://bordro.example.org" || m["requester_count"] != float64(2) {
					t.Errorf("bordro row = %v", m)
				}
			}
		}
		if bordroID == "" {
			t.Fatal("bordro is not in the queue")
		}
	})

	decide := func(id string, body map[string]any) (int, map[string]any) {
		return appRequestCall(s, http.MethodPost, "/api/v1/access/app-requests/"+id+"/decide", assistOther, []string{"admin"}, body,
			gin.Params{{Key: "id", Value: id}}, (*Service).handleAppRequestDecide)
	}

	t.Run("ResolveNeedsAnApplicationOfThisOrganization", func(t *testing.T) {
		if code, _ := decide(bordroID, map[string]any{"action": "resolve", "application_id": "00000000-0000-0000-0000-00000000dead"}); code != http.StatusUnprocessableEntity {
			t.Errorf("an unknown application answered %d", code)
		}
		var appID string
		if err := s.db.Pool.QueryRow(ctx, `INSERT INTO applications (org_id, client_id, name, type) VALUES ($1, 'bordro-app', 'Bordro', 'web') RETURNING id::text`, assistOrgA).Scan(&appID); err != nil {
			t.Fatal(err)
		}
		code, out := decide(bordroID, map[string]any{"action": "resolve", "application_id": appID, "note": "published"})
		if code != http.StatusOK || out["status"] != "applied" {
			t.Fatalf("resolve: %d %v", code, out)
		}
		if code, _ := decide(bordroID, map[string]any{"action": "reject"}); code != http.StatusConflict {
			t.Errorf("deciding twice answered %d", code)
		}
		_, mine := appRequestCall(s, http.MethodGet, "/api/v1/access/my/app-requests", assistOther, []string{"user"}, nil, nil,
			(*Service).handleMyAppRequests)
		first := mine["requests"].([]any)[0].(map[string]any)
		if first["status"] != "applied" || first["application_name"] != "Bordro" {
			t.Errorf("the person does not see the outcome: %v", first)
		}
	})

	t.Run("ANewRequestAfterADecisionOpensAgain", func(t *testing.T) {
		if code, _ := askForApp(s, assistOther, map[string]any{"name": "Bordro Sistemi"}); code != http.StatusAccepted {
			t.Fatal(code)
		}
		if n := count(`SELECT count(*) FROM agentic_proposals WHERE kind = 'app_request' AND target_id = (SELECT target_id FROM agentic_proposals WHERE id = $1)`, bordroID); n != 2 {
			t.Errorf("rows for the name = %d, want 2", n)
		}
	})

	t.Run("RejectWithANote", func(t *testing.T) {
		var id string
		if err := s.db.Pool.QueryRow(ctx, `SELECT id::text FROM agentic_proposals WHERE kind = 'app_request' AND params->>'name' = 'Grafana'`).Scan(&id); err != nil {
			t.Fatal(err)
		}
		code, out := decide(id, map[string]any{"action": "reject", "note": "use the existing monitoring"})
		if code != http.StatusOK || out["status"] != "rejected" {
			t.Fatalf("reject: %d %v", code, out)
		}
		if code, _ := decide(id, map[string]any{"action": "approve"}); code != http.StatusBadRequest && code != http.StatusConflict {
			t.Errorf("an unknown action answered %d", code)
		}
	})

	t.Run("AnotherOrganizationsRequestIsNotFound", func(t *testing.T) {
		var id string
		if err := s.db.Pool.QueryRow(ctx, `INSERT INTO agentic_proposals (org_id, kind, target_id, base_hash, params)
			VALUES ($1, 'app_request', 'other', 'x', '{"name":"Other","requesters":[]}') RETURNING id::text`, assistOrgB).Scan(&id); err != nil {
			t.Fatal(err)
		}
		if code, _ := decide(id, map[string]any{"action": "reject"}); code != http.StatusNotFound {
			t.Errorf("another organization's request answered %d", code)
		}
	})

	// The daily allowance holds under a burst: requests sent at once cannot all
	// pass the count before any is written.
	t.Run("ThreeADayUnderABurst", func(t *testing.T) {
		const burstUser = "33333333-0000-0000-0000-0000000000a9"
		if _, err := s.db.Pool.Exec(ctx, `INSERT INTO users (id, org_id, username, email) VALUES ($1, $2, 'burst', 'burst@example.org')`, burstUser, assistOrgA); err != nil {
			t.Fatal(err)
		}
		codes := make(chan int, 8)
		for i := 0; i < 8; i++ {
			go func(i int) {
				code, _ := askForApp(s, burstUser, map[string]any{"name": "Burst app " + string(rune('A'+i))})
				codes <- code
			}(i)
		}
		accepted := 0
		for i := 0; i < 8; i++ {
			if <-codes == http.StatusAccepted {
				accepted++
			}
		}
		if accepted != appRequestsPerDay {
			t.Errorf("%d of 8 simultaneous requests were accepted, want %d", accepted, appRequestsPerDay)
		}
	})
}
