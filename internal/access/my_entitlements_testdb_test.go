package access

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/openidx/openidx/internal/common/orgctx"
)

func getEntitlements(t *testing.T, s *Service, userID string) map[string]interface{} {
	t.Helper()
	c, w := assistContext("/api/v1/access/my/entitlements", userID, []string{"user"})
	s.handleMyEntitlements(c)
	if w.Code != 200 {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	var body map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("bad json: %v", err)
	}
	return body
}

func privilegedByID(body map[string]interface{}) map[string]map[string]interface{} {
	out := map[string]map[string]interface{}{}
	list, _ := body["privileged"].([]interface{})
	for _, p := range list {
		m := p.(map[string]interface{})
		out[m["id"].(string)] = m
	}
	return out
}

// TestMyEntitlements holds the GET /my/entitlements contract over the shared
// connect-assistant fixture plus a few rows of its own.
func TestMyEntitlements(t *testing.T) {
	s, cleanup := newAssistService(t)
	defer cleanup()
	ctx := orgctx.WithBypassRLS(context.Background())
	exec := func(q string, args ...interface{}) {
		t.Helper()
		if _, err := s.db.Pool.Exec(ctx, q, args...); err != nil {
			t.Fatalf("seed (%s): %v", q, err)
		}
	}
	const (
		entSoon  = "44444444-0000-0000-0000-0000000000c1"
		entLater = "44444444-0000-0000-0000-0000000000c2"
	)
	exec(`INSERT INTO pam_entries (id, org_id, name, entry_type, hostname) VALUES ($1,$2,'Soon Server','ssh','198.51.100.30')`, entSoon, assistOrgA)
	exec(`INSERT INTO pam_entries (id, org_id, name, entry_type, hostname) VALUES ($1,$2,'Later Server','ssh','198.51.100.31')`, entLater, assistOrgA)
	exec(`INSERT INTO pam_entry_grants (org_id, entry_id, principal_type, principal_id, actions, expires_at)
	      VALUES ($1,$2,'user',$3,ARRAY['connect']::text[],$4)`, assistOrgA, entSoon, assistUser, time.Now().Add(72*time.Hour))
	exec(`INSERT INTO pam_entry_grants (org_id, entry_id, principal_type, principal_id, actions, expires_at)
	      VALUES ($1,$2,'user',$3,ARRAY['connect']::text[],$4)`, assistOrgA, entLater, assistUser, time.Now().Add(30*24*time.Hour))
	exec(`INSERT INTO pam_entry_access_requests (org_id, entry_id, requester_id, reason, status)
	      VALUES ($1,$2,$3,'need it','pending')`, assistOrgA, entHidden, assistUser)
	exec(`INSERT INTO pam_entry_access_requests (org_id, entry_id, requester_id, reason, status)
	      VALUES ($1,$2,$3,'someone else','pending')`, assistOrgA, entHidden, assistOther)

	const entMixed = "44444444-0000-0000-0000-0000000000c3"
	exec(`INSERT INTO pam_entries (id, org_id, name, entry_type, hostname) VALUES ($1,$2,'Mixed Server','ssh','198.51.100.32')`, entMixed, assistOrgA)
	exec(`INSERT INTO pam_entry_grants (org_id, entry_id, principal_type, principal_id, actions, expires_at)
	      VALUES ($1,$2,'user',$3,ARRAY['connect']::text[],$4)`, assistOrgA, entMixed, assistUser, time.Now().Add(24*time.Hour))
	exec(`INSERT INTO pam_entry_grants (org_id, entry_id, principal_type, principal_id, actions)
	      VALUES ($1,$2,'group',$3,ARRAY['view']::text[])`, assistOrgA, entMixed, assistGroup)

	body := getEntitlements(t, s, assistUser)
	priv := privilegedByID(body)

	t.Run("ListsGrant", func(t *testing.T) {
		p := priv["pam:"+entGranted]
		acts, _ := p["actions"].([]interface{})
		if p == nil || p["name"] != "PRTG Server 1" || p["via"] != "user" || len(acts) != 1 || acts[0] != "connect" {
			t.Errorf("granted = %v", p)
		}
	})
	t.Run("ViaGroup", func(t *testing.T) {
		if p := priv["pam:"+entByGroup]; p == nil || p["via"] != "group" {
			t.Errorf("group grant = %v", p)
		}
	})
	t.Run("ExpiresSoon", func(t *testing.T) {
		if p := priv["pam:"+entSoon]; p == nil || p["expires_soon"] != true || p["expires_at"] == nil {
			t.Errorf("3 days = %v", p)
		}
		if p := priv["pam:"+entLater]; p == nil || p["expires_soon"] != false {
			t.Errorf("30 days = %v", p)
		}
	})
	t.Run("ConnectEndingSoonIsNotHiddenByAPermanentView", func(t *testing.T) {
		p := priv["pam:"+entMixed]
		if p == nil || p["expires_soon"] != true || p["expires_at"] == nil {
			t.Errorf("connect ends tomorrow, view never: %v", p)
		}
	})
	t.Run("OmitsExpired", func(t *testing.T) {
		if p := priv["pam:"+entExpired]; p != nil {
			t.Errorf("expired grant listed: %v", p)
		}
	})
	t.Run("NotADestinationStillAnEntitlement", func(t *testing.T) {
		// A granted credential entry is something the person holds, so it is listed.
		if p := priv["pam:"+entNote]; p == nil {
			t.Errorf("granted credential entry missing")
		}
	})
	t.Run("OwnRequestsOnly", func(t *testing.T) {
		reqs, _ := body["requests"].([]interface{})
		if len(reqs) != 1 {
			t.Fatalf("requests = %v", reqs)
		}
		r := reqs[0].(map[string]interface{})
		if r["target"] != "pam:"+entHidden || r["status"] != "pending" || r["name"] != "Secret Server" {
			t.Errorf("request = %v", r)
		}
	})
	t.Run("OtherOrgAbsent", func(t *testing.T) {
		if p := priv["pam:"+entOtherOrg]; p != nil {
			t.Errorf("another organization's grant listed: %v", p)
		}
	})
	t.Run("ApplicationsIsAList", func(t *testing.T) {
		if _, ok := body["applications"].([]interface{}); !ok {
			t.Errorf("applications = %v", body["applications"])
		}
	})
}
