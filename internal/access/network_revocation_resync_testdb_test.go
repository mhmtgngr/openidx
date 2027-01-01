package access

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/migrations"
)

// A revocation cuts circuits only once the overlay identities, the user's own
// and their devices', no longer carry what was taken away: a client that
// reconnects at once must find the dial closed.
func TestARevocationUpdatesTheIdentitiesBeforeItCuts(t *testing.T) {
	db, cleanup := setupTestDB(t)
	if db == nil {
		t.SkipNow()
	}
	t.Cleanup(cleanup)
	bg := context.Background()
	if err := migrations.NewMigrator(db.Pool.Raw(), zap.NewNop()).MigrateTo(bg, -1); err != nil {
		t.Fatalf("migrate to latest: %v", err)
	}
	const org = "00000000-0000-0000-0000-000000000010"
	ctx := orgctx.With(bg, orgctx.Org{ID: org})
	bypass := orgctx.WithBypassRLS(bg)
	scalar := func(q string, args ...any) string {
		t.Helper()
		var v string
		if err := db.Pool.QueryRow(ctx, q, args...).Scan(&v); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return v
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Pool.Exec(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}

	user := scalar(`INSERT INTO users (username, email, org_id) VALUES ('rv-user', 'rv-user@example.com', $1) RETURNING id::text`, org)
	group := scalar(`INSERT INTO groups (org_id, name) VALUES ($1, 'rv-kept') RETURNING id::text`, org)
	exec(`INSERT INTO group_memberships (user_id, group_id, org_id) VALUES ($1, $2, $3)`, user, group, org)
	// The device's row comes first, as an unordered pick would find it.
	exec(`INSERT INTO enrolled_agents (agent_id, device_id, auth_token_hash, status, enrolled_by_user_id, ziti_identity_id, org_id)
		VALUES ('rv-agent', 'rv-device', 'x', 'active', $1, 'z-dev', $2)`, user, org)
	exec(`INSERT INTO ziti_identities (ziti_id, name, identity_type, user_id, agent_id, org_id)
		VALUES ('z-dev', 'dev-rv-agent', 'Device', $1, 'rv-agent', $2)`, user, org)
	exec(`INSERT INTO ziti_identities (ziti_id, name, identity_type, user_id, org_id)
		VALUES ('z-own', $1::text, 'User', $1::uuid, $2)`, user, org)

	var mu sync.Mutex
	var log []string
	patchStatus := http.StatusOK
	note := func(s string) { mu.Lock(); defer mu.Unlock(); log = append(log, s) }
	stub := newZitiStub(t)
	stub.on("PATCH /edge/management/v1/identities/", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		status := patchStatus
		mu.Unlock()
		if strings.Contains(string(body), "roleAttributes") {
			note("patch " + r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:] + " " + string(body))
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"data":{}}`))
	})
	stub.on("GET /edge/management/v1/identities/", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		status := patchStatus
		mu.Unlock()
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"data":{"roleAttributes":["rv-gone","app-x"]}}`))
	})
	stub.ok("GET /edge/management/v1/sessions", `{"data":[{"id":"s-own","identityId":"z-own"},{"id":"s-dev","identityId":"z-dev"}]}`)
	stub.ok("GET /edge/management/v1/api-sessions", `{"data":[]}`)
	stub.on("DELETE /edge/management/v1/sessions/", func(w http.ResponseWriter, r *http.Request) {
		note("cut " + r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:])
	})
	stub.on("DELETE /edge/management/v1/identities/", func(w http.ResponseWriter, r *http.Request) {
		note("delete " + r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:])
	})
	zm := zitiManagerAgainst(t, stub, db)
	s := &Service{db: db, logger: zap.NewNop(), zitiProvider: newZitiProviderWith(zm)}

	revoke := func(attribute string, status int) (string, []string) {
		t.Helper()
		mu.Lock()
		log, patchStatus = nil, status
		mu.Unlock()
		id := scalar(`INSERT INTO network_revocation_queue (org_id, user_id, reason, attribute)
			VALUES ($1, $2, 'attestation', NULLIF($3, '')) RETURNING id::text`, org, user, attribute)
		s.drainNetworkRevocations(bypass)
		state := scalar(`SELECT state FROM network_revocation_queue WHERE id = $1::bigint`, id)
		exec(`DELETE FROM network_revocation_queue`)
		mu.Lock()
		defer mu.Unlock()
		return state, append([]string(nil), log...)
	}

	t.Run("both identities are patched before the first cut", func(t *testing.T) {
		state, calls := revoke("", http.StatusOK)
		all := strings.Join(calls, "\n")
		own, dev := strings.Index(all, "patch z-own"), strings.Index(all, "patch z-dev")
		cut := strings.Index(all, "cut ")
		if own < 0 || dev < 0 || cut < 0 || own > cut || dev > cut {
			t.Fatalf("want both patches and then the cuts, got:\n%s", all)
		}
		if !strings.Contains(all, "cut s-own") || !strings.Contains(all, "cut s-dev") {
			t.Errorf("both identities' sessions must be cut:\n%s", all)
		}
		if !strings.Contains(all, "rv-kept") {
			t.Errorf("the group the user keeps must stay on the identities:\n%s", all)
		}
		if state != "done" {
			t.Errorf("state %s, want done", state)
		}
	})

	t.Run("a failed patch is retried", func(t *testing.T) {
		state, calls := revoke("", http.StatusInternalServerError)
		if state != "pending" {
			t.Errorf("state %s, want pending for a retry (%v)", state, calls)
		}
	})

	t.Run("an identity the controller no longer has does not hold the queue", func(t *testing.T) {
		for _, attribute := range []string{"", "app-x"} {
			if state, calls := revoke(attribute, http.StatusNotFound); state != "done" {
				t.Errorf("attribute %q: state %s, want done (%v)", attribute, state, calls)
			}
		}
	})

	// Last: it deletes the user's own identity.
	t.Run("the kill switch cuts both and deletes the user's own", func(t *testing.T) {
		mu.Lock()
		log, patchStatus = nil, http.StatusOK
		mu.Unlock()
		res := s.executeKillSwitch(ctx, org, user, "rv-user", "", "test", true)
		mu.Lock()
		all := strings.Join(log, "\n")
		mu.Unlock()
		if !strings.Contains(all, "cut s-own") || !strings.Contains(all, "cut s-dev") {
			t.Errorf("both identities' sessions must be cut:\n%s", all)
		}
		if strings.Count(all, "cut s-dev") != 1 {
			t.Errorf("the device must be cut once:\n%s", all)
		}
		if left := scalar(`SELECT string_agg(ziti_id, ',') FROM ziti_identities WHERE user_id = $1`, user); left != "z-dev" {
			t.Errorf("identities left %q, want the device's only", left)
		}
		if !strings.Contains(all, "delete z-own") || strings.Contains(all, "delete z-dev") {
			t.Errorf("want the user's own identity deleted:\n%s", all)
		}
		if !res.ZitiIdentityDeleted {
			t.Error("the result must report the deletion")
		}
	})
}

// A quarantined device is not given its user's attributes back when the user
// has no identity of their own: the sync once took the device's row for theirs.
func TestTheUserSyncNeverPatchesADeviceAsTheUser(t *testing.T) {
	db, cleanup := setupTestDB(t)
	if db == nil {
		t.SkipNow()
	}
	t.Cleanup(cleanup)
	bg := context.Background()
	if err := migrations.NewMigrator(db.Pool.Raw(), zap.NewNop()).MigrateTo(bg, -1); err != nil {
		t.Fatalf("migrate to latest: %v", err)
	}
	const org = "00000000-0000-0000-0000-000000000010"
	bypass := orgctx.WithBypassRLS(bg)
	scalar := func(q string, args ...any) string {
		t.Helper()
		var v string
		if err := db.Pool.QueryRow(bypass, q, args...).Scan(&v); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return v
	}
	user := scalar(`INSERT INTO users (username, email, org_id, enabled) VALUES ('sq-user', 'sq-user@example.com', $1, true) RETURNING id::text`, org)
	group := scalar(`INSERT INTO groups (org_id, name) VALUES ($1, 'sq-group') RETURNING id::text`, org)
	scalar(`INSERT INTO group_memberships (user_id, group_id, org_id) VALUES ($1, $2, $3) RETURNING user_id::text`, user, group, org)
	scalar(`INSERT INTO enrolled_agents (agent_id, device_id, auth_token_hash, status, quarantined_at, enrolled_by_user_id, ziti_identity_id, org_id)
		VALUES ('sq-agent', 'sq-device', 'x', 'suspended', NOW() - INTERVAL '10 minutes', $1, 'sq-dev', $2) RETURNING agent_id`, user, org)
	scalar(`INSERT INTO ziti_identities (ziti_id, name, identity_type, user_id, agent_id, org_id, group_attrs_synced_at)
		VALUES ('sq-dev', 'dev-sq-agent', 'Device', $1, 'sq-agent', $2, NOW() - INTERVAL '6 minutes') RETURNING ziti_id`, user, org)

	var mu sync.Mutex
	var patches []string
	made := 0
	stub := newZitiStub(t)
	stub.on("PATCH /edge/management/v1/identities/", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		patches = append(patches, r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]+" "+string(body))
		mu.Unlock()
		_, _ = w.Write([]byte(`{"data":{}}`))
	})
	stub.ok("GET /edge/management/v1/identities", `{"data":[]}`)
	stub.on("POST /edge/management/v1/identities", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		made++
		id := made
		mu.Unlock()
		_, _ = fmt.Fprintf(w, `{"data":{"id":"sq-own-%d"}}`, id)
	})
	zm := zitiManagerAgainst(t, stub, db)

	if err := zm.SyncGroupAttributesForUser(bypass, user); err != nil {
		t.Fatalf("a user with only a device: %v", err)
	}
	zm.runAutoSync(bypass)

	mu.Lock()
	defer mu.Unlock()
	for _, p := range patches {
		if strings.HasPrefix(p, "sq-dev ") && (strings.Contains(p, "sq-group") || strings.Contains(p, "enrolled-users")) {
			t.Errorf("the quarantined device was given the user's attributes: %s", p)
		}
	}
	if own := scalar(`SELECT COUNT(*)::text FROM ziti_identities WHERE user_id = $1 AND agent_id IS NULL`, user); own != "1" {
		t.Errorf("the user has %s identities of their own, want the poller to create one", own)
	}
}
