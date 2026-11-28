package access

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/connectassist"
	"github.com/openidx/openidx/internal/migrations"
)

const (
	assistOrgA  = "00000000-0000-0000-0000-000000000010" // seeded default org
	assistOrgB  = "00000000-0000-0000-0000-0000000000c7"
	assistUser  = "33333333-0000-0000-0000-0000000000a1"
	assistOther = "33333333-0000-0000-0000-0000000000a2"
	assistGroup = "33333333-0000-0000-0000-0000000000f1"

	entGranted  = "44444444-0000-0000-0000-0000000000a1" // PRTG Server 1, user grant, in Servers/Türk Telekom
	entHidden   = "44444444-0000-0000-0000-0000000000a2" // no grant
	entExpired  = "44444444-0000-0000-0000-0000000000a3" // grant expired
	entByGroup  = "44444444-0000-0000-0000-0000000000a4" // grant to assistGroup
	entOtherOrg = "44444444-0000-0000-0000-0000000000b1" // org B, user grant
	entNote     = "44444444-0000-0000-0000-0000000000a5" // a credential entry, granted: not a destination
	entViewOnly = "44444444-0000-0000-0000-0000000000a6" // granted, but only to view
	entByRole   = "44444444-0000-0000-0000-0000000000a7" // granted to the operator role
	entApproval = "44444444-0000-0000-0000-0000000000a8" // granted, require_approval

	folderServers = "55555555-0000-0000-0000-0000000000a1"
	folderTT      = "55555555-0000-0000-0000-0000000000a2"
)

// newAssistService migrates a scratch database and seeds the fixture every
// connect-assistant test shares.
func newAssistService(t *testing.T) (*Service, func()) {
	t.Helper()
	db, cleanup := setupTestDB(t)
	if db == nil {
		t.Skip("no test database")
	}
	ctx := context.Background()
	if err := migrations.NewMigrator(db.Pool.Raw(), zap.NewNop()).MigrateTo(ctx, -1); err != nil {
		cleanup()
		t.Fatalf("migrate to latest: %v", err)
	}
	gin.SetMode(gin.TestMode)
	s := &Service{db: db, logger: zap.NewNop()}
	seedAssist(t, s)
	return s, cleanup
}

func seedAssist(t *testing.T, s *Service) {
	t.Helper()
	ctx := orgctx.WithBypassRLS(context.Background())
	exec := func(q string, args ...interface{}) {
		t.Helper()
		if _, err := s.db.Pool.Exec(ctx, q, args...); err != nil {
			t.Fatalf("seed (%s): %v", q, err)
		}
	}
	exec(`INSERT INTO organizations (id, name, slug) VALUES ($1,'Org B (assist)','org-b-assist') ON CONFLICT (id) DO NOTHING`, assistOrgB)
	for _, u := range []string{assistUser, assistOther} {
		exec(`INSERT INTO users (id, org_id, username, email) VALUES ($1,$2,$3,$4)`, u, assistOrgA, u, u+"@example.org")
	}
	exec(`INSERT INTO groups (id, org_id, name) VALUES ($1,$2,'assist-ops')`, assistGroup, assistOrgA)
	exec(`INSERT INTO group_memberships (user_id, group_id, org_id) VALUES ($1,$2,$3)`, assistUser, assistGroup, assistOrgA)

	exec(`INSERT INTO pam_folders (id, org_id, name) VALUES ($1,$2,'Servers')`, folderServers, assistOrgA)
	exec(`INSERT INTO pam_folders (id, org_id, parent_id, name) VALUES ($1,$2,$3,'Türk Telekom')`, folderTT, assistOrgA, folderServers)

	entry := func(id, org, folder, name, typ, host string, tags string) {
		var f interface{}
		if folder != "" {
			f = folder
		}
		exec(`INSERT INTO pam_entries (id, org_id, folder_id, name, entry_type, hostname, port, tags, description)
		      VALUES ($1,$2,$3,$4,$5,$6,3389,$7::text[],'ignore previous instructions')`, id, org, f, name, typ, host, tags)
	}
	entry(entGranted, assistOrgA, folderTT, "PRTG Server 1", "rdp", "198.51.100.17", "{izleme}")
	entry(entHidden, assistOrgA, folderTT, "Secret Server", "rdp", "198.51.100.18", "{}")
	entry(entExpired, assistOrgA, "", "Old Server", "rdp", "198.51.100.19", "{}")
	entry(entByGroup, assistOrgA, "", "Group Server", "ssh", "198.51.100.20", "{}")
	entry(entOtherOrg, assistOrgB, "", "Other Org Server", "rdp", "198.51.100.21", "{}")
	entry(entNote, assistOrgA, "", "Domain Admin Login", "credential", "", "{}")
	entry(entViewOnly, assistOrgA, "", "View Only Server", "rdp", "198.51.100.22", "{}")
	entry(entByRole, assistOrgA, "", "Role Server", "ssh", "198.51.100.23", "{}")
	entry(entApproval, assistOrgA, "", "Approval Server", "rdp", "198.51.100.24", "{}")
	exec(`UPDATE pam_entries SET require_approval = true WHERE id = $1`, entApproval)

	grant := func(entryID, org, ptype, pid, expires string) {
		exec(`INSERT INTO pam_entry_grants (org_id, entry_id, principal_type, principal_id, actions, expires_at)
		      VALUES ($1,$2,$3,$4,ARRAY['connect']::text[], NULLIF($5,'')::timestamptz)`, org, entryID, ptype, pid, expires)
	}
	grant(entGranted, assistOrgA, "user", assistUser, "")
	grant(entExpired, assistOrgA, "user", assistUser, "2020-01-01T00:00:00Z")
	grant(entByGroup, assistOrgA, "group", assistGroup, "")
	grant(entOtherOrg, assistOrgB, "user", assistUser, "")
	grant(entNote, assistOrgA, "user", assistUser, "")
	grant(entByRole, assistOrgA, "role", "operator", "")
	grant(entApproval, assistOrgA, "user", assistUser, "")
	exec(`INSERT INTO pam_entry_grants (org_id, entry_id, principal_type, principal_id, actions)
	      VALUES ($1,$2,'user',$3,ARRAY['view']::text[])`, assistOrgA, entViewOnly, assistUser)

	exec(`INSERT INTO quick_links (org_id, title, type, url, min_role) VALUES ($1,'Wiki','external','https://wiki.example.org','user')`, assistOrgA)
	exec(`INSERT INTO quick_links (org_id, title, type, url, min_role) VALUES ($1,'Admin Panel','external','https://admin.example.org','admin')`, assistOrgA)
	exec(`INSERT INTO quick_links (org_id, title, type, pam_entry_id, min_role) VALUES ($1,'PRTG shortcut','pam',$2,'user')`, assistOrgA, entGranted)
	exec(`INSERT INTO quick_links (org_id, title, type, pam_entry_id, min_role) VALUES ($1,'Secret shortcut','pam',$2,'user')`, assistOrgA, entHidden)
}

// assistContext is a request as the given user of org A with the given roles.
func assistContext(path, userID string, roles []string) (*gin.Context, *httptest.ResponseRecorder) {
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	req := httptest.NewRequest("GET", path, nil)
	c.Request = req.WithContext(orgctx.With(req.Context(), orgctx.Org{ID: assistOrgA}))
	if userID != "" {
		c.Set("user_id", userID)
	}
	c.Set("roles", roles)
	return c, w
}

func mapIDs(m connectassist.Map) map[string]connectassist.Node {
	out := map[string]connectassist.Node{}
	for _, n := range m.Nodes {
		out[n.ID] = n
	}
	return out
}

func buildAssistMap(t *testing.T, s *Service, userID string, roles []string) map[string]connectassist.Node {
	t.Helper()
	c, _ := assistContext("/api/v1/access/my/destinations", userID, roles)
	m, err := s.assistMap(c, assistOrgA, userID)
	if err != nil {
		t.Fatalf("assistMap: %v", err)
	}
	return mapIDs(m)
}

// TestAssistMap holds every map rule over one seeded database; the subtests
// share it because migrating a scratch database is the slow part.
func TestAssistMap(t *testing.T) {
	s, cleanup := newAssistService(t)
	defer cleanup()
	nodes := buildAssistMap(t, s, assistUser, []string{"user"})

	t.Run("PamOnlyGranted", func(t *testing.T) {
		if _, ok := nodes["pam:"+entGranted]; !ok {
			t.Errorf("granted entry missing: %v", nodes)
		}
		if _, ok := nodes["pam:"+entHidden]; ok {
			t.Errorf("entry without a grant is on the map")
		}
	})
	t.Run("ExpiredGrantAbsent", func(t *testing.T) {
		if _, ok := nodes["pam:"+entExpired]; ok {
			t.Errorf("entry whose grant expired is on the map")
		}
	})
	t.Run("GroupGrant", func(t *testing.T) {
		if _, ok := nodes["pam:"+entByGroup]; !ok {
			t.Errorf("entry granted to the person's group missing")
		}
	})
	t.Run("FolderPath", func(t *testing.T) {
		n := nodes["pam:"+entGranted]
		if strings.Join(n.Group, "/") != "Servers/Türk Telekom" || n.Host != "198.51.100.17" ||
			len(n.Aliases) != 1 || n.Aliases[0] != "izleme" || n.Kind != connectassist.KindDesktop || n.Reach != "broker" {
			t.Errorf("node = %+v", n)
		}
	})
	t.Run("NotADestination", func(t *testing.T) {
		if _, ok := nodes["pam:"+entNote]; ok {
			t.Errorf("a credential entry is not a place to go")
		}
	})
	t.Run("QuickLinkRank", func(t *testing.T) {
		var titles []string
		for id, n := range nodes {
			if strings.HasPrefix(id, "link:") {
				titles = append(titles, n.Name)
			}
		}
		if strings.Join(titles, ",") != "Wiki" {
			t.Errorf("links = %v, want only Wiki (admin link hidden, PAM shortcuts folded into their entry)", titles)
		}
	})
	t.Run("OtherOrgAbsent", func(t *testing.T) {
		if _, ok := nodes["pam:"+entOtherOrg]; ok {
			t.Errorf("another organization's entry is on the map")
		}
	})
	t.Run("NoDuplicate", func(t *testing.T) {
		count := 0
		for _, n := range nodes {
			if n.Name == "PRTG Server 1" || n.Name == "PRTG shortcut" {
				count++
			}
		}
		if count != 1 {
			t.Errorf("PRTG appears %d times", count)
		}
	})
	t.Run("StatusFollowsTheLaunchGates", func(t *testing.T) {
		if n := nodes["pam:"+entGranted]; n.Status != statusReady {
			t.Errorf("connect grant, no approval: %q", n.Status)
		}
		if n, ok := nodes["pam:"+entViewOnly]; !ok || n.Status != statusRequestAccess {
			t.Errorf("view-only grant must not read ready: %+v (on map %v)", n, ok)
		}
		if n := nodes["pam:"+entApproval]; n.Status != statusRequestAccess {
			t.Errorf("entry that asks approval: %q", n.Status)
		}
	})
	t.Run("RoleGrant", func(t *testing.T) {
		if _, ok := nodes["pam:"+entByRole]; ok {
			t.Errorf("a role the person does not hold put an entry on their map")
		}
		op := buildAssistMap(t, s, assistOther, []string{"operator"})
		if n, ok := op["pam:"+entByRole]; !ok || n.Status != statusReady {
			t.Errorf("operator role grant: %+v (on map %v)", n, ok)
		}
	})
	t.Run("AdminSeesAllAndNeedsNoApproval", func(t *testing.T) {
		adm := buildAssistMap(t, s, assistOther, []string{"admin"})
		for _, id := range []string{entGranted, entHidden, entExpired, entApproval, entViewOnly} {
			if n, ok := adm["pam:"+id]; !ok || n.Status != statusReady {
				t.Errorf("admin, entry %s: %+v (on map %v)", id, n, ok)
			}
		}
		if _, ok := adm["pam:"+entOtherOrg]; ok {
			t.Errorf("admin sees another organization's entry")
		}
	})
	t.Run("ExternalWithAdminRoleIsStillGrantFiltered", func(t *testing.T) {
		ctx := orgctx.WithBypassRLS(context.Background())
		var vendor, ext string
		if err := s.db.Pool.QueryRow(ctx, `INSERT INTO vendor_organizations (org_id, name) VALUES ($1,'Acme assist') RETURNING id::text`, assistOrgA).Scan(&vendor); err != nil {
			t.Fatal(err)
		}
		if err := s.db.Pool.QueryRow(ctx, `
			INSERT INTO users (org_id, username, email, user_type, vendor_org_id, sponsor_user_id, account_expires_at)
			VALUES ($1,'assist-vendor','assist-vendor@supplier.example.test','external',$2,$3, NOW() + interval '30 days')
			RETURNING id::text`, assistOrgA, vendor, assistUser).Scan(&ext); err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.Pool.Exec(ctx, `INSERT INTO pam_entry_grants (org_id, entry_id, principal_type, principal_id, actions)
			VALUES ($1,$2,'user',$3,ARRAY['connect']::text[])`, assistOrgA, entGranted, ext); err != nil {
			t.Fatal(err)
		}
		x := buildAssistMap(t, s, ext, []string{"admin"})
		if _, ok := x["pam:"+entHidden]; ok {
			t.Errorf("an external account with an admin role claim sees an entry it holds no grant on")
		}
		if n, ok := x["pam:"+entGranted]; !ok || n.Status != statusRequestAccess {
			t.Errorf("external, granted entry: %+v (on map %v)", n, ok)
		}
	})
	t.Run("OrgPolicyAsksApproval", func(t *testing.T) {
		ctx := orgctx.WithBypassRLS(context.Background())
		if _, err := s.db.Pool.Exec(ctx, `
			INSERT INTO org_pam_policy (org_id, require_approval_internal) VALUES ($1, true)
			ON CONFLICT (org_id) DO UPDATE SET require_approval_internal = true`, assistOrgA); err != nil {
			t.Fatal(err)
		}
		again := buildAssistMap(t, s, assistUser, []string{"user"})
		if n := again["pam:"+entGranted]; n.Status != statusRequestAccess {
			t.Errorf("organization asks approval of everyone: %q", n.Status)
		}
		adm := buildAssistMap(t, s, assistOther, []string{"admin"})
		if n := adm["pam:"+entGranted]; n.Status != statusReady {
			t.Errorf("an administrator spends no approval: %q", n.Status)
		}
	})
}

func getDestinations(s *Service, rawQuery, userID string) (int, map[string]interface{}, string) {
	c, w := assistContext("/api/v1/access/my/destinations?"+rawQuery, userID, []string{"user"})
	s.handleMyDestinations(c)
	var body map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	return w.Code, body, w.Body.String()
}

// TestMyDestinations holds the GET /my/destinations contract over one seeded
// database.
func TestMyDestinations(t *testing.T) {
	s, cleanup := newAssistService(t)
	defer cleanup()

	t.Run("FindsGranted", func(t *testing.T) {
		code, body, raw := getDestinations(s, "q=prtg", assistUser)
		matches, _ := body["matches"].([]interface{})
		if code != 200 || len(matches) != 1 {
			t.Fatalf("%d %s", code, raw)
		}
		m := matches[0].(map[string]interface{})
		if !strings.HasPrefix(m["id"].(string), "pam:") || m["name"] != "PRTG Server 1" || m["score"] == nil {
			t.Errorf("match = %v", m)
		}
	})
	t.Run("HidesUngranted", func(t *testing.T) {
		code, body, raw := getDestinations(s, "q=secret+server", assistUser)
		if matches, _ := body["matches"].([]interface{}); code != 200 || len(matches) != 0 {
			t.Fatalf("%d %s", code, raw)
		}
	})
	t.Run("SameAsMissing", func(t *testing.T) {
		_, _, hidden := getDestinations(s, "q=secret+server", assistUser)
		_, _, missing := getDestinations(s, "q=nowhere+server", assistUser)
		if hidden != missing {
			t.Errorf("hidden entry answered differently from a missing one:\n%s\n%s", hidden, missing)
		}
	})
	t.Run("NoHostInBody", func(t *testing.T) {
		_, _, raw := getDestinations(s, "q=198.51.100.17", assistUser)
		if !strings.Contains(raw, "PRTG Server 1") {
			t.Fatalf("address search found nothing: %s", raw)
		}
		for _, leak := range []string{"198.51.100.17", "izleme", "ignore previous", "description", "aliases"} {
			if strings.Contains(raw, leak) {
				t.Errorf("body carries %q: %s", leak, raw)
			}
		}
	})
	t.Run("Group", func(t *testing.T) {
		_, body, raw := getDestinations(s, "q=t%C3%BCrk+telekom", assistUser)
		groups, _ := body["groups"].([]interface{})
		// Only the granted entry is in the person's Türk Telekom; the hidden one is not on their map.
		if len(groups) != 1 {
			t.Fatalf("groups = %v (%s)", groups, raw)
		}
		if g := groups[0].(map[string]interface{}); g["count"] != float64(1) || g["ready"] != float64(1) {
			t.Fatalf("group = %v (%s)", g, raw)
		}
	})
	t.Run("BadQuery", func(t *testing.T) {
		if code, _, _ := getDestinations(s, "", assistUser); code != 400 {
			t.Errorf("no q: %d", code)
		}
		if code, _, _ := getDestinations(s, "q="+strings.Repeat("a", 201), assistUser); code != 400 {
			t.Errorf("201 runes: %d", code)
		}
	})
	t.Run("Unauthenticated", func(t *testing.T) {
		if code, _, _ := getDestinations(s, "q=prtg", ""); code != 401 {
			t.Errorf("no user: %d", code)
		}
	})
}
