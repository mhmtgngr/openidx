package access

import (
	"fmt"
	"net/http"
	"sort"
	"time"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/appaccess"
	"github.com/openidx/openidx/internal/common/orgctx"
)

// expiresSoonWindow is how near an end counts as soon: inside it the assistant
// offers to renew.
const expiresSoonWindow = 7 * 24 * time.Hour

// maxMyRequests caps the requests one answer lists.
const maxMyRequests = 50

type entitlementApp struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type entitlementPrivileged struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Actions     []string   `json:"actions"`
	Via         string     `json:"via"`
	ExpiresAt   *time.Time `json:"expires_at"`
	ExpiresSoon bool       `json:"expires_soon"`
}

type entitlementRequest struct {
	ID          string    `json:"id"`
	Target      string    `json:"target"`
	Name        string    `json:"name"`
	Status      string    `json:"status"`
	RequestedAt time.Time `json:"requested_at"`
}

// viaRank orders how directly a grant reaches the person: a grant to them
// beats one through a group, which beats one through a role.
var viaRank = map[string]int{"user": 3, "group": 2, "role": 1}

// handleMyEntitlements — GET /my/entitlements (any signed-in person). What the
// caller holds now: the applications assigned to them, the privileged entries
// they hold an unexpired grant on (with how and until when), and their own
// access requests.
func (s *Service) handleMyEntitlements(c *gin.Context) {
	ctx := c.Request.Context()
	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}
	userID := c.GetString("user_id")
	if userID == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "authentication required"})
		return
	}
	body, err := s.myEntitlements(c, org.ID, userID)
	if err != nil {
		s.logger.Error("my-entitlements: failed to load", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load your access"})
		return
	}
	c.JSON(http.StatusOK, body)
}

// myEntitlements is what GET /my/entitlements answers; the page and the
// assistant's my_entitlements both read it.
func (s *Service) myEntitlements(c *gin.Context, orgID, userID string) (gin.H, error) {
	ctx := c.Request.Context()
	fail := func(what string, err error) (gin.H, error) { return nil, fmt.Errorf("%s: %w", what, err) }

	apps := []entitlementApp{}
	refs, err := appaccess.AppsForUser(ctx, s.db, userID, orgID)
	if err != nil {
		return fail("applications", err)
	}
	for _, a := range refs {
		apps = append(apps, entitlementApp{ID: "app:" + a.ID, Name: a.Name})
	}

	roles := pamCallerRoles(c)
	if roles == nil {
		roles = []string{}
	}
	groups, err := s.userGroupIDs(ctx, orgID, userID)
	if err != nil {
		return fail("groups", err)
	}
	rows, err := s.db.Pool.Query(ctx, `
		SELECT e.id::text, e.name, g.principal_type, g.actions, g.expires_at
		  FROM pam_entry_grants g
		  JOIN pam_entries e ON e.id = g.entry_id AND e.org_id = $1
		 WHERE g.org_id = $1
		   AND (g.expires_at IS NULL OR g.expires_at > NOW())
		   AND ((g.principal_type = 'user' AND g.principal_id = $2)
		     OR (g.principal_type = 'role' AND g.principal_id = ANY($3))
		     OR (g.principal_type = 'group' AND g.principal_id = ANY($4)))`,
		orgID, userID, roles, groups)
	if err != nil {
		return fail("grants", err)
	}
	// ends tracks, per entry, when the access that matters stops: the grants
	// that let the person connect when any does, otherwise all of them. The
	// longest-lasting of those decides, and one with no end means it does not
	// end. A permanent grant to view must not hide a grant to connect that
	// runs out tomorrow.
	type ending struct {
		connect, forever bool
		at               *time.Time
	}
	byEntry := map[string]*entitlementPrivileged{}
	ends := map[string]*ending{}
	for rows.Next() {
		var id, name, via string
		var actions []string
		var expires *time.Time
		if err := rows.Scan(&id, &name, &via, &actions, &expires); err != nil {
			rows.Close()
			return fail("grant scan", err)
		}
		p := byEntry[id]
		if p == nil {
			p = &entitlementPrivileged{ID: "pam:" + id, Name: name, Via: via}
			byEntry[id] = p
			ends[id] = &ending{}
		}
		if viaRank[via] > viaRank[p.Via] {
			p.Via = via
		}
		p.Actions = unionStrings(p.Actions, actions)

		e := ends[id]
		connects := containsString(actions, "connect")
		if e.connect && !connects {
			continue // a connect grant already decides; this one cannot
		}
		if connects && !e.connect {
			*e = ending{connect: true} // start over on the grants that matter
		}
		switch {
		case expires == nil:
			e.forever, e.at = true, nil
		case !e.forever && (e.at == nil || expires.After(*e.at)):
			e.at = expires
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return fail("grants", err)
	}
	privileged := make([]entitlementPrivileged, 0, len(byEntry))
	now := time.Now()
	for id, p := range byEntry {
		p.ExpiresAt = ends[id].at
		sort.Strings(p.Actions)
		p.ExpiresSoon = p.ExpiresAt != nil && p.ExpiresAt.Sub(now) <= expiresSoonWindow
		privileged = append(privileged, *p)
	}
	sort.Slice(privileged, func(i, j int) bool { return privileged[i].Name < privileged[j].Name })

	requests := []entitlementRequest{}
	rrows, err := s.db.Pool.Query(ctx, `
		SELECT r.id::text, r.entry_id::text, COALESCE(e.name, ''), r.status, r.created_at
		  FROM pam_entry_access_requests r
		  LEFT JOIN pam_entries e ON e.id = r.entry_id AND e.org_id = $1
		 WHERE r.org_id = $1 AND r.requester_id = $2
		 ORDER BY r.created_at DESC
		 LIMIT $3`, orgID, userID, maxMyRequests)
	if err != nil {
		return fail("requests", err)
	}
	defer rrows.Close()
	for rrows.Next() {
		var r entitlementRequest
		var entryID string
		if err := rrows.Scan(&r.ID, &entryID, &r.Name, &r.Status, &r.RequestedAt); err != nil {
			return fail("request scan", err)
		}
		r.Target = "pam:" + entryID
		requests = append(requests, r)
	}
	if err := rrows.Err(); err != nil {
		return fail("requests", err)
	}

	appRequests, err := s.myAppRequests(c, orgID, userID)
	if err != nil {
		return fail("app requests", err)
	}
	return gin.H{"applications": apps, "privileged": privileged, "requests": requests, "app_requests": appRequests}, nil
}

func containsString(list []string, want string) bool {
	for _, x := range list {
		if x == want {
			return true
		}
	}
	return false
}

// unionStrings adds the members of b that a does not have yet.
func unionStrings(a, b []string) []string {
	seen := make(map[string]bool, len(a))
	for _, x := range a {
		seen[x] = true
	}
	for _, x := range b {
		if !seen[x] {
			a = append(a, x)
			seen[x] = true
		}
	}
	return a
}
