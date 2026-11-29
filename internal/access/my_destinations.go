package access

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/connectassist"
	"github.com/openidx/openidx/internal/externalid"
)

// pamDestinationTypes are the PAM entry types a person goes to. Credentials,
// notes and documents are things an entry holds, not places, and stay off the
// map.
var pamDestinationTypes = []string{"rdp", "ssh", "vnc", "telnet", "website", "windows_app_host"}

// assistMap is every place the caller may already reach, gathered from the
// three sources that decide visibility today: the browser and agent rows of My
// Network, the PAM entries the caller holds an unexpired grant on (all of the
// organization's for an administrator, as in the entry list), and the quick
// links at or below the caller's role. A PAM quick link is left out: when its
// entry is visible the entry is already on the map, and when it is not, the
// link must not reveal it.
func (s *Service) assistMap(c *gin.Context, orgID, userID string) (connectassist.Map, error) {
	ctx := c.Request.Context()
	var m connectassist.Map

	for _, r := range s.browserResources(ctx, orgID, c) {
		m.Nodes = append(m.Nodes, connectassist.Node{
			ID: "route:" + r.ID, Name: r.Name, Kind: connectassist.KindWeb,
			Reach: r.How, Status: r.Status, Host: r.To, URL: r.Action.URL,
		})
	}
	for _, r := range s.agentResources(ctx, orgID, userID) {
		m.Nodes = append(m.Nodes, connectassist.Node{
			ID: "app:" + r.ID, Name: r.Name, Kind: connectassist.Kind(r.Kind),
			Reach: r.How, Status: r.Status, Host: r.To, URL: r.Action.URL,
		})
	}

	pam, err := s.assistPamNodes(c, orgID, userID)
	if err != nil {
		return m, err
	}
	m.Nodes = append(m.Nodes, pam...)

	links, err := s.assistLinkNodes(c, orgID)
	if err != nil {
		return m, err
	}
	m.Nodes = append(m.Nodes, links...)
	return m, nil
}

func (s *Service) assistPamNodes(c *gin.Context, orgID, userID string) ([]connectassist.Node, error) {
	ctx := c.Request.Context()
	external, err := externalid.IsExternal(ctx, s.db.Pool, orgID, userID)
	if err != nil {
		return nil, fmt.Errorf("external check: %w", err)
	}
	folders, err := s.assistFolderPaths(ctx, orgID)
	if err != nil {
		return nil, err
	}

	// An administrator of the organization sees every entry and spends no
	// approval; an external account never has that view, whatever its roles.
	admin := !external && s.pamCallerIsAdmin(c)
	orgAsksApproval := s.pamPolicyFor(ctx, orgID).RequireApprovalInternal

	// may_connect is the launch's own question (a grant carrying "connect"),
	// asked per row: a grant to view puts an entry on the map without making
	// it a place the person can open.
	query := `
		SELECT e.id::text, e.name, e.entry_type, COALESCE(e.folder_id::text, ''),
		       COALESCE(e.hostname, ''), COALESCE(e.url, ''), e.tags, e.require_approval, true AS may_connect
		  FROM pam_entries e
		 WHERE e.org_id = $1 AND e.entry_type = ANY($2)`
	args := []interface{}{orgID, pamDestinationTypes}
	if !admin {
		roles := pamCallerRoles(c)
		if roles == nil {
			roles = []string{}
		}
		groups, err := s.userGroupIDs(ctx, orgID, userID)
		if err != nil {
			return nil, fmt.Errorf("groups: %w", err)
		}
		args = append(args, userID, roles, groups)
		query = `
		SELECT e.id::text, e.name, e.entry_type, COALESCE(e.folder_id::text, ''),
		       COALESCE(e.hostname, ''), COALESCE(e.url, ''), e.tags, e.require_approval,
		       EXISTS (SELECT 1 FROM pam_entry_grants c
		                WHERE c.entry_id = e.id AND 'connect' = ANY(c.actions)
		                  AND (c.expires_at IS NULL OR c.expires_at > NOW())
		                  AND ((c.principal_type = 'user' AND c.principal_id = $3)
		                    OR (c.principal_type = 'role' AND c.principal_id = ANY($4))
		                    OR (c.principal_type = 'group' AND c.principal_id = ANY($5)))) AS may_connect
		  FROM pam_entries e
		 WHERE e.org_id = $1 AND e.entry_type = ANY($2)` + pamGrantVisibleSQL(3, 4, 5)
	}
	query += ` ORDER BY e.name LIMIT 2000`

	rows, err := s.db.Pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("pam entries: %w", err)
	}
	defer rows.Close()
	var out []connectassist.Node
	for rows.Next() {
		var id, name, typ, folderID, host, url string
		var tags []string
		var entryAsksApproval, mayConnect bool
		if err := rows.Scan(&id, &name, &typ, &folderID, &host, &url, &tags, &entryAsksApproval, &mayConnect); err != nil {
			return nil, fmt.Errorf("pam scan: %w", err)
		}
		n := connectassist.Node{
			ID: "pam:" + id, Name: name, Group: folders[folderID], Aliases: tags, Host: host,
			Kind: connectassist.Kind(kindForEntryType(typ)), Reach: reachBroker,
			Status: pamNodeStatus(admin, external, mayConnect, entryAsksApproval, orgAsksApproval),
		}
		if typ == "website" {
			n.Kind, n.Reach, n.URL = connectassist.KindWeb, "url", url
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// pamNodeStatus says whether a click would open the entry or would first have
// to ask, by the rules the launch applies (connectPamEntry): an administrator
// passes every gate; an external account always needs an approval; anyone else
// needs a grant to connect, and an approval when the entry or the organization
// asks one.
func pamNodeStatus(admin, external, mayConnect, entryAsksApproval, orgAsksApproval bool) string {
	switch {
	case admin:
		return statusReady
	case external || !mayConnect || entryAsksApproval || orgAsksApproval:
		return statusRequestAccess
	}
	return statusReady
}

// assistFolderPaths maps every PAM folder of the organization to its path,
// outermost first.
func (s *Service) assistFolderPaths(ctx context.Context, orgID string) (map[string][]string, error) {
	rows, err := s.db.Pool.Query(ctx,
		`SELECT id::text, COALESCE(parent_id::text, ''), name FROM pam_folders WHERE org_id = $1`, orgID)
	if err != nil {
		return nil, fmt.Errorf("pam folders: %w", err)
	}
	defer rows.Close()
	type folder struct{ parent, name string }
	all := map[string]folder{}
	for rows.Next() {
		var id string
		var f folder
		if err := rows.Scan(&id, &f.parent, &f.name); err != nil {
			return nil, fmt.Errorf("pam folder scan: %w", err)
		}
		all[id] = f
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	paths := make(map[string][]string, len(all))
	for id := range all {
		var rev []string
		seen := map[string]bool{}
		for cur := id; cur != "" && !seen[cur]; cur = all[cur].parent {
			f, ok := all[cur]
			if !ok {
				break
			}
			seen[cur] = true
			rev = append(rev, f.name)
		}
		path := make([]string, len(rev))
		for i, name := range rev {
			path[len(rev)-1-i] = name
		}
		paths[id] = path
	}
	return paths, nil
}

func (s *Service) assistLinkNodes(c *gin.Context, orgID string) ([]connectassist.Node, error) {
	rows, err := s.db.Pool.Query(c.Request.Context(), `
		SELECT id::text, title, url, min_role
		  FROM quick_links
		 WHERE org_id = $1 AND enabled AND type = 'external'
		 ORDER BY sort_order, title`, orgID)
	if err != nil {
		return nil, fmt.Errorf("quick links: %w", err)
	}
	defer rows.Close()
	maxRank := s.callerMaxRank(c)
	var out []connectassist.Node
	for rows.Next() {
		var id, title, url, minRole string
		if err := rows.Scan(&id, &title, &url, &minRole); err != nil {
			return nil, fmt.Errorf("quick link scan: %w", err)
		}
		if quickLinkRank(minRole) > maxRank {
			continue
		}
		out = append(out, connectassist.Node{
			ID: "link:" + id, Name: title, Kind: connectassist.KindLink,
			Reach: "url", Status: statusReady, Host: linkHost(url), URL: url,
		})
	}
	return out, rows.Err()
}

// linkHost is the host part of a link, for matching by address.
func linkHost(u string) string {
	u = strings.TrimPrefix(strings.TrimPrefix(u, "https://"), "http://")
	if i := strings.IndexAny(u, "/:?#"); i >= 0 {
		u = u[:i]
	}
	return u
}

// destination is one answer of GET /my/destinations: a place on the person's
// map and how well it matched. It carries no address, tags or description.
type destination struct {
	ID     string             `json:"id"`
	Name   string             `json:"name"`
	Kind   connectassist.Kind `json:"kind"`
	Group  []string           `json:"group"`
	Reach  string             `json:"reach"`
	Status string             `json:"status"`
	Score  int                `json:"score"`
}

// destinationGroup is a folder the question named.
type destinationGroup struct {
	Path  []string `json:"path"`
	Count int      `json:"count"`
	Ready int      `json:"ready"`
}

// handleMyDestinations — GET /my/destinations?q= (any signed-in person).
// Finds the places on the caller's own map that the question means. A place
// the caller may not see answers exactly as one that does not exist.
func (s *Service) handleMyDestinations(c *gin.Context) {
	org, err := orgctx.From(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}
	userID := c.GetString("user_id")
	if userID == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "authentication required"})
		return
	}
	q := c.Query("q")
	if strings.TrimSpace(q) == "" || utf8.RuneCountInString(q) > connectassist.MaxQueryRunes {
		c.JSON(http.StatusBadRequest, gin.H{"error": "send a search of up to 200 characters"})
		return
	}
	body, err := s.myDestinations(c, org.ID, userID, q)
	if err != nil {
		s.logger.Error("my-destinations: map failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load your destinations"})
		return
	}
	c.JSON(http.StatusOK, body)
}

// myDestinations is the answer of GET /my/destinations for one question: the
// page and the assistant's find_my_destinations both read it.
func (s *Service) myDestinations(c *gin.Context, orgID, userID, q string) (gin.H, error) {
	m, err := s.assistMap(c, orgID, userID)
	if err != nil {
		return nil, err
	}
	res := connectassist.Resolve(q, m)
	matches := make([]destination, 0, len(res.Matches))
	for _, mt := range res.Matches {
		n := mt.Node
		group := n.Group
		if group == nil {
			group = []string{}
		}
		matches = append(matches, destination{ID: n.ID, Name: n.Name, Kind: n.Kind, Group: group,
			Reach: n.Reach, Status: n.Status, Score: mt.Score})
	}
	body := gin.H{"matches": matches, "total_visible": len(m.Nodes)}
	if len(res.Groups) > 0 {
		groups := make([]destinationGroup, 0, len(res.Groups))
		for _, g := range res.Groups {
			dg := destinationGroup{Path: g.Path, Count: len(g.Members)}
			for _, n := range g.Members {
				if n.Status == statusReady {
					dg.Ready++
				}
			}
			groups = append(groups, dg)
		}
		body["groups"] = groups
	}
	return body, nil
}
