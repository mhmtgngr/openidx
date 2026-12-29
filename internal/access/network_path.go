// The path from one device or person to one application, hop by hop.
//
// An administrator names the two ends and reads each hop in the order a
// connection needs it: identity, controller, router, service, dial policy,
// terminator, target. Each hop is ok, fail or unknown. The answers come from
// stored state and the controller's management API; nothing is written and
// nothing is dialed.
//
// A person does not always dial with an identity of their own. A network
// resource is reached from one of their devices, and a web application the
// access service hosts is dialed by the access service for them; the trace
// follows the identity that dials and says which one it is (Via).
//
// "unknown" is an answer of its own. The server cannot see the network between
// a device and a router, or reach a target the way the device would, and a read
// that failed proves nothing either way. No hop is ok on a question that was
// not answered.
//
// The response carries codes and counts, not sentences: the console words them
// in the reader's language. It names no router, terminator or address, which
// are the install's and not one organization's.
package access

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/accessdecision"
	"github.com/openidx/openidx/internal/common/orgctx"
)

const (
	pathOK      = "ok"
	pathFail    = "fail"
	pathUnknown = "unknown"

	pathHopIdentity   = "identity"
	pathHopController = "controller"
	pathHopRouter     = "router"
	pathHopService    = "service"
	pathHopPolicy     = "policy"
	pathHopTerminator = "terminator"
	pathHopTarget     = "target"

	// pathReportFresh is how old a device's tunnel report may be and still
	// describe the device now.
	pathReportFresh = 15 * time.Minute

	// What dials for a person, when it is not their own identity.
	pathViaDevice = "device"
	pathViaProxy  = "access_service"

	pathJudgedAtConnect = "judged_at_connect"
)

// pathHop is one hop's answer. Code says why, for the console to word; Count
// and Total are the numbers some codes are about.
type pathHop struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Code   string `json:"code"`
	Count  *int   `json:"count,omitempty"`
	Total  *int   `json:"total,omitempty"`
}

func hop(id, status, code string) pathHop { return pathHop{ID: id, Status: status, Code: code} }

func (h pathHop) counted(n, total int) pathHop {
	h.Count, h.Total = &n, &total
	return h
}

// pathSubject is the near end: a device or a person of this organization, with
// what the organization's rows say about it.
type pathSubject struct {
	Type string `json:"type"` // "device" or "user"
	ID   string `json:"id"`
	Name string `json:"name"`
	// Via is what dials for a person: "device" (ViaName is which) or
	// "access_service"; "" is the subject's own identity.
	Via     string `json:"via,omitempty"`
	ViaName string `json:"via_name,omitempty"`
	zitiID  string
	// refused is why the stored rows already keep the subject out, or "".
	refused string
	// tunnel is a device's last tunnel report, when it is recent.
	tunnel *agentTunnelStatus
}

// pathApp is the far end and the overlay service that carries it.
type pathApp struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	service string
	network bool
	// proxied is a web application the access service dials for the person.
	proxied bool
	// refused is why the application has no path at all, or "".
	refused string
}

var errPathNotFound = errors.New("not found")

func (s *Service) pathDevice(ctx context.Context, orgID, agentID string) (pathSubject, error) {
	sub := pathSubject{Type: "device", ID: agentID}
	var status string
	var quarantined bool
	var tunnelRaw []byte
	var tunnelSeen *time.Time
	err := s.db.Pool.QueryRow(ctx, `
		SELECT COALESCE(NULLIF(hostname,''), metadata->>'hostname', agent_id), status,
		       quarantined_at IS NOT NULL, COALESCE(ziti_identity_id,''), tunnel_status, tunnel_last_seen
		  FROM enrolled_agents WHERE agent_id = $1 AND org_id = $2`, agentID, orgID).
		Scan(&sub.Name, &status, &quarantined, &sub.zitiID, &tunnelRaw, &tunnelSeen)
	if errors.Is(err, pgx.ErrNoRows) {
		return sub, errPathNotFound
	}
	if err != nil {
		return sub, err
	}
	switch {
	case quarantined:
		sub.refused = "device_quarantined"
	case status != "active":
		sub.refused = "device_not_active"
	}
	if tunnelSeen != nil && time.Since(*tunnelSeen) <= pathReportFresh && len(tunnelRaw) > 0 {
		var t agentTunnelStatus
		if json.Unmarshal(tunnelRaw, &t) == nil {
			sub.tunnel = &t
		}
	}
	return sub, nil
}

func (s *Service) pathUser(ctx context.Context, orgID, userID string, app pathApp) (pathSubject, error) {
	sub := pathSubject{Type: "user", ID: userID}
	var enabled bool
	err := s.db.Pool.QueryRow(ctx,
		`SELECT username, COALESCE(enabled, false) FROM users WHERE id::text = $1 AND org_id = $2`,
		userID, orgID).Scan(&sub.Name, &enabled)
	if errors.Is(err, pgx.ErrNoRows) {
		return sub, errPathNotFound
	}
	if err != nil {
		return sub, err
	}
	if !enabled {
		sub.refused = "user_disabled"
	}
	switch {
	case app.network:
		return s.pathUserDevice(ctx, orgID, sub)
	case app.proxied:
		sub.Via = pathViaProxy
		return sub, nil
	}
	// A device's identity is recorded with its owner's user_id too; the
	// person's own is the one with no agent.
	err = s.db.Pool.QueryRow(ctx, `
		SELECT ziti_id FROM ziti_identities WHERE user_id::text = $1 AND org_id = $2 AND agent_id IS NULL
		 ORDER BY enrolled DESC, created_at LIMIT 1`, userID, orgID).Scan(&sub.zitiID)
	if errors.Is(err, pgx.ErrNoRows) {
		return sub, nil
	}
	return sub, err
}

// pathUserDevice gives a person's trace the device it goes through: a usable
// one before one that is not, then the one that reported last.
func (s *Service) pathUserDevice(ctx context.Context, orgID string, sub pathSubject) (pathSubject, error) {
	sub.Via = pathViaDevice
	var agentID string
	err := s.db.Pool.QueryRow(ctx, `
		SELECT agent_id FROM enrolled_agents WHERE enrolled_by_user_id::text = $1 AND org_id = $2
		 ORDER BY (status = 'active' AND quarantined_at IS NULL) DESC, last_report_at DESC NULLS LAST, agent_id
		 LIMIT 1`, sub.ID, orgID).Scan(&agentID)
	if errors.Is(err, pgx.ErrNoRows) {
		if sub.refused == "" {
			sub.refused = "no_device"
		}
		return sub, nil
	}
	if err != nil {
		return sub, err
	}
	device, err := s.pathDevice(ctx, orgID, agentID)
	if err != nil {
		return sub, err
	}
	sub.ViaName, sub.zitiID, sub.tunnel = device.Name, device.zitiID, device.tunnel
	if sub.refused == "" {
		sub.refused = device.refused
	}
	return sub, nil
}

// pathApplication resolves an application of the organization to the service
// the overlay dials for it: a web application's route names it, a network
// resource's is derived from its id.
func (s *Service) pathApplication(ctx context.Context, orgID, appID string) (pathApp, error) {
	app := pathApp{ID: appID}
	var enabled, onOverlay, browzer bool
	var kind, routeService, hostingMode string
	err := s.db.Pool.QueryRow(ctx, `
		SELECT a.name, COALESCE(a.enabled, false), COALESCE(a.kind, 'web'),
		       COALESCE(r.ziti_enabled, false), COALESCE(r.ziti_service_name, ''),
		       COALESCE(r.hosting_mode, 'identity'), COALESCE(r.browzer_enabled, false)
		  FROM applications a
		  LEFT JOIN proxy_routes r ON r.id = a.route_id AND r.org_id = a.org_id
		 WHERE a.id::text = $1 AND a.org_id = $2`, appID, orgID).
		Scan(&app.Name, &enabled, &kind, &onOverlay, &routeService, &hostingMode, &browzer)
	if errors.Is(err, pgx.ErrNoRows) {
		return app, errPathNotFound
	}
	if err != nil {
		return app, err
	}
	switch {
	case kind == "network":
		app.service, app.network = networkServiceName(appID), true
	case onOverlay:
		app.service = routeService
		app.proxied = !isRouterHosted(DesiredRoute{HostingMode: hostingMode, BrowZerEnabled: browzer}.EffectiveMode())
	}
	switch {
	case !enabled:
		app.refused = "app_disabled"
	case app.service == "":
		app.refused = "app_not_on_overlay"
	}
	return app, nil
}

// ---- What the controller says ----

type pathIdentity struct {
	Disabled       bool                   `json:"disabled"`
	Authenticators map[string]interface{} `json:"authenticators"`
	Enrollment     map[string]interface{} `json:"enrollment"`
	ExternalID     *string                `json:"externalId"`
	RouterLink     bool                   `json:"hasEdgeRouterConnection"`
}

// pathAdvice is the controller's own answer to "may this identity dial this
// service, and which routers would carry it".
type pathAdvice struct {
	IsDialAllowed bool `json:"isDialAllowed"`
	CommonRouters []struct {
		IsOnline bool `json:"isOnline"`
	} `json:"commonRouters"`
}

type pathRouterRef struct {
	ID       string `json:"id"`
	IsOnline bool   `json:"isOnline"`
}

type pathTerminator struct {
	RouterID   string `json:"routerId"`
	ServiceID  string `json:"serviceId"`
	Precedence string `json:"precedence"`
}

// healthy: a terminator whose health check failed has the precedence "failed".
func (t pathTerminator) healthy() bool { return t.Precedence != "failed" }

type pathPolicy struct {
	Type              string   `json:"type"`
	PostureCheckRoles []string `json:"postureCheckRoles"`
}

// pathGet reads one management object into out. found is false for a 404.
func (zm *ZitiManager) pathGet(path string, out interface{}) (found bool, err error) {
	data, status, err := zm.mgmtRequest("GET", "/edge/management/v1/"+path, nil)
	if err != nil {
		return false, err
	}
	if status == http.StatusNotFound {
		return false, nil
	}
	if status != http.StatusOK {
		return false, fmt.Errorf("unexpected status %d from the controller", status)
	}
	return true, json.Unmarshal(data, &struct {
		Data interface{} `json:"data"`
	}{out})
}

// pathEntityID returns the controller's id for the service or identity of that
// name, "" when it has none.
func (zm *ZitiManager) pathEntityID(collection, name string) (string, error) {
	var found []edgeEntity
	if _, err := zm.pathGet(collection+"?filter="+zitiFilterEquals("name", name), &found); err != nil {
		return "", err
	}
	for _, e := range found {
		if e.Name == name {
			return e.ID, nil
		}
	}
	return "", nil
}

// ---- The walk ----

// networkPath walks the hops. access is what OpenIDX's own access decision says
// about a person (pathAccess), "" when it has nothing against them.
func (s *Service) networkPath(ctx context.Context, sub pathSubject, app pathApp, access string) []pathHop {
	zm := s.ziti()
	controllerCode := ""
	if zm == nil {
		controllerCode = "overlay_not_configured"
	} else if _, err := zm.GetControllerVersion(ctx); err != nil {
		s.logger.Warn("network path: the controller did not answer", zap.Error(err))
		controllerCode = "controller_unreachable"
	}
	controller := hop(pathHopController, pathOK, "controller_answers")
	if controllerCode != "" {
		controller = hop(pathHopController, pathFail, controllerCode)
	}

	failedRead := func(what string, err error) {
		s.logger.Warn("network path: a controller read failed", zap.String("what", what), zap.Error(err))
	}

	// Identity.
	identity := hop(pathHopIdentity, pathOK, "identity_valid")
	var ident pathIdentity
	identKnown := false
	var lookupErr error
	if sub.Via == pathViaProxy && controllerCode == "" {
		sub.zitiID, lookupErr = zm.pathEntityID("identities", accessProxyIdentityName)
	}
	switch {
	case sub.refused != "":
		identity = hop(pathHopIdentity, pathFail, sub.refused)
	case lookupErr != nil:
		failedRead("access service identity", lookupErr)
		identity = hop(pathHopIdentity, pathUnknown, "controller_read_failed")
	case sub.zitiID == "" && sub.Via != pathViaProxy:
		identity = hop(pathHopIdentity, pathFail, "no_overlay_identity")
	case controllerCode != "":
		identity = hop(pathHopIdentity, pathUnknown, "controller_unavailable")
	case sub.zitiID == "":
		identity = hop(pathHopIdentity, pathFail, "proxy_identity_missing")
	}
	if sub.zitiID != "" && controllerCode == "" {
		found, err := zm.pathGet("identities/"+url.PathEscape(sub.zitiID), &ident)
		identKnown = err == nil && found
		if identity.Status == pathOK {
			switch {
			case err != nil:
				failedRead("identity", err)
				identity = hop(pathHopIdentity, pathUnknown, "controller_read_failed")
			case !found:
				identity = hop(pathHopIdentity, pathFail, "identity_missing")
			case ident.Disabled:
				identity = hop(pathHopIdentity, pathFail, "identity_disabled")
			case len(ident.Authenticators) == 0 && len(ident.Enrollment) > 0:
				identity = hop(pathHopIdentity, pathFail, "identity_not_enrolled")
			case len(ident.Authenticators) == 0 && (ident.ExternalID == nil || *ident.ExternalID == ""):
				identity = hop(pathHopIdentity, pathFail, "identity_no_credential")
			}
		}
	}

	// Service.
	service := hop(pathHopService, pathOK, "service_exists")
	serviceID := ""
	switch {
	case app.refused != "":
		service = hop(pathHopService, pathFail, app.refused)
	case controllerCode != "":
		service = hop(pathHopService, pathUnknown, "controller_unavailable")
	default:
		id, err := zm.pathEntityID("services", app.service)
		switch {
		case err != nil:
			failedRead("service", err)
			service = hop(pathHopService, pathUnknown, "controller_read_failed")
		case id == "":
			service = hop(pathHopService, pathFail, "service_missing")
		default:
			serviceID = id
		}
	}

	// The controller's advice for the pair, which the router and policy hops
	// both read.
	var advice pathAdvice
	adviceKnown := false
	if identKnown && serviceID != "" {
		found, err := zm.pathGet("identities/"+url.PathEscape(sub.zitiID)+"/policy-advice/"+url.PathEscape(serviceID), &advice)
		if err != nil {
			failedRead("policy advice", err)
		}
		adviceKnown = err == nil && found
	}

	return []pathHop{
		identity,
		controller,
		s.pathRouterHop(sub, ident, identKnown, advice, adviceKnown),
		service,
		s.pathPolicyHop(serviceID, advice, adviceKnown, access),
		s.pathTerminatorHop(serviceID),
		pathTargetHop(sub, app),
	}
}

// pathRouterHop: the routers both the identity and the service may use, those
// online, and whether the identity is connected to one now.
func (s *Service) pathRouterHop(sub pathSubject, ident pathIdentity, identKnown bool, advice pathAdvice, adviceKnown bool) pathHop {
	if !identKnown || !adviceKnown {
		return hop(pathHopRouter, pathUnknown, "router_not_checked")
	}
	online := 0
	for _, r := range advice.CommonRouters {
		if r.IsOnline {
			online++
		}
	}
	total := len(advice.CommonRouters)
	switch {
	case total == 0:
		return hop(pathHopRouter, pathFail, "no_common_router").counted(0, 0)
	case online == 0:
		return hop(pathHopRouter, pathFail, "routers_offline").counted(0, total)
	case ident.RouterLink:
		return hop(pathHopRouter, pathOK, "identity_connected").counted(online, total)
	case sub.tunnel != nil && (sub.tunnel.State == "down" || sub.tunnel.State == "stopped"):
		return hop(pathHopRouter, pathFail, "tunnel_not_running").counted(online, total)
	default:
		return hop(pathHopRouter, pathUnknown, "identity_not_connected").counted(online, total)
	}
}

// pathPolicyHop: OpenIDX's decision about the person, the controller's dial
// answer, and whether something is still to be judged at the connection.
func (s *Service) pathPolicyHop(serviceID string, advice pathAdvice, adviceKnown bool, access string) pathHop {
	switch {
	case access != "" && access != pathJudgedAtConnect:
		return hop(pathHopPolicy, pathFail, access)
	case !adviceKnown:
		return hop(pathHopPolicy, pathUnknown, "policy_not_checked")
	case !advice.IsDialAllowed:
		return hop(pathHopPolicy, pathFail, "dial_not_allowed")
	}
	policies, err := listAllPaged[pathPolicy](s.ziti(), "services/"+url.PathEscape(serviceID)+"/service-policies")
	if err != nil {
		s.logger.Warn("network path: a controller read failed", zap.String("what", "service policies"), zap.Error(err))
		return hop(pathHopPolicy, pathUnknown, "controller_read_failed")
	}
	for _, p := range policies {
		if p.Type == "Dial" && len(p.PostureCheckRoles) > 0 {
			return hop(pathHopPolicy, pathUnknown, "posture_judged_at_dial")
		}
	}
	if access == pathJudgedAtConnect {
		return hop(pathHopPolicy, pathUnknown, pathJudgedAtConnect)
	}
	return hop(pathHopPolicy, pathOK, "dial_allowed")
}

// pathTerminatorHop: whether something is bound to the service on a router
// that is online, and not marked failed by a health check.
func (s *Service) pathTerminatorHop(serviceID string) pathHop {
	if serviceID == "" {
		return hop(pathHopTerminator, pathUnknown, "terminator_not_checked")
	}
	zm := s.ziti()
	base := "services/" + url.PathEscape(serviceID)
	terminators, err := listAllPaged[pathTerminator](zm, base+"/terminators")
	if err == nil && len(terminators) == 0 {
		return hop(pathHopTerminator, pathFail, "no_terminator").counted(0, 0)
	}
	var routers []pathRouterRef
	if err == nil {
		routers, err = listAllPaged[pathRouterRef](zm, "edge-routers")
	}
	if err != nil {
		s.logger.Warn("network path: a controller read failed", zap.String("what", "terminators"), zap.Error(err))
		return hop(pathHopTerminator, pathUnknown, "controller_read_failed")
	}
	online := map[string]bool{}
	for _, r := range routers {
		online[r.ID] = r.IsOnline
	}
	up, reachable := 0, 0
	for _, t := range terminators {
		if online[t.RouterID] {
			reachable++
			if t.healthy() {
				up++
			}
		}
	}
	switch {
	case reachable == 0:
		return hop(pathHopTerminator, pathFail, "terminator_router_offline").counted(0, len(terminators))
	case up == 0:
		return hop(pathHopTerminator, pathFail, "terminator_unhealthy").counted(0, len(terminators))
	}
	return hop(pathHopTerminator, pathOK, "terminator_present").counted(up, len(terminators))
}

// pathTargetHop: the server cannot reach the target as the device would. What
// it has is the device's own count of dials that failed.
func pathTargetHop(sub pathSubject, app pathApp) pathHop {
	if sub.tunnel != nil && app.service != "" {
		for _, svc := range sub.tunnel.Services {
			if svc.Name == app.service && svc.DialFailures > 0 {
				return hop(pathHopTarget, pathFail, "device_reports_dial_failures").counted(svc.DialFailures, svc.DialFailures)
			}
		}
	}
	return hop(pathHopTarget, pathUnknown, "target_not_observable")
}

// handleNetworkPath answers GET /network-path?app=<id>&device=<agent_id> or
// &user=<id>.
func (s *Service) handleNetworkPath(c *gin.Context) {
	ctx := c.Request.Context()
	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}
	appID, device, user := c.Query("app"), c.Query("device"), c.Query("user")
	if appID == "" || (device == "") == (user == "") {
		c.JSON(http.StatusBadRequest, gin.H{"error": "app and exactly one of device or user are required"})
		return
	}
	if _, err := uuid.Parse(appID); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "application not found"})
		return
	}

	app, err := s.pathApplication(ctx, org.ID, appID)
	if err != nil {
		s.pathLoadError(c, "application not found", err)
		return
	}
	var sub pathSubject
	if device != "" {
		sub, err = s.pathDevice(ctx, org.ID, device)
		if err != nil {
			s.pathLoadError(c, "device not found", err)
			return
		}
	} else {
		sub, err = s.pathUser(ctx, org.ID, user, app)
		if err != nil {
			s.pathLoadError(c, "user not found", err)
			return
		}
	}

	access := ""
	if sub.Type == "user" && app.refused == "" {
		if access, err = s.pathAccess(ctx, org.ID, sub, appID); err != nil {
			s.logger.Error("network path: could not evaluate the person's access", zap.Error(err))
			c.JSON(http.StatusInternalServerError, gin.H{"error": "evaluation failed"})
			return
		}
	}

	hops := s.networkPath(ctx, sub, app, access)
	first := ""
	for _, h := range hops {
		if h.Status == pathFail {
			first = h.ID
			break
		}
	}
	c.JSON(http.StatusOK, gin.H{"application": app, "subject": sub, "hops": hops, "first_failing": first})
}

// pathAccess is what the access decision says about a person before they
// connect: a refusal's code, pathJudgedAtConnect when the answer waits for the
// connection (a condition on the situation, or rules only the access service
// applies), or "".
func (s *Service) pathAccess(ctx context.Context, orgID string, sub pathSubject, appID string) (string, error) {
	if !s.assignmentBindsApp(ctx, appID, orgID) {
		if sub.Via == pathViaProxy {
			// The route's own rules decide, at the request.
			return pathJudgedAtConnect, nil
		}
		return "", nil
	}
	roles, err := s.userRoleNames(ctx, sub.ID, orgID)
	if err != nil {
		return "", err
	}
	d, err := accessdecision.Evaluate(ctx, s.db, true,
		accessdecision.Subject{UserID: sub.ID, OrgID: orgID, Roles: roles}, appID)
	if err != nil {
		return "", err
	}
	if d.Grant == "" {
		return "not_assigned", nil
	}
	access := ""
	for _, c := range d.Conditions {
		if c.Name == accessdecision.ConditionEngagement {
			if !c.Satisfied {
				return "no_engagement", nil
			}
			continue
		}
		access = pathJudgedAtConnect
	}
	return access, nil
}

func (s *Service) pathLoadError(c *gin.Context, notFound string, err error) {
	if errors.Is(err, errPathNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": notFound})
		return
	}
	s.logger.Error("network path: could not read the organization's records", zap.Error(err))
	c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to trace the path"})
}

// ---- Router coverage ----

// routerCoverage is one application that depends on one online router, or has
// none. RoutersOnline is the smaller of its two ends.
type routerCoverage struct {
	ApplicationID string `json:"application_id"`
	Name          string `json:"name"`
	RoutersOnline int    `json:"routers_online"`
}

// pathCarriers is what router coverage reads once for every application.
type pathCarriers struct {
	services map[string]string          // name to id
	hosts    map[string]map[string]bool // service id to the online routers hosting it
}

func (zm *ZitiManager) pathCarriers() (pathCarriers, error) {
	out := pathCarriers{services: map[string]string{}, hosts: map[string]map[string]bool{}}
	services, err := listAllPaged[edgeEntity](zm, "services")
	if err != nil {
		return out, err
	}
	for _, e := range services {
		out.services[e.Name] = e.ID
	}
	routers, err := listAllPaged[pathRouterRef](zm, "edge-routers")
	if err != nil {
		return out, err
	}
	online := map[string]bool{}
	for _, r := range routers {
		online[r.ID] = r.IsOnline
	}
	terminators, err := listAllPaged[pathTerminator](zm, "terminators")
	if err != nil {
		return out, err
	}
	for _, t := range terminators {
		if !online[t.RouterID] || !t.healthy() {
			continue
		}
		if out.hosts[t.ServiceID] == nil {
			out.hosts[t.ServiceID] = map[string]bool{}
		}
		out.hosts[t.ServiceID][t.RouterID] = true
	}
	return out, nil
}

// handleRouterCoverage answers GET /network-path/router-coverage: the
// organization's overlay applications that stop when one router does, or that
// no online router carries. Two routers are needed at both ends: routers a
// client may enter by for the service, and routers that host it. The second is
// what a site with one router lacks, however many the install has. An application whose routers could not be read is counted in
// unchecked and never taken to be covered.
func (s *Service) handleRouterCoverage(c *gin.Context) {
	ctx := c.Request.Context()
	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}
	rows, err := s.db.Pool.Query(ctx, `
		SELECT a.id::text, a.name, COALESCE(a.kind, 'web'), COALESCE(r.ziti_service_name, '')
		  FROM applications a
		  LEFT JOIN proxy_routes r ON r.id = a.route_id AND r.org_id = a.org_id
		 WHERE a.org_id = $1 AND a.enabled = true
		   AND (a.kind = 'network' OR (r.ziti_enabled = true AND COALESCE(r.ziti_service_name, '') <> ''))
		 ORDER BY a.name`, org.ID)
	if err != nil {
		s.pathLoadError(c, "", err)
		return
	}
	var apps []pathApp
	for rows.Next() {
		var app pathApp
		var kind string
		if err := rows.Scan(&app.ID, &app.Name, &kind, &app.service); err != nil {
			rows.Close()
			s.pathLoadError(c, "", err)
			return
		}
		if kind == "network" {
			app.service = networkServiceName(app.ID)
		}
		apps = append(apps, app)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		s.pathLoadError(c, "", err)
		return
	}

	short := []routerCoverage{}
	unchecked := len(apps)
	zm := s.ziti()
	if zm != nil && len(apps) > 0 {
		carriers, err := zm.pathCarriers()
		if err != nil {
			s.logger.Warn("network path: could not read what hosts the applications", zap.Error(err))
			c.JSON(http.StatusOK, gin.H{"applications": short, "total": len(apps), "unchecked": unchecked})
			return
		}
		unchecked = 0
		for _, app := range apps {
			id := carriers.services[app.service]
			online := len(carriers.hosts[id])
			// One host or none is already the answer; more needs the entry side.
			if online >= 2 {
				routers, err := listAllPaged[pathRouterRef](zm, "services/"+url.PathEscape(id)+"/edge-routers")
				if err != nil {
					s.logger.Warn("network path: could not read an application's routers", zap.Error(err))
					unchecked++
					continue
				}
				entry := 0
				for _, r := range routers {
					if r.IsOnline {
						entry++
					}
				}
				online = min(online, entry)
			}
			if online < 2 {
				short = append(short, routerCoverage{ApplicationID: app.ID, Name: app.Name, RoutersOnline: online})
			}
		}
	}
	c.JSON(http.StatusOK, gin.H{"applications": short, "total": len(apps), "unchecked": unchecked})
}
