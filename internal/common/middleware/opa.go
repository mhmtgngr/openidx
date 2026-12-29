package middleware

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/opa"

	"github.com/openidx/openidx/internal/common/logsafe"
	"github.com/openidx/openidx/internal/common/orgctx"
)

// OPAAuthz returns a Gin middleware that enforces OPA authorization decisions.
// It extracts JWT claims set by upstream auth middleware (user_id, roles, groups,
// tenant_id) and queries OPA for an allow/deny decision.
//
// A request proceeds only when the policy says allow AND raises no deny. That
// second half used to be missing: the middleware read decision.Allow and used
// decision.Deny as log decoration, so authz.rego's cross-tenant-access and
// separation-of-duties rules -- the two things in the policy that exist purely
// to refuse a request an allow rule would otherwise permit -- never refused
// anything. The policy's own final_allow rule says `allow; count(deny) == 0`,
// and nothing queried it: the client asks for /v1/data/openidx/authz, which
// returns the whole document. Enforcing it here rather than switching the
// query keeps a deployment shipping an older policy (one with no final_allow
// rule) safe by the same reading.
//
// If OPA is unreachable and devMode is true, requests are allowed through.
// In production (devMode=false), unreachable OPA results in 403.
func OPAAuthz(client *opa.Client, logger *zap.Logger, devMode bool) gin.HandlerFunc {
	return opaAuthz(client, logger, devMode, false)
}

// OPAObserve asks OPA about every request as OPAAuthz does, logs the ones it
// would refuse, and refuses none.
func OPAObserve(client *opa.Client, logger *zap.Logger) gin.HandlerFunc {
	return opaAuthz(client, logger, false, true)
}

// delegatedPermissionsKey is where DelegatedPermissions leaves what OPA is told.
const delegatedPermissionsKey = "delegated_permissions"

// DelegatedPermissions resolves what was delegated to the caller, for OPAAuthz
// and OPAObserve. Mount it before them and after both the authentication and the
// TenantResolver: it reads the delegations of the organization the request acts
// in, and with no organization it reads none rather than another's. Like
// PermissionResolver it gives nothing to a caller without roles, which is what a
// personal access token is.
//
// It is not PermissionResolver's own set. admin-api mounts that one ahead of the
// TenantResolver, and the other two services do not mount it.
func DelegatedPermissions(db permissionQuerier) gin.HandlerFunc {
	return func(c *gin.Context) {
		ctx := c.Request.Context()
		rolesRaw, _ := c.Get("roles")
		roles, _ := rolesRaw.([]string)
		org, err := orgctx.From(ctx)
		if userID := c.GetString("user_id"); err == nil && org.ID != "" && userID != "" && len(roles) > 0 {
			var delegated []string
			// Bypass for the reason PermissionResolver gives; org_id is in the query.
			for _, p := range resolveDelegations(orgctx.WithBypassRLS(ctx), db, userID, org.ID) {
				delegated = append(delegated, p.Resource+":"+p.Action)
			}
			c.Set(delegatedPermissionsKey, delegated)
		}
		c.Next()
	}
}

func opaAuthz(client *opa.Client, logger *zap.Logger, devMode, observe bool) gin.HandlerFunc {
	return func(c *gin.Context) {
		// The authentication middleware sets user_id for every token it
		// accepts, to "" for one that stands for no user, and
		// service_account_id for a service account's API key.
		userID, signedIn := c.Get("user_id")
		uid, _ := userID.(string)
		if c.GetString("service_account_id") != "" {
			signedIn = true
		}

		rolesRaw, _ := c.Get("roles")
		roles, _ := rolesRaw.([]string)
		if roles == nil {
			roles = []string{}
		}

		groupsRaw, _ := c.Get("groups")
		groups, _ := groupsRaw.([]string)

		delegatedRaw, _ := c.Get(delegatedPermissionsKey)
		delegated, _ := delegatedRaw.([]string)

		tenantID, _ := c.Get("tenant_id")
		tid, _ := tenantID.(string)

		// Derive the resource type from the route gin matched, never from the
		// path the caller wrote -- see inferResourceType.
		resourceType := inferResourceType(c.FullPath())

		input := opa.Input{
			User: opa.UserContext{
				ID:                   uid,
				Roles:                roles,
				Groups:               groups,
				TenantID:             tid,
				Authenticated:        signedIn,
				Machine:              signedIn && uid == "",
				DelegatedPermissions: delegated,
			},
			Resource: opa.ResourceContext{
				Type:  resourceType,
				Route: c.FullPath(),
			},
			Method: c.Request.Method,
			Path:   c.Request.URL.Path,
		}

		decision, err := client.Authorize(c.Request.Context(), input)
		if err != nil {
			logger.Warn("OPA authorization error",
				zap.Error(err),
				logsafe.String("path", logsafe.Path(c.Request.URL.Path)),
				zap.String("user_id", uid),
			)
			if devMode || observe {
				// In development, allow through if OPA is unreachable
				c.Next()
				return
			}
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
				"error": "authorization service unavailable",
			})
			return
		}

		// Deny overrides allow, matching the policy's own final_allow rule.
		if !decision.Allow || len(decision.Deny) > 0 {
			verdict := "OPA denied request"
			if observe {
				verdict = "OPA would deny request (observe)"
			}
			logger.Info(verdict,
				logsafe.String("route", c.FullPath()),
				logsafe.String("path", logsafe.Path(c.Request.URL.Path)),
				logsafe.String("method", c.Request.Method),
				zap.String("user_id", uid),
				zap.Bool("allow", decision.Allow),
				zap.Strings("deny_reasons", decision.Deny),
			)
			if observe {
				c.Next()
				return
			}
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
				"error":   "access denied by policy",
				"reasons": decision.Deny,
			})
			return
		}

		c.Next()
	}
}

// inferResourceType maps a ROUTE TEMPLATE to the resource type OPA policies key
// on ("user", "session", "report", ...).
//
// IT TAKES THE LAST STATIC SEGMENT, NOT THE LAST SEGMENT. This read the request
// path and took whatever came last, so /api/v1/identity/users/<uuid> produced
// the UUID as the resource type -- and authz.rego keys five rules on
// input.resource.type, among them role_permissions[input.resource.type][method]
// and the "user"/"session"/"report" rules. A UUID matches none of them, so on
// EVERY endpoint that names a specific object the role-permission map silently
// did not apply and the object-scoped rules never fired. Only collection
// endpoints ever produced a type the policy could match. A rule that cannot fire
// is worse than one that denies: nothing reports it.
//
// The template's last static segment is the collection the object belongs to
// (/users/:id -> "users" -> "user"), which is the vocabulary the policy is
// written in. Callers pass c.FullPath(); an unmatched route yields "", exactly
// as a short path did before.
func inferResourceType(routeTemplate string) string {
	segments := strings.Split(strings.Trim(routeTemplate, "/"), "/")
	// Look for known resource segments: /api/v1/<service>/<resource>
	if len(segments) >= 3 {
		// e.g. /api/v1/identity/users → "user", /api/v1/identity/users/:id → "user"
		resource := ""
		for i := len(segments) - 1; i >= 0; i-- {
			if s := segments[i]; s != "" && !strings.HasPrefix(s, ":") && !strings.HasPrefix(s, "*") {
				resource = s
				break
			}
		}
		if resource == "" {
			return ""
		}
		// Strip trailing 's' for plurals to match OPA resource types
		if strings.HasSuffix(resource, "ies") {
			resource = strings.TrimSuffix(resource, "ies") + "y"
		} else if strings.HasSuffix(resource, "ses") {
			resource = strings.TrimSuffix(resource, "ses") + "s"
		} else if strings.HasSuffix(resource, "s") {
			resource = strings.TrimSuffix(resource, "s")
		}
		return resource
	}
	return ""
}
