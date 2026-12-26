// Package middleware provides HTTP middleware for OpenIDX services
package middleware

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/jackc/pgx/v5"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"

	"github.com/openidx/openidx/internal/common/jwksverify"
	"github.com/openidx/openidx/internal/common/logsafe"
	"github.com/openidx/openidx/internal/common/orgctx"
)

// CORS returns a middleware that handles CORS headers
func CORS(allowedOrigins ...string) gin.HandlerFunc {
	return func(c *gin.Context) {
		origin := c.GetHeader("Origin")
		// Allow requests with no Origin header (non-browser requests like health checks)
		if origin == "" {
			c.Next()
			return
		}
		allowed := false
		if len(allowedOrigins) == 0 || (len(allowedOrigins) == 1 && allowedOrigins[0] == "*") {
			c.Header("Access-Control-Allow-Origin", "*")
			allowed = true
		} else {
			for _, o := range allowedOrigins {
				if o == origin {
					c.Header("Access-Control-Allow-Origin", origin)
					c.Header("Vary", "Origin")
					allowed = true
					break
				}
			}
		}
		if !allowed {
			c.AbortWithStatus(http.StatusForbidden)
			return
		}
		c.Header("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
		c.Header("Access-Control-Allow-Headers", "Origin, Content-Type, Authorization, X-Request-ID")
		c.Header("Access-Control-Expose-Headers", "X-Request-ID, X-Total-Count, X-Exported-Count")
		c.Header("Access-Control-Max-Age", "86400")

		if c.Request.Method == "OPTIONS" {
			c.AbortWithStatus(http.StatusNoContent)
			return
		}

		c.Next()
	}
}

// RequestID adds a unique request ID to each request. An inbound X-Request-ID is
// adopted only when it is id-shaped; see logsafe.PlausibleID for why a rejected
// one is replaced rather than cleaned.
func RequestID() gin.HandlerFunc {
	return func(c *gin.Context) {
		requestID := c.GetHeader("X-Request-ID")
		if !logsafe.PlausibleID(requestID) {
			requestID = uuid.New().String()
		}
		c.Set("request_id", requestID)
		c.Header("X-Request-ID", requestID)
		c.Next()
	}
}

// APIKeyValidator validates API keys and returns key info
type APIKeyValidator interface {
	ValidateAPIKey(ctx context.Context, rawKey string) (*APIKeyInfo, error)
}

// APIKeyInfo holds validated API key information
type APIKeyInfo struct {
	KeyID            string
	UserID           string
	ServiceAccountID string
	Scopes           []string
	// OrgID is the organization the key belongs to. The auth path
	// sets the request's org_id from it — the API-key analog of the
	// JWT org_id claim — so the tenant resolver scopes API-key callers
	// to the key's org.
	OrgID string
}

// Auth validates JWT tokens via JWKS
func Auth(jwksURL string) gin.HandlerFunc {
	return AuthWithAPIKey(jwksURL, nil)
}

// AuthWithAPIKey validates JWT tokens via JWKS, with optional API key support
func AuthWithAPIKey(jwksURL string, apiKeyValidator APIKeyValidator) gin.HandlerFunc {
	return func(c *gin.Context) {
		authHeader := c.GetHeader("Authorization")
		if authHeader == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"error": "missing authorization header",
			})
			return
		}

		parts := strings.Split(authHeader, " ")
		if len(parts) != 2 || strings.ToLower(parts[0]) != "bearer" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"error": "invalid authorization header format",
			})
			return
		}

		tokenString := parts[1]

		// Check if this is an API key (starts with "oidx_")
		if strings.HasPrefix(tokenString, "oidx_") && apiKeyValidator != nil {
			keyInfo, err := apiKeyValidator.ValidateAPIKey(c.Request.Context(), tokenString)
			if err != nil {
				c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
					"error": fmt.Sprintf("invalid API key: %v", err),
				})
				return
			}
			// The key's org, or the default org for a key that records
			// none. It is the API-key analog of the JWT org_id claim: the
			// tenant resolver scopes the request to it where it runs after
			// this middleware, and where it ran before, the key may only be
			// used in the organization it belongs to.
			keyOrg := keyInfo.OrgID
			if keyOrg == "" {
				keyOrg = DefaultOrgID
			}
			if !CredentialOrgAllowed(c, keyOrg, nil) {
				c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
					"error": ErrWrongOrganization.Error(),
				})
				return
			}
			if needed, ok := apiKeyMayCall(keyInfo.Scopes, c.Request.Method, c.FullPath()); !ok {
				c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
					"error":          "insufficient_scope",
					"message":        "this API key's scopes do not cover the request",
					"required_scope": needed,
				})
				return
			}
			// Set context from API key
			if keyInfo.UserID != "" {
				c.Set("user_id", keyInfo.UserID)
			}
			if keyInfo.ServiceAccountID != "" {
				c.Set("service_account_id", keyInfo.ServiceAccountID)
			}
			c.Set("org_id", keyOrg)
			c.Set("api_key_id", keyInfo.KeyID)
			c.Set("scopes", keyInfo.Scopes)
			c.Set("auth_method", "api_key")
			// API keys get admin role for service accounts
			if keyInfo.ServiceAccountID != "" {
				c.Set("roles", []string{"service_account"})
			}
			c.Next()
			return
		}

		// Parse the token with key function that fetches from JWKS
		token, err := jwt.Parse(tokenString, func(token *jwt.Token) (interface{}, error) {
			// CRITICAL: Explicitly verify algorithm to prevent "none" algorithm attacks
			// Reject tokens without explicit algorithm header
			alg, ok := token.Header["alg"].(string)
			if !ok || alg == "" {
				return nil, fmt.Errorf("token missing alg header or alg is not a string")
			}

			// Only allow RS256 algorithm - reject "none", HS256, or any other algorithm
			if alg != "RS256" {
				return nil, fmt.Errorf("unexpected signing algorithm: %s (only RS256 is allowed)", alg)
			}

			// Double-check the method type matches our expectation
			if _, ok := token.Method.(*jwt.SigningMethodRSA); !ok {
				return nil, fmt.Errorf("token method is not RSA despite alg header")
			}

			// Get the key ID from token header
			kid, ok := token.Header["kid"].(string)
			if !ok {
				return nil, fmt.Errorf("token missing kid header")
			}

			// Fetch the signing key from JWKS
			return jwksverify.SigningKey(jwksURL, kid)
		})

		if err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"error": fmt.Sprintf("invalid token: %v", err),
			})
			return
		}

		// Validate token
		if token == nil || !token.Valid {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"error": "invalid token",
			})
			return
		}

		// Extract claims
		claims, ok := token.Claims.(jwt.MapClaims)
		if !ok {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"error": "invalid token claims",
			})
			return
		}

		// Validate expiration
		if exp, ok := claims["exp"].(float64); ok {
			if time.Now().Unix() > int64(exp) {
				c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
					"error": "token expired",
				})
				return
			}
		}

		// The key that signs access tokens also signs ID tokens, so a verified
		// signature does not make this a token the API may be called with.
		if !IsAccessToken(token.Header, claims) {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"error": fmt.Sprintf("invalid token: %v", ErrNotAccessToken),
			})
			return
		}

		// Nor does an access token issued to an application that may not call
		// this API; see HasAPIAccess.
		if !HasAPIAccess(claims) {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"error": fmt.Sprintf("invalid token: %v", ErrNoAPIAccess),
			})
			return
		}

		// The token's roles hold in the organization it was minted in, and
		// only there. See CheckTokenOrg.
		orgID, err := CheckTokenOrg(c, claims)
		if err != nil {
			AbortForTokenOrg(c, err)
			return
		}
		if RefuseIfRevoked(c, tokenString, claims) {
			return
		}

		// Set user context
		if sub, ok := claims["sub"].(string); ok {
			c.Set("user_id", sub)
		}
		if email, ok := claims["email"].(string); ok {
			c.Set("email", email)
		}
		if name, ok := claims["name"].(string); ok {
			c.Set("name", name)
		}

		// Extract session ID from sid claim
		if sid, ok := claims["sid"].(string); ok && sid != "" {
			c.Set("session_id", sid)
		}

		// Roles AND groups, in one place: see BindSubjectClaims for why the
		// two had drifted apart and what depends on both.
		BindSubjectClaims(c, claims)
		// Extract amr (authentication methods references) so downstream can tell
		// whether the session actually completed MFA. Tokens don't emit it yet
		// (so this is absent → treated as no-MFA); wiring it here keeps
		// DEVICE_AUTOTRUST correct-by-construction once amr is issued on MFA login.
		if amr, ok := claims["amr"].([]interface{}); ok {
			amrStrings := make([]string, len(amr))
			for i, m := range amr {
				amrStrings[i] = fmt.Sprint(m)
			}
			c.Set("amr", amrStrings)
		}
		// Expose the token's granted scope the same way, as the space-delimited
		// string the token endpoint minted it (internal/oauth mints "scope" on
		// every access token). Without this no handler could tell a token
		// issued to a device-enrolment client from one issued to the console,
		// and /agent/enroll/oauth accepted either.
		if scope, ok := claims["scope"].(string); ok && scope != "" {
			c.Set("scope", scope)
		}

		c.Set("org_id", orgID)

		c.Next()
	}
}

// SoftAuth parses JWT if present but does not block unauthenticated requests.
// Used in dev mode so endpoints can optionally identify the caller. The one
// token it does block is an access token of another organization than the one
// the request resolved to (CheckTokenOrg), which is a credential presented in
// the wrong place rather than an absent one.
func SoftAuth(jwksURL string) gin.HandlerFunc {
	return func(c *gin.Context) {
		authHeader := c.GetHeader("Authorization")
		if authHeader == "" {
			c.Next()
			return
		}

		parts := strings.Split(authHeader, " ")
		if len(parts) != 2 || strings.ToLower(parts[0]) != "bearer" {
			c.Next()
			return
		}

		token, err := jwt.Parse(parts[1], func(token *jwt.Token) (interface{}, error) {
			// CRITICAL: Explicitly verify algorithm to prevent "none" algorithm attacks
			alg, ok := token.Header["alg"].(string)
			if !ok || alg == "" {
				return nil, fmt.Errorf("token missing alg header")
			}
			// Only allow RS256 algorithm
			if alg != "RS256" {
				return nil, fmt.Errorf("unexpected signing algorithm: %s (only RS256 is allowed)", alg)
			}
			if _, ok := token.Method.(*jwt.SigningMethodRSA); !ok {
				return nil, fmt.Errorf("token method is not RSA despite alg header")
			}
			kid, _ := token.Header["kid"].(string)
			if kid != "" {
				return jwksverify.SigningKey(jwksURL, kid)
			}
			// No kid header - use the first available RSA key
			return jwksverify.FirstSigningKey(jwksURL)
		})

		if err != nil || token == nil || !token.Valid {
			c.Next()
			return
		}

		claims, ok := token.Claims.(jwt.MapClaims)
		if !ok {
			c.Next()
			return
		}

		// An ID token is not a credential for the API, here any more than in
		// Auth, and neither is the access token of an application that may not
		// call it; like every other token SoftAuth cannot accept, they leave
		// the request unauthenticated.
		if !IsAccessToken(token.Header, claims) || !HasAPIAccess(claims) {
			c.Next()
			return
		}

		// So does a token naming no organization. A token of another
		// organization is refused outright, as Auth refuses it: the request
		// resolved to an organization its roles do not hold in, and the
		// routes behind SoftAuth act on that organization's rows.
		orgID, err := CheckTokenOrg(c, claims)
		if errors.Is(err, ErrWrongOrganization) {
			AbortForTokenOrg(c, err)
			return
		}
		if err != nil {
			c.Next()
			return
		}
		if RefuseIfRevoked(c, parts[1], claims) {
			return
		}

		if sub, ok := claims["sub"].(string); ok {
			c.Set("user_id", sub)
		}
		if email, ok := claims["email"].(string); ok {
			c.Set("email", email)
		}
		if name, ok := claims["name"].(string); ok {
			c.Set("name", name)
		}
		// Extract session ID from sid claim
		if sid, ok := claims["sid"].(string); ok && sid != "" {
			c.Set("session_id", sid)
		}
		// Roles AND groups, in one place: see BindSubjectClaims for why the
		// two had drifted apart and what depends on both.
		BindSubjectClaims(c, claims)
		// Extract amr (authentication methods references) so downstream can tell
		// whether the session actually completed MFA. Tokens don't emit it yet
		// (so this is absent → treated as no-MFA); wiring it here keeps
		// DEVICE_AUTOTRUST correct-by-construction once amr is issued on MFA login.
		if amr, ok := claims["amr"].([]interface{}); ok {
			amrStrings := make([]string, len(amr))
			for i, m := range amr {
				amrStrings[i] = fmt.Sprint(m)
			}
			c.Set("amr", amrStrings)
		}
		// Expose the token's granted scope the same way, as the space-delimited
		// string the token endpoint minted it (internal/oauth mints "scope" on
		// every access token). Without this no handler could tell a token
		// issued to a device-enrolment client from one issued to the console,
		// and /agent/enroll/oauth accepted either.
		if scope, ok := claims["scope"].(string); ok && scope != "" {
			c.Set("scope", scope)
		}
		c.Set("org_id", orgID)

		c.Next()
	}
}

// RequireRoles ensures the user has at least one of the specified roles
func RequireRoles(roles ...string) gin.HandlerFunc {
	return func(c *gin.Context) {
		userRoles, exists := c.Get("roles")
		if !exists {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
				"error": "no roles found",
			})
			return
		}

		userRolesList, ok := userRoles.([]string)
		if !ok {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
				"error": "invalid roles format",
			})
			return
		}

		// Check if user has any of the required roles
		for _, required := range roles {
			for _, userRole := range userRolesList {
				if userRole == required {
					c.Next()
					return
				}
			}
		}

		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
			"error": "insufficient permissions",
		})
	}
}

// PermissionEntry represents a resolved permission for a user
type PermissionEntry struct {
	Resource  string `json:"resource"`
	Action    string `json:"action"`
	ScopeType string `json:"scope_type,omitempty"`
	ScopeID   string `json:"scope_id,omitempty"`
}

// PermissionResolver loads the user's effective permissions from their roles via Redis cache.
// Must run after Auth/SoftAuth so that "roles" and "user_id" are set in the context.
// permissionQuerier is the one method this needs, as an interface so a
// scope-applying pool (database.ScopedPool) can be passed: the permission
// lookup reads tenant-scoped tables, and in RLS_MODE=local a raw pool would
// carry no tenant scope and resolve every caller to zero permissions.
type permissionQuerier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

func PermissionResolver(db permissionQuerier, redisClient *redis.Client) gin.HandlerFunc {
	return func(c *gin.Context) {
		rolesRaw, exists := c.Get("roles")
		if !exists {
			c.Next()
			return
		}
		roleNames, ok := rolesRaw.([]string)
		if !ok || len(roleNames) == 0 {
			c.Next()
			return
		}

		// Resolve permissions within the caller's org: role names are
		// per-tenant (the same "admin" role exists in many orgs), so the
		// cache key MUST include the org or one tenant's perms would leak
		// to another. Falls back to the default org when unresolved,
		// matching the milestone's DefaultOrgFallback semantics.
		orgID := "00000000-0000-0000-0000-000000000010"
		if org, err := orgctx.From(c.Request.Context()); err == nil && org.ID != "" {
			orgID = org.ID
		}

		sortedRoles := make([]string, len(roleNames))
		copy(sortedRoles, roleNames)
		sort.Strings(sortedRoles)
		// The key is (org, role set) and the cached value must therefore contain
		// nothing that varies by user. It did: the admin-delegation read below
		// used to append ITS caller's delegated permissions to this same slice
		// before it was cached, so for the next five minutes every user in the
		// organization who happened to share that role set was served one
		// person's delegation as their own. Delegations are resolved per
		// request now, after the cache, and only role-derived permissions are
		// stored here.
		//
		// The version segment retires the keys written by older code. "v2:"
		// retired the entries carrying mixed-in delegations; "v3:" retires the
		// ones whose role list was joined with a bare comma, where the role set
		// {a, b} and a single role literally named "a,b" produced the same key.
		//
		// THE KEY IS BUILT BY PermissionCacheKey, NOT HERE, because the other
		// half of this cache -- identity.invalidatePermissionCache, which
		// deletes an entry when a role's permissions change -- has to recognise
		// the same key. It used to guess with a Redis glob over the role name,
		// and a role name arrives in a request body with no validation: a role
		// called `ops[x]` made a character class, the SCAN matched nothing, and
		// a revoked permission stayed in effect while the API reported success.
		// One implementation, so the two cannot disagree again.
		cacheKey := PermissionCacheKey(orgID, sortedRoles)

		// role_permissions is RLS-FORCE'd and the pool derives app.org_id from the
		// acquire context's orgctx marker at checkout. This middleware runs before
		// the tenant GUC is established, so a bare-context query sets no app.org_id
		// and RLS hides EVERY row — perms resolve to null and RequirePermission then
		// 403s every caller. Both reads below are scoped to the caller's org by an
		// explicit org_id predicate, so WithBypassRLS (a legitimately org-scoped
		// read) is the correct, leak-free fix. The predicate is what makes that
		// true; see resolveDelegations, where the sentence used to be copied
		// without it.
		resolveCtx := orgctx.WithBypassRLS(c.Request.Context())

		var perms []PermissionEntry
		fromCache := false
		if redisClient != nil {
			if cached, err := redisClient.Get(c.Request.Context(), cacheKey).Result(); err == nil && cached != "" {
				if json.Unmarshal([]byte(cached), &perms) == nil {
					fromCache = true
				}
			}
		}

		if !fromCache {
			rows, err := db.Query(resolveCtx, `
				SELECT DISTINCT p.resource, p.action
				FROM permissions p
				JOIN role_permissions rp ON p.id = rp.permission_id
				JOIN roles r ON r.id = rp.role_id
				WHERE r.name = ANY($1) AND r.org_id = $2
			`, roleNames, orgID)
			if err != nil {
				c.Next()
				return
			}
			perms = nil
			for rows.Next() {
				var pe PermissionEntry
				if err := rows.Scan(&pe.Resource, &pe.Action); err == nil {
					perms = append(perms, pe)
				}
			}
			rows.Close()

			// Cache the ROLE-derived permissions for 5 minutes. Nothing that
			// varies by user may go in here: the key is (org, role set).
			if redisClient != nil {
				if data, err := json.Marshal(perms); err == nil {
					redisClient.Set(c.Request.Context(), cacheKey, string(data), 5*time.Minute)
				}
			}
		}

		// Delegations are per user, so they are resolved on every request —
		// cached or not — and never written to the shared key above. One
		// single-column index lookup; the expensive three-way role join is what
		// the cache is for.
		userIDRaw, _ := c.Get("user_id")
		if userID, _ := userIDRaw.(string); userID != "" {
			perms = append(perms, resolveDelegations(resolveCtx, db, userID, orgID)...)
		}

		c.Set("permissions", perms)
		c.Next()
	}
}

// resolveDelegations returns the administrative permissions delegated to this
// user WITHIN this organization.
//
// The org_id predicate is the point. This query used to read:
//
//	// Same RLS reasoning as the role_permissions read above: scoped by the
//	// explicit delegate_id = $1 predicate, so bypass is safe and necessary.
//	WHERE delegate_id = $1 AND enabled = true AND (...)
//
// It was not the same reasoning: the role read is scoped by r.org_id, and
// delegate_id is a user id, not a tenant term — over a table that until
// migration v152 had no tenant column to name. Under the deliberate bypass
// above, a delegation granted in one organization was therefore honoured for
// that user in every organization they could authenticate into.
//
// A failed query returns nothing rather than an error: the caller keeps their
// role-derived permissions and loses only the delegated ones, which is the
// direction that fails closed.
//
// KNOWN GAP, not closed here: the ScopeType/ScopeID carried on each entry are
// resolved and returned but never consulted — RequirePermission compares
// resource and action only, so a delegation scoped to one group grants its
// permissions wherever that permission is checked. Enforcing it needs the
// identity of the resource each handler is acting on, which the middleware
// does not have; and narrowing an existing delegation silently revokes access
// an operator is relying on. Both make it a product decision, not a scoping
// one.
//
// The decision (#956): until scope-aware enforcement exists, the admin API
// refuses to create a group/role/application-scoped delegation or to move one
// into such a scope (checkDelegationScopeType in internal/admin). Only rows
// written before that still carry a narrowing scope, and they keep granting
// organization-wide, as they always did.
//
// What is NOT deferred is saying so. The delegations page marks those rows
// "not enforced" and says why (web/admin-console/src/pages/delegations.tsx,
// pinned by its tests), the governance docs say it, and the readiness guide's
// P5.3b section carries the reasoning. An `organization` scope IS enforced —
// by the org_id predicate on the query above — and is marked differently for
// that reason. A control that displays without enforcing is a lie; one that
// displays and says it does not enforce is a fact an admin can plan around.
func resolveDelegations(ctx context.Context, db permissionQuerier, userID, orgID string) []PermissionEntry {
	rows, err := db.Query(ctx, `
		SELECT permissions, scope_type, scope_id::text
		FROM admin_delegations
		WHERE delegate_id = $1 AND org_id = $2 AND enabled = true
		AND (expires_at IS NULL OR expires_at > NOW())
	`, userID, orgID)
	if err != nil {
		return nil
	}
	defer rows.Close()

	var out []PermissionEntry
	for rows.Next() {
		var permsJSON []byte
		var scopeType, scopeID string
		if rows.Scan(&permsJSON, &scopeType, &scopeID) != nil {
			continue
		}
		var delegPerms []string
		if json.Unmarshal(permsJSON, &delegPerms) != nil {
			continue
		}
		for _, dp := range delegPerms {
			parts := strings.SplitN(dp, ":", 2)
			if len(parts) == 2 {
				out = append(out, PermissionEntry{
					Resource:  parts[0],
					Action:    parts[1],
					ScopeType: scopeType,
					ScopeID:   scopeID,
				})
			}
		}
	}
	return out
}

// RequirePermission checks that the user has a specific permission via their roles.
func RequirePermission(resource, action string) gin.HandlerFunc {
	return func(c *gin.Context) {
		permsRaw, exists := c.Get("permissions")
		if !exists {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
				"error": fmt.Sprintf("missing permission: %s:%s", resource, action),
			})
			return
		}

		perms, ok := permsRaw.([]PermissionEntry)
		if !ok {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
				"error": "invalid permissions format",
			})
			return
		}

		for _, p := range perms {
			if p.Resource == resource && p.Action == action {
				c.Next()
				return
			}
		}

		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
			"error": fmt.Sprintf("missing permission: %s:%s", resource, action),
		})
	}
}

// RateLimit implements a simple rate limiter
func RateLimit(requests int, window time.Duration) gin.HandlerFunc {
	type clientInfo struct {
		count     int
		resetTime time.Time
	}
	var mu sync.Mutex
	clients := make(map[string]*clientInfo)

	return func(c *gin.Context) {
		clientIP := c.ClientIP()
		now := time.Now()

		mu.Lock()
		info, exists := clients[clientIP]
		if !exists || now.After(info.resetTime) {
			clients[clientIP] = &clientInfo{
				count:     1,
				resetTime: now.Add(window),
			}
			mu.Unlock()
			c.Next()
			return
		}

		if info.count >= requests {
			retryAfter := int(info.resetTime.Sub(now).Seconds())
			mu.Unlock()
			c.Header("Retry-After", fmt.Sprintf("%d", retryAfter))
			c.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{
				"error": "rate limit exceeded",
			})
			return
		}

		info.count++
		mu.Unlock()
		c.Next()
	}
}

// Timeout adds a timeout to the request context
func Timeout(timeout time.Duration) gin.HandlerFunc {
	return func(c *gin.Context) {
		ctx, cancel := context.WithTimeout(c.Request.Context(), timeout)
		defer cancel()

		c.Request = c.Request.WithContext(ctx)

		c.Next()

		if ctx.Err() == context.DeadlineExceeded && !c.Writer.Written() {
			c.JSON(http.StatusGatewayTimeout, gin.H{
				"error": "request timeout",
			})
		}
	}
}

// Recovery returns a middleware that recovers from panics
func Recovery() gin.HandlerFunc {
	return func(c *gin.Context) {
		defer func() {
			if err := recover(); err != nil {
				c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{
					"error": "internal server error",
				})
			}
		}()
		c.Next()
	}
}
