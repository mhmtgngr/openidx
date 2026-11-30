package oauth

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/mcpserver"
)

// Resource indicators (RFC 8707).
//
// A client may name the resource it wants a token for. The one resource this
// server issues tokens for is OpenIDX's MCP endpoint (MCP_RESOURCE_URL): a
// token asked for it carries it, and only it, as its aud, so the endpoint can
// refuse every token that was not minted for it, and the token cannot be
// passed on to another server that checks its audience. The client the token
// belongs to stays in client_id.
//
// A resource this server does not know is refused with invalid_target, not
// ignored. Ignoring it would hand a client that asked for a bound token an
// unbound one, which is the token RFC 8707 exists to keep out of its hands.
//
// The resource is decided once, at the authorization endpoint, and rides with
// the grant: the code carries it, the refresh chain carries it, and a later
// request may repeat it but never change it or add one.

// paramResource is the request parameter, and the key the pending login
// carries the canonical value under.
const paramResource = "resource"

// errorInvalidTarget is RFC 8707 §2's error code.
const errorInvalidTarget = "invalid_target"

// mcpResource is the canonical form of the configured MCP resource, or "".
func (s *Service) mcpResource() string {
	if s.config == nil {
		return ""
	}
	return strings.TrimRight(strings.TrimSpace(s.config.MCPResourceURL), "/")
}

// requestedResource judges the resource values of one request. It returns the
// canonical resource ("" when none was named) and whether the request may go
// on. Several distinct values, a value that is not an absolute URI without a
// fragment (RFC 8707 §2), or one that is not the MCP resource are refused.
func (s *Service) requestedResource(values []string) (string, bool) {
	got := ""
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		u, err := url.Parse(v)
		if err != nil || !u.IsAbs() || u.Host == "" || u.Fragment != "" || strings.Contains(v, "#") {
			return "", false
		}
		canon := strings.TrimRight(v, "/")
		if got != "" && got != canon {
			return "", false
		}
		got = canon
	}
	if got == "" {
		return "", true
	}
	if mcp := s.mcpResource(); mcp == "" || got != mcp {
		return "", false
	}
	return got, true
}

// grantResource judges a token request against the resource its grant was
// bound to (bound, "" for none). The request may repeat that resource or name
// none; it may not name another, nor ask for one the grant never had.
func (s *Service) grantResource(c *gin.Context, bound string) bool {
	asked, ok := s.requestedResource(c.PostFormArray(paramResource))
	if !ok {
		return false
	}
	return asked == "" || asked == bound
}

func refuseTarget(c *gin.Context) {
	c.JSON(400, gin.H{"error": errorInvalidTarget, "error_description": "the requested resource is not one this server issues tokens for"})
}

type audienceKey struct{}

// withAudience makes the access token GenerateJWT mints next carry resource
// as its aud instead of the client. "" leaves it to the client.
func withAudience(ctx context.Context, resource string) context.Context {
	if resource == "" {
		return ctx
	}
	return context.WithValue(ctx, audienceKey{}, resource)
}

func audienceFrom(ctx context.Context) string {
	v, _ := ctx.Value(audienceKey{}).(string)
	return v
}

// tokenClientID is the client an access token belongs to: its client_id
// claim, and only for a token minted before that claim existed, its aud. A
// token bound to a resource names the resource in aud, so aud alone no longer
// says whose token it is.
func tokenClientID(claims map[string]interface{}) string {
	if id, _ := claims["client_id"].(string); id != "" {
		return id
	}
	return audienceClientID(claims)
}

// handleProtectedResourceMetadata serves the MCP endpoint's protected resource
// metadata (RFC 9728). It lives here because /.well-known/ is this service's,
// and because what it says is this server's to say: which resource, and that
// this server issues its tokens. It answers at the path-suffixed address the
// endpoint's 401 points at, and at the bare one a client falls back to.
func (s *Service) handleProtectedResourceMetadata(c *gin.Context) {
	mcp := s.mcpResource()
	if mcp == "" {
		c.AbortWithStatus(http.StatusNotFound)
		return
	}
	u, err := url.Parse(mcp)
	if err != nil {
		c.AbortWithStatus(http.StatusNotFound)
		return
	}
	if suffix := strings.TrimRight(strings.TrimPrefix(c.Request.URL.Path, mcpserver.MetadataPath), "/"); suffix != "" && suffix != strings.TrimRight(u.Path, "/") {
		c.AbortWithStatus(http.StatusNotFound)
		return
	}
	issuer := s.issuer
	if org, oerr := orgctx.From(c.Request.Context()); oerr == nil {
		issuer = s.issuerForOrg(org)
	}
	c.Header("Cache-Control", "public, max-age=3600")
	c.JSON(http.StatusOK, gin.H{
		"resource":                 mcp,
		"authorization_servers":    []string{issuer},
		"scopes_supported":         []string{mcpserver.ScopeAssistRead, mcpserver.ScopeAssistPrepare, mcpserver.ScopeOperateRead, mcpserver.ScopeOperatePropose},
		"bearer_methods_supported": []string{"header"},
		"resource_name":            "OpenIDX",
	})
}
