package oauth

// WHERE THE ACCESS PROXY'S SIGN-IN MAY RETURN.
//
// access-proxy is one OAuth client for the whole installation. Its redirect_uris
// grow as applications are published and routes are saved, in any organization,
// and nothing removes an entry. So being on that list is not enough to receive a
// code: the address has to be the access proxy's callback on one of OpenIDX's
// own hosts, or on the host of an enabled route of the organization the person
// signing in belongs to. No code is issued otherwise, and the browser is not
// sent to the address. The rule is asked at every place a code is issued and
// again when it is exchanged. No other client is affected.

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/logsafe"
	"github.com/openidx/openidx/internal/common/orgctx"
)

const (
	accessProxyClientID     = "access-proxy"
	accessProxyCallbackPath = "/access/.auth/callback"
)

// accessProxyReturnHost is a host name or a bracketed IPv6 address, with an
// optional port.
var accessProxyReturnHost = regexp.MustCompile(`^([A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*\.?|\[[0-9A-Fa-f:.]+\])(:[0-9]+)?$`)

// accessProxyReturnAllows reports whether a code for clientID may be issued to
// redirectURI for userID. false means the refusal has been written and audited
// and the caller must return without issuing one.
func (s *Service) accessProxyReturnAllows(c *gin.Context, clientID, userID, redirectURI string) bool {
	if clientID != accessProxyClientID {
		return true
	}
	served, err := s.accessProxyReturnServed(c.Request.Context(), userID, redirectURI)
	switch {
	case err != nil:
		s.accessProxyReturnUnverified(c, err)
	case !served:
		s.accessProxyReturnRefused(c, userID, redirectURI)
		c.JSON(http.StatusForbidden, gin.H{
			"error":             "access_denied",
			"error_description": "The sign-in return address is not served by an application of your organization.",
		})
	default:
		return true
	}
	return false
}

// accessProxyConsentAllows is accessProxyReturnAllows for POST
// /oauth/authorize/v2, which learns the client from the stored request. Without
// that request it cannot tell whether the rule applies, so no code is issued.
func (s *Service) accessProxyConsentAllows(c *gin.Context, req *AuthorizeRequest, userID string) bool {
	if req == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"error":             "temporarily_unavailable",
			"error_description": "the authorization request could not be read",
		})
		return false
	}
	return s.accessProxyReturnAllows(c, req.ClientID, userID, req.RedirectURI)
}

// accessProxyExchangeAllows asks the rule again when the code is exchanged: the
// route may have been disabled or removed since, and a code may predate the
// rule. false means the refusal has been written.
func (s *Service) accessProxyExchangeAllows(c *gin.Context, code *AuthorizationCode) bool {
	if code.ClientID != accessProxyClientID {
		return true
	}
	served, err := s.accessProxyReturnServed(c.Request.Context(), code.UserID, code.RedirectURI)
	switch {
	case err != nil:
		s.accessProxyReturnUnverified(c, err)
	case !served:
		s.accessProxyReturnRefused(c, code.UserID, code.RedirectURI)
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_grant"})
	default:
		return true
	}
	return false
}

func (s *Service) accessProxyReturnUnverified(c *gin.Context, err error) {
	s.logger.Error("access-proxy return address: the routes could not be read; refusing", zap.Error(err))
	c.JSON(http.StatusServiceUnavailable, gin.H{
		"error":             "temporarily_unavailable",
		"error_description": "the sign-in return address could not be verified",
	})
}

// accessProxyReturnRefused audits a refusal. Only the address's host is
// recorded: the rest of a redirect_uri can carry anything.
func (s *Service) accessProxyReturnRefused(c *gin.Context, userID, redirectURI string) {
	host := ""
	if u, err := url.Parse(redirectURI); err == nil {
		host = logsafe.Clean(u.Host)
	}
	s.logAuditEvent(c.Request.Context(), "authentication", "oauth", "oauth_access_denied", "denied",
		userID, c.ClientIP(), accessProxyClientID, "client",
		map[string]interface{}{
			"reason":            "return_address_not_served",
			"enforcement_point": "oidc",
			"client_id":         accessProxyClientID,
			"redirect_host":     host,
		})
}

// accessProxyReturnServed reports whether redirectURI is the access proxy's
// callback on a host that may receive userID's code.
//
// A route's host is compared as the access service compares a request's
// (proxy_route_host: no port, lower case, no trailing dot). A plain http
// address qualifies on a route only when the route itself is http.
func (s *Service) accessProxyReturnServed(ctx context.Context, userID, redirectURI string) (bool, error) {
	u, ok := accessProxyCallback(redirectURI)
	if !ok {
		return false, nil
	}
	if s.accessProxyOwnHost(u.Hostname()) {
		return true, nil
	}
	org, err := orgctx.From(ctx)
	if err != nil {
		return false, err
	}
	var served bool
	err = s.db.Pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM proxy_routes r JOIN users u ON u.org_id = r.org_id
			 WHERE u.id = $1 AND u.org_id = $2 AND r.org_id = $2 AND r.enabled
			   AND r.host = proxy_route_host($3)
			   AND ($4 OR r.from_url ILIKE 'http://%'))`,
		userID, org.ID, u.Host, u.Scheme == "https").Scan(&served)
	if err != nil {
		return false, err
	}
	return served, nil
}

// accessProxyCallback reads redirectURI as the access proxy's callback on a
// plain host. ok is false for anything else.
func accessProxyCallback(redirectURI string) (u *url.URL, ok bool) {
	u, err := url.Parse(redirectURI)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || !accessProxyReturnHost.MatchString(u.Host) ||
		redirectURI != u.Scheme+"://"+u.Host+accessProxyCallbackPath {
		return nil, false
	}
	return u, true
}

// accessProxyAddressAnswers reports whether /oauth/authorize may send the
// browser to redirectURI at all. An error answer (login_required for
// prompt=none, a refused scope) goes to the address as a code does, and it is
// sent before anyone has signed in. So the address is asked for first: the
// access proxy's callback on one of OpenIDX's own hosts, or on the host of an
// enabled route of the organization the request is made in. The rule for a
// code is asked again, for the person, where the code is issued. false means
// the refusal has been written and audited.
func (s *Service) accessProxyAddressAnswers(c *gin.Context, clientID, redirectURI string) bool {
	if clientID != accessProxyClientID {
		return true
	}
	served, err := s.accessProxyAddressServed(c.Request.Context(), redirectURI)
	switch {
	case err != nil:
		s.accessProxyReturnUnverified(c, err)
	case !served:
		s.accessProxyReturnRefused(c, "", redirectURI)
		c.JSON(http.StatusForbidden, gin.H{
			"error":             "access_denied",
			"error_description": "The sign-in return address is not served by an application of this organization.",
		})
	default:
		return true
	}
	return false
}

// accessProxyAddressServed is accessProxyReturnServed before the person is
// known: the route's organization is the request's.
func (s *Service) accessProxyAddressServed(ctx context.Context, redirectURI string) (bool, error) {
	u, ok := accessProxyCallback(redirectURI)
	if !ok {
		return false, nil
	}
	if s.accessProxyOwnHost(u.Hostname()) {
		return true, nil
	}
	org, err := orgctx.From(ctx)
	if err != nil {
		return false, err
	}
	var served bool
	err = s.db.Pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM proxy_routes r
			 WHERE r.org_id = $1 AND r.enabled AND r.host = proxy_route_host($2)
			   AND ($3 OR r.from_url ILIKE 'http://%'))`,
		org.ID, u.Host, u.Scheme == "https").Scan(&served)
	if err != nil {
		return false, err
	}
	return served, nil
}

// accessProxyOwnHost reports whether name is a host OpenIDX itself answers on,
// by the same configuration values the access service reads (openidxHosts in
// internal/access/app_hosts.go).
func (s *Service) accessProxyOwnHost(name string) bool {
	if s.config == nil {
		return false
	}
	normal := func(h string) string {
		return strings.ToLower(strings.TrimSuffix(strings.Trim(strings.TrimSpace(h), "[]"), "."))
	}
	hostOf := func(raw string) string {
		if u, err := url.Parse(strings.TrimSpace(raw)); err == nil {
			return u.Hostname()
		}
		return ""
	}
	domain := s.config.AccessProxyDomain
	if h := hostOf("//" + strings.TrimSpace(domain)); h != "" {
		domain = h
	}
	name = normal(name)
	for _, own := range []string{domain, hostOf(s.config.PublicBaseURL), hostOf(s.config.OAuthIssuer), hostOf(s.config.APISIXForwardAuthURI)} {
		if own = normal(own); own != "" && own == name {
			return true
		}
	}
	return false
}
