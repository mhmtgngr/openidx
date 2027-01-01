package access

// A ROUTE'S INLINE POLICY BINDS WITH NO ONE SIGNED IN.
//
// The rule is judged on every request the proxy would forward. Where the proxy
// read no session -- a route that asks for no sign-in, or a CORS preflight
// forwarded without one -- the person's inputs are empty (no user, no roles),
// so a rule that needs a person does not admit. Nothing else about the route is
// judged here.

import (
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

// noPersonNote ends the reason of a refusal made with no one signed in.
const noPersonNote = "; no one is signed in on this request, so the rule was judged without a person"

// judgeRuleWithoutSession judges the route's inline policy for a request with no
// session. method, target and sent are as in AccessContext.
func (s *Service) judgeRuleWithoutSession(c *gin.Context, route *ProxyRoute, method, target, sent string) *AccessDecision {
	ctx := c.Request.Context()
	ac := &AccessContext{
		Session:        &ProxySession{},
		Route:          route,
		ClientIP:       c.ClientIP(),
		UserAgent:      c.Request.UserAgent(),
		Timestamp:      time.Now(),
		OriginalMethod: strings.ToUpper(method),
		OriginalURI:    target,
		SentTarget:     sent,
		forRequest:     true,
	}
	if policyReadsCountry(route.InlinePolicy) {
		s.locate(ctx, ac)
	}
	ac.IPThreatType, ac.IPBlocked = s.checkIPThreat(ctx, ac.ClientIP)
	// Only the score is taken, for a rule that reads session.risk_score.
	risk, early := s.scoreAccessContext(ac)
	if early != nil {
		risk = early.RiskScore
	}
	// false: the route's other conditions are not judged without a session.
	d := s.judgeRouteContext(ac, risk, false)
	if !d.Allowed {
		d.Reason += noPersonNote
	}
	return d
}

// admitWithoutSession holds a request the built-in proxy is about to forward
// with no session to the route's inline policy. It reports whether to forward;
// otherwise it has answered 403. It never sends anyone to sign in.
//
// A CORS preflight is judged on the method it asks for, so a rule that denies
// DELETE on a path refuses the preflight for it, and a rule that allows only
// GET does not break the preflight of a GET. What is then forwarded is a bare
// preflight: an OPTIONS with no body and no header of the page's own.
func (s *Service) admitWithoutSession(c *gin.Context, route *ProxyRoute) bool {
	if route.InlinePolicy == "" {
		return true
	}
	method := c.Request.Method
	preflight := isPreflight(c.Request)
	if preflight {
		// Not exactly one asked method is no method: a rule that reads it
		// refuses.
		method = ""
		if asked := c.Request.Header.Values("Access-Control-Request-Method"); len(asked) == 1 && !strings.Contains(asked[0], ",") {
			method = strings.TrimSpace(asked[0])
		}
	}
	d := s.judgeRuleWithoutSession(c, route, method, c.Request.URL.RequestURI(), originForm(c.Request.RequestURI))
	if !d.Allowed {
		s.refuseOnContext(c, route, &ProxySession{}, d, c.Request.URL.Path, c.Request.Method)
		return false
	}
	if preflight {
		c.Request = barePreflight(c.Request)
	}
	return true
}

// barePreflight is r with only what a browser's preflight carries
// (preflightHeaders).
func barePreflight(r *http.Request) *http.Request {
	bare := r.Clone(r.Context())
	bare.Header = http.Header{}
	for _, name := range preflightHeaders {
		if v := r.Header.Values(name); len(v) > 0 {
			bare.Header[http.CanonicalHeaderKey(name)] = v
		}
	}
	bare.Body, bare.ContentLength, bare.TransferEncoding, bare.Trailer = http.NoBody, 0, nil, nil
	return bare
}
