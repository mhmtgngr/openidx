// Package opa provides an HTTP client for Open Policy Agent authorization decisions
package opa

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/netutil"
	"github.com/openidx/openidx/internal/common/resilience"
)

// Input represents the authorization input sent to OPA
type Input struct {
	User     UserContext     `json:"user"`
	Resource ResourceContext `json:"resource"`
	Method   string          `json:"method"`
	Path     string          `json:"path"`
}

// UserContext contains the authenticated user's identity info
type UserContext struct {
	ID            string   `json:"id"`
	Roles         []string `json:"roles"`
	Groups        []string `json:"groups,omitempty"`
	TenantID      string   `json:"tenant_id,omitempty"`
	Authenticated bool     `json:"authenticated"`
	// Machine is true for a credential that stands for no user: an access
	// token an application got for itself, or a service account's API key.
	Machine bool `json:"machine,omitempty"`
	// DelegatedPermissions is what was delegated to the user in the
	// organization the request acts in, as "resource:action".
	DelegatedPermissions []string `json:"delegated_permissions,omitempty"`
}

// ResourceContext describes the resource being accessed.
//
// Type is derived from the matched route (see middleware.inferResourceType) and
// is the only thing the authorizer can know about the resource: OPAAuthz runs
// BEFORE the handler, from the request alone, and never loads the row being
// addressed.
//
// There was an Owner field here, and nothing could ever set it for that reason.
// It was not harmless: authz.rego carried an "allow if the caller owns the
// resource" rule written against it, which therefore never fired, and a
// cross-tenant deny written against a resource tenant_id this struct never even
// declared. Both rules are gone with a note saying where those two controls
// really live. Anything added here must be something the middleware can fill
// from the request, or it invites the same rule again --
// internal/common/opa/policy_input_test.go is the guard.
//
// Route is the route template gin matched (c.FullPath(), e.g.
// "/api/v1/governance/requests/:id/approve"): known before the handler runs,
// and chosen by the router rather than written by the caller, so a rule can
// name one route exactly where Type, the last segment, names many.
type ResourceContext struct {
	Type  string `json:"type,omitempty"`
	Route string `json:"route,omitempty"`
}

// Decision represents OPA's authorization response
type Decision struct {
	Allow bool     `json:"allow"`
	Deny  []string `json:"deny,omitempty"`
}

// opaResponse wraps the OPA REST API response structure
type opaResponse struct {
	Result Decision `json:"result"`
}

// Client communicates with an OPA server for policy decisions
type Client struct {
	baseURL       string
	httpClient    *resilience.ResilientHTTPClient
	logger        *zap.Logger
	policyPath    string
	ssrfValidator *netutil.SSRFProtectedClient
	cache         *decisionCache // nil when caching is disabled
}

// NewClient creates a new OPA client with SSRF protection
func NewClient(baseURL string, logger *zap.Logger) *Client {
	rawClient := &http.Client{
		CheckRedirect: netutil.NoRedirect,
		Timeout:       5 * time.Second,
	}
	cb := resilience.NewCircuitBreaker(resilience.CircuitBreakerConfig{
		Name:         "opa",
		Threshold:    5,
		ResetTimeout: 15 * time.Second,
		Logger:       logger.With(zap.String("component", "opa-circuit-breaker")),
	})

	// Parse the baseURL to extract hostname for SSRF validation
	parsedURL, err := url.Parse(baseURL)
	if err != nil {
		logger.Warn("Failed to parse OPA URL for SSRF validation", zap.Error(err))
	}

	// Create SSRF validator - OPA typically runs in the same network,
	// but we still validate to prevent SSRF via config manipulation
	ssrfValidator := &netutil.SSRFProtectedClient{
		BlockPrivateIPs: false, // OPA often runs on private IPs in same network
		BlockLocalhost:  false, // OPA may run on localhost for dev
	}
	if parsedURL != nil && parsedURL.Hostname() != "" {
		ssrfValidator.AllowedDomains = []string{parsedURL.Hostname()}
	}

	// Short-TTL decision cache keeps repeated identical authz checks off the OPA
	// hot path. TTL from OPA_DECISION_CACHE_TTL_SECONDS (default 5s; 0 disables).
	var cache *decisionCache
	if ttl := decisionCacheTTL(); ttl > 0 {
		cache = newDecisionCache(ttl, 50000)
		logger.Info("OPA decision cache enabled", zap.Duration("ttl", ttl))
	}

	return &Client{
		baseURL:       baseURL,
		httpClient:    resilience.NewResilientHTTPClient(rawClient, cb),
		logger:        logger,
		policyPath:    "/v1/data/openidx/authz",
		ssrfValidator: ssrfValidator,
		cache:         cache,
	}
}

// decisionCacheTTL reads OPA_DECISION_CACHE_TTL_SECONDS (default 5s; 0 disables).
func decisionCacheTTL() time.Duration {
	v := strings.TrimSpace(os.Getenv("OPA_DECISION_CACHE_TTL_SECONDS"))
	if v == "" {
		return 5 * time.Second
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return 5 * time.Second
	}
	return time.Duration(n) * time.Second
}

// Authorize sends an authorization request to OPA and returns the decision.
// Repeated identical inputs are served from a short-TTL cache (when enabled) so
// OPA stays off the hot path for bursts of the same check.
func (c *Client) Authorize(ctx context.Context, input Input) (*Decision, error) {
	var key string
	if c.cache != nil {
		key = cacheKey(input)
		if d, ok := c.cache.get(key); ok {
			return &d, nil
		}
	}

	fullURL := c.baseURL + c.policyPath

	// SSRF protection: validate URL before making request
	if err := c.ssrfValidator.ValidateURL(fullURL); err != nil {
		c.logger.Error("OPA URL failed SSRF validation", zap.String("url", fullURL), zap.Error(err))
		return nil, fmt.Errorf("SSRF validation failed for OPA URL: %w", err)
	}

	payload := map[string]interface{}{
		"input": input,
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal OPA input: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, fullURL, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("create OPA request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		c.logger.Warn("OPA request failed", zap.Error(err))
		return nil, fmt.Errorf("OPA request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OPA returned status %d", resp.StatusCode)
	}

	var opaResp opaResponse
	if err := json.NewDecoder(resp.Body).Decode(&opaResp); err != nil {
		return nil, fmt.Errorf("decode OPA response: %w", err)
	}

	// Cache the definitive decision (never errors — an OPA blip can't produce a
	// stale allow beyond a decision made while it was healthy).
	if c.cache != nil {
		c.cache.put(key, opaResp.Result)
	}

	return &opaResp.Result, nil
}

// CheckPolicy asks for a decision the way Authorize does and fails unless the
// server answers with one. OPA's /health is 200 with no policy loaded, and an
// empty OPA answers every query with nothing, which reads as a refusal: a
// service that started against it would refuse every request.
func (c *Client) CheckPolicy(ctx context.Context) error {
	fullURL := c.baseURL + c.policyPath
	if err := c.ssrfValidator.ValidateURL(fullURL); err != nil {
		return fmt.Errorf("SSRF validation failed for OPA URL: %w", err)
	}
	body, err := json.Marshal(map[string]any{"input": Input{Method: http.MethodGet, Path: "/"}})
	if err != nil {
		return fmt.Errorf("marshal OPA input: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, fullURL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("create OPA request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	// Not the circuit breaker's client: a service waiting for OPA at start
	// would open the breaker for its own first requests.
	resp, err := (&http.Client{CheckRedirect: netutil.NoRedirect, Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		return fmt.Errorf("OPA request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("OPA returned status %d", resp.StatusCode)
	}
	var answer struct {
		Result struct {
			Allow *bool    `json:"allow"`
			Deny  []string `json:"deny"` // decoded so that a shape Authorize cannot read fails here
		} `json:"result"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&answer); err != nil {
		return fmt.Errorf("decode OPA response: %w", err)
	}
	if answer.Result.Allow == nil {
		return errors.New("OPA is running without the openidx.authz policy: it has no answer for allow")
	}
	if *answer.Result.Allow {
		return errors.New("the openidx.authz policy allows a request from nobody")
	}
	return nil
}
