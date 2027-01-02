// Package config provides configuration management for OpenIDX services
package config

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/spf13/viper"

	"github.com/openidx/openidx/internal/common/secretcrypt"
)

// sslmodeRe extracts the sslmode from a DATABASE_URL (URL "?sslmode=" or DSN
// "sslmode=" form).
var sslmodeRe = regexp.MustCompile(`sslmode=([a-zA-Z-]+)`)

// Built-in default admin passwords. They exist only so the local docker stack
// boots without extra config; ValidateProduction rejects them when the
// corresponding integration is enabled, so a prod deploy can't ship with a
// credential that is published in this source tree.
const (
	defaultZitiAdminPassword      = "openidx_ziti_admin"
	defaultGuacamoleAdminPassword = "guacadmin"
)

// Config holds all configuration for the application
type Config struct {
	// Service identification
	ServiceName string `mapstructure:"service_name"`
	Environment string `mapstructure:"environment"`
	Port        int    `mapstructure:"port"`
	// BindAddr is the interface the HTTP server binds. Empty (default) means all
	// interfaces (":<port>", today's behavior); "127.0.0.1" binds loopback-only,
	// which is how a service goes "dark" (overlay-only reach). See the
	// dark-platform spec: docs/superpowers/specs/2026-07-17-dark-platform-ziti-first-design.md.
	BindAddr string `mapstructure:"bind_addr"`
	LogLevel string `mapstructure:"log_level"`

	// ShutdownTimeoutSeconds bounds the graceful-shutdown drain window for the
	// HTTP server. Non-positive falls back to 30s (see ShutdownTimeout).
	ShutdownTimeoutSeconds int `mapstructure:"shutdown_timeout_seconds"`

	// RLSMode selects how the tenant scope reaches Postgres (global-scale plan
	// task 2.1): "session" (default) stamps the pooled connection at checkout,
	// "local" stamps each transaction with SET LOCAL so a transaction pooler
	// can multiplex safely. See internal/common/database/tx.go.
	RLSMode string `mapstructure:"rls_mode"`

	// THE OUTBOX RELAY'S BROKER (global-scale plan tasks 3.1b and 3.2).
	//
	// NATSURL empty means the relay has no sink, and cmd/event-relay refuses to
	// start rather than running a drain loop that can never deliver. That is
	// deliberate: a relay with no broker looks healthy, claims rows, fails every
	// publish and leaves the backlog growing -- the failure is visible only in
	// the table, which is the last place anyone looks.
	NATSURL      string `mapstructure:"nats_url"`
	NATSUser     string `mapstructure:"nats_user"`
	NATSPassword string `mapstructure:"nats_password"`

	// The stream and the subject prefix have to agree with the broker's subject
	// PERMISSIONS, which the Helm chart writes from its own nats.subjectPrefix.
	// A relay permitted to publish under "openidx.>" and configured to publish
	// under something else is refused by the server on every event.
	EventStream        string `mapstructure:"event_stream"`
	EventSubjectPrefix string `mapstructure:"event_subject_prefix"`

	// OutboxKeepForHours ages out DELIVERED rows. Zero disables the sweep, which
	// is what SweepPublished already means by a zero KeepFor: the receipt is
	// worth keeping until someone decides how long, and a default that quietly
	// deletes evidence is worse than a table that grows visibly.
	OutboxKeepForHours int `mapstructure:"outbox_keep_for_hours"`

	// ServiceProfile selects which availability plane a service process serves
	// (global-scale plan task 3.4, ADR-2). Empty or "all" is the default and
	// registers every route, which is what each service did before the split.
	// identity-service also understands "auth" (ISSUE plane: the login surface
	// and the user's own authentication factors) and "admin" (ADMIN plane:
	// user/role/group CRUD, policies, settings, analytics). An unrecognised
	// value is refused at startup rather than treated as "all" -- see
	// identity.ParseProfile.
	ServiceProfile string `mapstructure:"service_profile"`

	// CellID names the cell this process serves (global-scale plan 4.1). Empty
	// is a single-cell install, which is every install today, and with it empty
	// nothing about token minting or request handling changes.
	//
	// Set, it does two things: the issuer stamps it into the `cell` claim of
	// every access token it mints, and cell.Guard answers 421 Misdirected
	// Request to a token stamped with a DIFFERENT cell. The second is a
	// backstop, not routing -- the edge decides which cell serves a tenant, and
	// this is what makes the case where that decision was stale legible instead
	// of arriving as a confident 404 from a cell that does not hold the data.
	CellID string `mapstructure:"cell_id"`

	// Admission control (global-scale plan task 3.5, ADR-10). A bound on how
	// many requests this process carries AT ONCE, which is not a rate limit: a
	// rate limiter bounds arrivals and cannot see what the process is already
	// holding, so it reads 200/s as fine whether each request takes 5ms or,
	// against a degraded database, two seconds.
	//
	// OFF by default (0). A limit guessed rather than measured against the pool
	// behind the service is a self-inflicted outage, so an operator opts in
	// with a number they have sized. See internal/common/middleware/admission.go.
	AdmissionMaxInflight int `mapstructure:"admission_max_inflight"`
	// How long a request may wait for a slot before it is refused with 503.
	// Keep it well UNDER the caller's own timeout: a refusal at 5s when the
	// client gave up at 3s cost the server everything and bought the client
	// nothing. Go duration; empty uses the middleware's 250ms.
	AdmissionQueueTimeout string `mapstructure:"admission_queue_timeout"`
	// The Retry-After sent with that 503. A promise about when there might be
	// room, so it must not be optimistic: a client that retries immediately
	// turns one refusal into the retry storm the gate exists to prevent.
	AdmissionRetryAfter string `mapstructure:"admission_retry_after"`

	// Database connections
	DatabaseURL string `mapstructure:"database_url"`
	// DatabaseBypassURL (DATABASE_BYPASS_URL) is the credential background work
	// uses to read across tenants: a role with BYPASSRLS. See
	// internal/common/database/bypass.go. Required in production.
	DatabaseBypassURL string `mapstructure:"database_bypass_url"`
	RedisURL          string `mapstructure:"redis_url"`
	ElasticsearchURL  string `mapstructure:"elasticsearch_url"`

	// Redis roles. OpenIDX keeps four kinds of state in Redis with four
	// different loss profiles: rate-limit counters (cheap, high-churn, may be
	// evicted), login/MFA/authcode session state (must not be evicted, TTL'd),
	// token/session revocation markers (must NEVER be evicted: an evicted
	// marker un-revokes a token), and leader locks. One instance serving all
	// four means a counter flood — the very traffic the limiter exists to
	// absorb — can push Redis to maxmemory and either OOM the login path
	// (noeviction) or evict a revocation marker (allkeys-lru). Either way the
	// defence becomes the attack. These URLs split the roles onto separate
	// instances. Each is OPTIONAL: an empty value aliases that role to
	// REDIS_URL, so a single-Redis install keeps working unchanged. See
	// docs/architecture/2026-09-13-global-scale-cell-architecture-and-ddos.md §4.4.2.
	RedisRateLimitURL  string `mapstructure:"redis_ratelimit_url"`
	RedisRevocationURL string `mapstructure:"redis_revocation_url"`

	// TrustedProxies mirrors OIDX_TRUSTED_PROXIES: the hops whose
	// X-Forwarded-For the services believe (internal/common/middleware
	// ConfigureTrustedProxies reads the same variable). It is surfaced on
	// Config so the production gate can refuse "*", which restores gin's
	// trust-everything default and lets any caller name its own client IP —
	// and with it choose which per-IP rate-limit bucket it lands in.
	TrustedProxies string `mapstructure:"trusted_proxies"`
	// EdgeTrustedCIDRs mirrors OIDX_EDGE_TRUSTED_CIDRS: the edge provider's
	// published ranges, unioned with TrustedProxies by the middleware. Kept on
	// Config so the "nothing trusted" warning knows the list may arrive here.
	EdgeTrustedCIDRs string `mapstructure:"edge_trusted_cidrs"`

	// OPA configuration
	OPAURL         string `mapstructure:"opa_url"`
	EnableOPAAuthz bool   `mapstructure:"enable_opa_authz"`
	// OPAAuthzMode is what OPA's answer does once ENABLE_OPA_AUTHZ puts it in
	// the request path: "enforce" (the default) refuses what the policy does
	// not grant, "observe" logs it and refuses nothing.
	OPAAuthzMode string `mapstructure:"opa_authz_mode"`

	// PublicBaseURL is the externally reachable origin of the end-user web app
	// — the base for links mailed to users (password reset, email verification,
	// invitations).
	//
	// It is deliberately distinct from OAuthIssuer (an API origin) and from
	// Port (this process's listener): a reset link must point at the browser
	// app, not at whichever service happened to send the mail. Before this
	// existed those links were hardcoded to http://localhost:3000 or
	// http://localhost:<api-port>, which makes password reset, verification and
	// invitation non-functional in any real deployment.
	PublicBaseURL string `mapstructure:"public_base_url"`

	// OAuth / OIDC settings
	OAuthIssuer  string `mapstructure:"oauth_issuer"`
	OAuthJWKSURL string `mapstructure:"oauth_jwks_url"`

	// MCPResourceURL is the public address of OpenIDX's MCP endpoint, the one
	// resource a client may name with RFC 8707's resource parameter. A token
	// asked for it carries it as its aud and is good for that endpoint only.
	// Empty (the default) means MCP is not offered: every resource is refused
	// with invalid_target and the endpoint answers 404.
	MCPResourceURL string `mapstructure:"mcp_resource_url"`

	// Security settings
	//
	// JWT_SECRET is NOT here. Every token this product mints or accepts is
	// RS256, signed with the rotatable key in oauth_signing_keys and verified
	// through JWKS; the shared middleware refuses any other algorithm by name
	// (internal/oauth/jwt_signature_verify_test.go pins that). A symmetric
	// secret had a field, a default, an environment binding, a compose
	// `:?required`, a line in the generator and a production check that blocked
	// startup without it -- and nothing signed or verified anything with it.
	// See retired.go.
	EncryptionKey      string `mapstructure:"encryption_key"`
	CORSAllowedOrigins string `mapstructure:"cors_allowed_origins"`
	// OAuthProtocolCORSWildcard lets the OAuth/OIDC protocol endpoints (token,
	// introspect, revoke, userinfo, device_authorization, register, discovery,
	// JWKS) answer Access-Control-Allow-Origin: * regardless of
	// CORSAllowedOrigins. A public client on a relying party's origin has to be
	// able to call them, and "*" can never carry cookies, so this is the
	// standard IdP posture. Session-carrying UI paths always follow
	// CORSAllowedOrigins. Default true; set false for a closed deployment
	// where every relying-party origin is known and listed.
	OAuthProtocolCORSWildcard bool `mapstructure:"oauth_protocol_cors_wildcard"`

	// EnableRateLimit turns the per-service rate limiter on. It is the only
	// survivor of a "Feature flags" block that also carried EnableMFA and
	// EnableAuditLogging: both were bound, defaulted and shipped in
	// configs/audit-service.yaml, and no line of this codebase ever read
	// either one. An operator who set ENABLE_MFA=false got MFA. See
	// retiredSettings below, which now says so out loud.
	EnableRateLimit bool `mapstructure:"enable_rate_limit"`

	// Rate limiting
	RateLimitRequests     int  `mapstructure:"rate_limit_requests"`
	RateLimitWindow       int  `mapstructure:"rate_limit_window"`
	RateLimitAuthRequests int  `mapstructure:"rate_limit_auth_requests"`
	RateLimitAuthWindow   int  `mapstructure:"rate_limit_auth_window"`
	RateLimitPerUser      bool `mapstructure:"rate_limit_per_user"`
	// RateLimitLocalFallbackMax (seconds) bounds the auth tier's process-local
	// fallback while the rate-limit Redis is unavailable; 0 = fail closed on
	// the first failure. RateLimitReplicaHint divides the auth limit into a
	// per-replica share during that window. See middleware.RateLimitConfig.
	RateLimitLocalFallbackMax int `mapstructure:"rate_limit_local_fallback_max"`
	RateLimitReplicaHint      int `mapstructure:"rate_limit_replica_hint"`

	// Per-tenant request-COST budget (global-scale plan task 3.5). The limiter
	// above counts requests, and a request is not a unit of anything: measured
	// against this codebase's Argon2id parameters, a password verification is
	// 37ms and 19.9MB while a JWKS response is 6us and 540 bytes. The budget
	// ranks routes into classes and, when a tenant has spent it, sheds the
	// expensive classes while the cheap ones keep flowing.
	//
	// off (default) does not account at all. observe accounts and reports what
	// it WOULD refuse, which is how a budget gets sized. enforce refuses. An
	// unrecognised value is refused at startup, not read as off -- see
	// middleware.ParseCostMode.
	RateLimitCostMode string `mapstructure:"ratelimit_cost_mode"`
	// Cost units one tenant may spend per window. Zero disables the budget
	// however the mode is set: a budget nobody has sized is a guess.
	RateLimitCostBudget int `mapstructure:"ratelimit_cost_budget"`
	// The accounting window, in seconds.
	RateLimitCostWindow int `mapstructure:"ratelimit_cost_window"`

	// SMTP configuration (for email notifications)
	SMTPHost     string `mapstructure:"smtp_host"`
	SMTPPort     int    `mapstructure:"smtp_port"`
	SMTPUsername string `mapstructure:"smtp_username"`
	SMTPPassword string `mapstructure:"smtp_password"`
	SMTPFrom     string `mapstructure:"smtp_from"`

	// Access Proxy settings
	GovernanceURL string `mapstructure:"governance_url"`
	AuditURL      string `mapstructure:"audit_url"`

	// InternalServiceToken is a shared secret for trusted service-to-service
	// calls: the access-proxy authenticating its policy /evaluate call to the
	// governance service, and the audit events it posts to the audit service.
	// Empty disables the internal-auth path: governance then takes only user
	// JWTs, and the audit service accepts no events at all. Set the same value
	// on every service that participates.
	InternalServiceToken string `mapstructure:"internal_service_token"`
	AccessSessionSecret  string `mapstructure:"access_session_secret"`
	AccessProxyDomain    string `mapstructure:"access_proxy_domain"`

	// AccessAppsDomain is the wildcard base domain that one-click published
	// apps live under (e.g. "apps.acme.example" → "<slug>.apps.acme.example"). When set,
	// publishing an app as a one-click tile derives its public host from this.
	// Empty disables the slug default (a public_host must be given explicitly).
	AccessAppsDomain string `mapstructure:"access_apps_domain"`

	// PublishPlatformHosts names the services of this install that the access
	// service does not dial itself and that must not be the target of a
	// published application or route: a comma-separated list of host names,
	// addresses or URLs. Empty, the default, declares none. The compose files
	// and the Helm chart set it to their own services.
	PublishPlatformHosts string `mapstructure:"publish_platform_hosts"`

	// Multi-tenancy: the wildcard domain tenants live under
	// (e.g. "example.com" for acme.example.com). When set, the gateway
	// derives the X-Org-Slug header from the request's subdomain.
	// Empty (the default) disables subdomain tenant resolution.
	TenantBaseDomain string `mapstructure:"tenant_base_domain"`

	// DCRInitialAccessToken gates RFC 7591 dynamic client registration. When set,
	// POST /oauth/register requires this bearer initial access token.
	DCRInitialAccessToken string `mapstructure:"dcr_initial_access_token"`

	// DCRAllowOpenRegistration permits UNAUTHENTICATED dynamic client registration
	// when no DCRInitialAccessToken is configured. It is false by default so an
	// operator who sets neither value gets a closed registration endpoint (POST
	// /oauth/register → 401) instead of an open one that lets anyone mint OAuth
	// clients (a phishing/token-theft vector). Set it true only for a deliberately
	// open registration deployment.
	DCRAllowOpenRegistration bool `mapstructure:"dcr_allow_open_registration"`

	// DCROrgID is the one organization dynamic client registration creates
	// clients in. The initial access token is one for the whole install, and a
	// registration used to land in whichever organization the request resolved
	// to, so the token's holder could register a client in any organization by
	// naming it in X-Org-Slug or calling its host. A registration resolved to
	// any other organization is refused like one without the token. Empty
	// means DEFAULT_ORG_ID, where a request naming no organization lands.
	DCROrgID string `mapstructure:"dcr_org_id"`

	// SSFReceiverIssuer / SSFReceiverJWKSURL trust an upstream SSF transmitter
	// for inbound SET (RFC 8417) validation on POST /ssf/events. Empty leaves the
	// receiver accepting only OpenIDX-issued SETs.
	SSFReceiverIssuer  string `mapstructure:"ssf_receiver_issuer"`
	SSFReceiverJWKSURL string `mapstructure:"ssf_receiver_jwks_url"`
	// SSFReceiverAudience is the "aud" that transmitter uses for this
	// installation. Empty means its OAuth issuer.
	SSFReceiverAudience string `mapstructure:"ssf_receiver_audience"`

	// ZitiPerOrgAttributes, when true, namespaces a user's Ziti group role
	// attributes by their org (org-<org_id>-<group>) so two tenants' identically
	// named groups don't collide on the overlay (Wave A2, the MSP-channel
	// prerequisite). Off by default: single-tenant installs keep bare group
	// names and their existing service policies unchanged.
	ZitiPerOrgAttributes bool `mapstructure:"ziti_per_org_attributes"`

	// OIDCPairwiseSubjects, when true, makes the OIDC provider issue a pairwise
	// `sub` (a per-client pseudonymous identifier) instead of the user's raw id,
	// so a user's subject differs across relying parties (OIDC Core §8.1, privacy).
	// The subject is stable per (client, user) and consistent between the ID token
	// and UserInfo. Default false = public subjects (today's behavior); discovery
	// only advertises "pairwise" as supported, and clients that don't request it
	// keep public subjects regardless.
	OIDCPairwiseSubjects bool `mapstructure:"oidc_pairwise_subjects"`

	// EAM*: OpenIDX as a Microsoft Entra ID external authentication method
	// (internal/oauth/eam.go). Off by default; with EAMEnabled false the /eam
	// endpoints answer 404. EAMClientID is the application id Entra sends as
	// client_id and expects as the id_token audience; EAMTenantIDs lists the
	// Entra tenants (comma-separated GUIDs) whose id_token_hint is accepted.
	// EAMRequireStrongFactors (default true) limits the second factor to an
	// authenticator app, a passkey or push, which is what Entra's "possession
	// or inherence" claim promises.
	EAMEnabled              bool   `mapstructure:"eam_enabled"`
	EAMClientID             string `mapstructure:"eam_client_id"`
	EAMTenantIDs            string `mapstructure:"eam_tenant_ids"`
	EAMRequireStrongFactors bool   `mapstructure:"eam_require_strong_factors"`

	// DefaultOrgFallback, when true, makes the TenantResolver attach the
	// install's default org to any request that resolves no tenant signal
	// (single-tenant compatibility). v1.7.0 ships with this OFF: a request
	// that carries no org is rejected (400) rather than silently scoped to
	// the default org. Single-tenant installs set DEFAULT_ORG_FALLBACK=true.
	DefaultOrgFallback bool `mapstructure:"default_org_fallback"`

	// DefaultOrgID is the org UUID handed out when DefaultOrgFallback is on.
	// Defaults to the canonical default-org UUID (migration v25).
	DefaultOrgID string `mapstructure:"default_org_id"`

	// DarkModeTier1/Tier2 gate the "dark platform" posture: when a tier is dark,
	// its services bind loopback-only (BindAddr) and their public edge routes are
	// dropped, so they are reachable only over the OpenZiti overlay. Default
	// false = today's public behavior. Tier 0 (login/JWKS/enroll) is ALWAYS
	// public — there is deliberately no flag to dark it (that would brick
	// bootstrap). See docs/superpowers/specs/2026-07-17-dark-platform-ziti-first-design.md.
	DarkModeTier1 bool `mapstructure:"dark_mode_tier1"`
	DarkModeTier2 bool `mapstructure:"dark_mode_tier2"`

	// PostureDeviceTrustGate drives the phone's Ziti tier from its reported
	// device posture: when an enrolled agent's latest posture report is compliant
	// (no critical/high posture failures) the backend grants the `device-trusted`
	// role attribute on its Ziti identity — the Tier-2 gate that unlocks
	// remote/PAM + admin surfaces beyond the Tier-1 minimum (self-service +
	// console) every enrolled identity already gets. On a failing report the
	// attribute is removed, dropping the device back to Tier-1.
	//
	//   "off"     (default) — do nothing; posture is recorded but never changes
	//                          Ziti attributes (today's behavior, unchanged).
	//   "observe" — log what WOULD change but do not modify attributes (safe to
	//               roll out; lets an admin watch before enforcing).
	//   "enforce" — actually add/remove `device-trusted` per posture.
	PostureDeviceTrustGate string `mapstructure:"posture_device_trust_gate"`

	// AgentLivenessTimeout (AGENT_LIVENESS_TIMEOUT, a Go duration) is how long
	// an enrolled agent may go without reporting before its device stops
	// counting as trusted. Trust followed the last report however old it was,
	// so a compliant laptop that was switched off, or whose agent was stopped,
	// kept #device-trusted indefinitely. Default 10m (the agent reports every
	// 30s); "0" turns the rule off and restores the old behaviour.
	AgentLivenessTimeout string `mapstructure:"agent_liveness_timeout"`

	// SSODeviceGate (SSO_DEVICE_GATE, off|observe|enforce) makes an OAuth/OIDC
	// sign-in to an application whose resource conditions require a trusted
	// device also require the user to have a live, compliant, trusted agent.
	// The check is per user, not per browser: it proves the person has a
	// device checking in now, not that this browser runs on it.
	SSODeviceGate string `mapstructure:"sso_device_gate"`

	// PAMDeviceGate (PAM_DEVICE_GATE, off|observe|enforce) is the same rule
	// for every privileged session an internal user launches. External users
	// (vendors) work with nothing installed and are bounded by engagements.
	PAMDeviceGate string `mapstructure:"pam_device_gate"`

	// DeviceAutotrustMode governs risk-based device auto-trust for the unified
	// enrollment flow. When a device enrolls via an enrollment session created
	// from an MFA-verified console session (server-verified, never agent-
	// supplied), the backend may auto-mark its known_devices row trusted instead
	// of waiting for admin approval. Same tri-state as PostureDeviceTrustGate:
	//   "off"     (default) — never auto-trust; today's admin-approval behavior.
	//   "observe" — log what WOULD be auto-trusted but leave the device pending.
	//   "enforce" — actually set known_devices.trusted on qualifying enrolls.
	// The Ziti Tier-2 device-trusted attribute stays posture-gated regardless.
	DeviceAutotrustMode string `mapstructure:"device_autotrust_mode"`
	// DeviceAutotrustKnownOrgs optionally restricts auto-trust to a comma-
	// separated allow-list of org IDs. Empty means "any org" (the operator opted
	// in globally by setting enforce).
	DeviceAutotrustKnownOrgs string `mapstructure:"device_autotrust_known_orgs"`
	// DeviceAutotrustRequirePosture, when true, withholds enroll-time auto-trust
	// (an enroll carries no posture report yet), leaving the device pending until
	// a later compliant report or admin approval — so trust always implies a
	// compliant device.
	DeviceAutotrustRequirePosture bool `mapstructure:"device_autotrust_require_posture"`
	// EnrollSessionTTLMinutes is how long an enrollment session's short code / QR
	// / deep-link remains valid. Default 15.
	EnrollSessionTTLMinutes int `mapstructure:"enroll_session_ttl_minutes"`

	// AgentEnrollmentQuotaPerHour is how many device-enrolment tokens one
	// tenant may mint in a rolling hour, across every mint site (the admin
	// token endpoint, the Android QR and the onboarding wizard's session).
	// The (N+1)th request in the window is refused with 429 and a Retry-After
	// naming when the oldest token in the window falls out of it. Decided
	// 2026-09-20 at 100: a tenant provisioning a fleet mints ONE reusable
	// token, not one per device, so 100 an hour is far above any legitimate
	// rate and far below what a stolen console credential could do with an
	// unlimited endpoint. 0 turns the quota OFF, deliberately, for a lab; it
	// is then reported as an open gate at startup like the other report-mode
	// controls. The column it counts on has been per-tenant since v197.
	AgentEnrollmentQuotaPerHour int `mapstructure:"agent_enrollment_quota_per_hour"`
	// AgentDownloadsDir is the directory of per-OS agent installers (msi/pkg/deb/
	// rpm) served at /downloads/<file> and advertised by /downloads/agent-manifest.json.
	AgentDownloadsDir string `mapstructure:"agent_downloads_dir"`

	// AccessRequestMaxDurationHours bounds how long a time-bound access request
	// may elevate somebody for. Default 2160 (90 days) — the longest window the
	// product has ever documented as supported, so the default rejects nothing
	// that previously worked while ending the state it replaced: a
	// "time-bound" elevation that accepted any number at all, including one
	// large enough to wrap the clock into the past.
	//
	// A request over the ceiling is refused with the maximum named; it is never
	// silently shortened, because an approver reading "30 days" must not be
	// approving something else.
	AccessRequestMaxDurationHours int `mapstructure:"access_request_max_duration_hours"`

	// AgenticMode caps how far the platform may act on its own for every
	// organization: off, observe, tier0 or tier1. Empty means no cap; an
	// organization's own setting then decides (default observe). It can only
	// lower an organization's mode, never raise it.
	AgenticMode string `mapstructure:"agentic_mode"`
	// AssistConnect decides what the connect assistant does with the cards it
	// offers (a place on the person's own map, one click to open it): off
	// offers none, observe records each offer but shows none, on shows them.
	// Empty means observe. A card authorizes nothing either way: the click
	// goes through the endpoint it names and every gate that endpoint has.
	AssistConnect string `mapstructure:"assist_connect"`
	// AgenticDenyPrivateModelHosts makes the assistant refuse a self-hosted
	// model whose address is loopback or private. Off by default: a model
	// server on the organization's own network is the usual setup. Turn it on
	// for a deployment that hosts several organizations.
	AgenticDenyPrivateModelHosts bool `mapstructure:"agentic_deny_private_model_hosts"`
	// AnthropicAPIKey is the Claude API key an organization's assistant uses
	// when the organization has not stored its own. Empty means each
	// organization brings its own key or runs a model of its own.
	AnthropicAPIKey string `mapstructure:"anthropic_api_key"`

	// SelfHealStateDir is where the self-heal loop writes its runtime state
	// (latest.json, ledger.jsonl, actions.jsonl, MODE, DISABLE, flap). The
	// admin-console control panel reads these and writes MODE/DISABLE.
	SelfHealStateDir string `mapstructure:"selfheal_state_dir"`
	// SelfHealScriptsDir is the dir holding the self-heal scripts; the panel's
	// on-demand "refresh now" shells out to selfheal-watch.sh here.
	SelfHealScriptsDir string `mapstructure:"selfheal_scripts_dir"`

	// PAMSessionRiskGate drives the privileged-session risk scorer (PAM C2).
	// A leader-gated worker scores every active Guacamole/PAM session on
	// off-hours, duration, and the user's live risk score, and can auto-suspend
	// (terminate) sessions above PAMSessionRiskThreshold. Same tri-state as the
	// posture gate:
	//   "off"     (default) — do not score; sessions run unchanged.
	//   "observe" — score + log/audit what WOULD be suspended; never terminates.
	//   "enforce" — actually terminate sessions scoring >= the threshold.
	PAMSessionRiskGate string `mapstructure:"pam_session_risk_gate"`

	// PAMSessionRiskThreshold is the score (0-100) at/above which a privileged
	// session is auto-suspended in "enforce" mode. Default 80.
	PAMSessionRiskThreshold int `mapstructure:"pam_session_risk_threshold"`

	// PAMRequireZTNA decides whether a privileged session may reach its target
	// by any route other than the OpenZiti overlay.
	//
	// A brokered PAM session has TWO legs, and each one can leave the overlay
	// on its own:
	//
	//	user  → broker   the connect URL the console opens. It is
	//	                 {public base}/#/client/{id}?token={t} — a bearer URL,
	//	                 usable from any browser on any network. Minting it is
	//	                 gated (fresh MFA, ACL, approval); USING it is gated by
	//	                 nothing but possession.
	//	broker → target  guacd's dial. pam_entries.reach_mode decides: 'ziti'
	//	                 rides the overlay to an edge-router-hosted target,
	//	                 'direct' opens a socket to the target's real address.
	//	                 v82 made 'direct' the column DEFAULT, so an entry
	//	                 created without a deliberate choice bypasses the
	//	                 overlay.
	//
	//	"off"     (default) — both legs stay as configured per entry.
	//	"observe" — refuse nothing, but audit every launch that would be
	//	            refused, so an operator can size the change before making it.
	//	"enforce" — a launch whose target hop is not 'ziti' is refused, as is a
	//	            website entry (it hands a raw URL to a browser and brokers
	//	            nothing), and an entry cannot be created or updated into a
	//	            non-ziti reach mode.
	//
	// WHAT THIS FLAG CANNOT DO, said rather than implied. Enforcing the
	// broker→target leg is a decision this process makes and can therefore
	// guarantee. The user→broker leg is not: nothing in an HTTP request proves
	// the caller reached the service over the overlay, and a header that
	// claimed it would be a control the caller sets. That leg is closed by
	// DEPLOYMENT — the broker published only as a Ziti service, so the connect
	// URL's host routes for a machine running the client and for nothing else.
	// What the code can do, and does under "enforce", is refuse to start unless
	// the overlay broker is configured with its own browser-facing base
	// (GUACAMOLE_ZITI_PUBLIC_URL, distinct from the direct broker's), which is
	// the configuration that deployment requires.
	PAMRequireZTNA string `mapstructure:"pam_require_ztna"`

	// PAMSSHRequireHostKey refuses an SSH session, in the browser terminal or
	// through Guacamole, to a PAM entry that pins no host key
	// (settings.ssh_host_key or host-key). Default false, which keeps the
	// existing behaviour: the hop is unpinned, and both the log and the
	// pam.ws_connect audit event record that it was.
	//
	// A pinned key is ALWAYS enforced whether or not this is on — the flag
	// decides what happens when there is nothing to enforce, never whether a
	// stored pin is honoured.
	PAMSSHRequireHostKey bool `mapstructure:"pam_ssh_require_host_key"`
	// PAMSSHGateListenAddr is where the access service listens for the SSH
	// sessions guacd relays through it, so that command rules can be applied
	// (for example ":2222"). Empty turns the listener off, and a Guacamole
	// launch of an entry that has command rules is then refused.
	PAMSSHGateListenAddr string `mapstructure:"pam_ssh_gate_listen_addr"`
	// PAMSSHGateAdvertisedAddr is the host:port guacd of the direct broker
	// dials to reach that listener.
	PAMSSHGateAdvertisedAddr string `mapstructure:"pam_ssh_gate_advertised_addr"`
	// PAMSSHGateZitiAdvertisedAddr is the same for the guacd of the OpenZiti
	// broker. Set it only when that guacd can dial the access service and the
	// access service can dial the entry's overlay intercept address.
	PAMSSHGateZitiAdvertisedAddr string `mapstructure:"pam_ssh_gate_ziti_advertised_addr"`
	// PAMSSHApprovalTimeoutSeconds is how long a command held for approval
	// waits before it is refused.
	PAMSSHApprovalTimeoutSeconds int `mapstructure:"pam_ssh_approval_timeout_seconds"`

	// ABACEnforce drives whether the tenant's attribute-based access policies
	// decide anything. Until this existed they decided nothing anywhere: the
	// evaluator's only callers were the ABAC Policies page's own "Test" button
	// and a benchmark, so an admin could author a deny policy, watch the page
	// confirm it evaluates to deny, and change no one's access. Same tri-state
	// as the posture and PAM gates:
	//   "off"     (default) — policies are not consulted; nothing is queried.
	//   "observe" — evaluate and audit what WOULD be denied; permit.
	//   "enforce" — evaluate and deny.
	// Off by default because enforcing policies that have never enforced
	// anything can lock people out of applications they use today; observe
	// exists so the audit trail shows exactly whom enforcing would stop before
	// the flag is flipped. Enforced at the two points the assignment gate uses
	// (/oauth/authorize and the access proxy), so it covers both the token and
	// the overlay path.
	ABACEnforce string `mapstructure:"abac_enforce"`

	// AccessRequestBarrier is the access proxy's cross-application request
	// barrier: what it does with a request that carries the proxy's session
	// cookie and comes from another application's page (Sec-Fetch-Site, or
	// Origin and Referer; the route's cors_allowed_origins are admitted).
	//   "observe" (default) - record what enforce would refuse; the older
	//                         origin check's refusals still apply.
	//   "enforce" - refuse.
	// There is no "off", and any other value stops startup.
	AccessRequestBarrier string `mapstructure:"access_request_barrier"`

	// StepUpGate drives the MFA-freshness gate on the two actions the client
	// access design names: launching a PAM session, and any write made with
	// admin authority, in every service that takes one (admin-api, access,
	// oauth, identity, governance, provisioning). Until this existed the
	// product had step-up endpoints
	// that minted a short-lived step_up JWT no handler, middleware or gate has
	// ever read, so answering a step-up challenge changed nothing about what
	// the caller could then do. Same tri-state as the posture, PAM and ABAC
	// gates:
	//   "off"     (default) — freshness is not consulted; nothing is queried.
	//   "observe" — evaluate and audit who WOULD be asked to re-authenticate.
	//   "enforce" — refuse the action and tell the caller to step up.
	// Off by default for the reason the others are: a control that has never
	// asked anyone for anything can, turned straight on, interrupt the person
	// holding the only admin account. Machine identities (API keys, service
	// accounts, client-credentials tokens) are never gated in any mode --
	// step-up asks a person to touch a key, and there is nobody to ask.
	StepUpGate string `mapstructure:"stepup_gate"`

	// MFAInlineEnrollment, when true (the default), lets a sign-in that a
	// policy refuses for want of a required factor (grace period over, or an
	// external user with no strong factor) enrol one on the spot: the login
	// answers with an enroll_session instead of a dead-end 403, and the page
	// walks the person through an authenticator app or a passkey before the
	// code is issued. False restores the 403. MFA_INLINE_ENROLLMENT.
	MFAInlineEnrollment bool `mapstructure:"mfa_inline_enrollment"`

	// SAMLIdPEnabled turns on SAML sign-on to registered service providers,
	// SP-initiated (/saml/idp/sso) and IdP-initiated
	// (/saml/idp/sso/unsolicited). Off by default, so an upgrade turns nothing
	// on. SAML_IDP_ENABLED.
	SAMLIdPEnabled bool `mapstructure:"saml_idp_enabled"`

	// BotGate is the tri-state BOT_GATE (off|observe|enforce) for the login
	// door: after LoginFailChallengeAfter failed password checks against one
	// typed account name in LoginFailWindowSeconds — from ANY address — the
	// next attempt must solve a challenge. A low edge bot score in
	// EdgeBotScoreHeader (below EdgeBotScoreChallengeBelow) is a challenge
	// before the first failure.
	//
	// TurnstileSecret enables Cloudflare Turnstile as the challenge VERIFIER,
	// and TurnstileSiteKey is the public half the login page needs to RENDER
	// the widget. They are separate settings because they are separate secrets
	// -- the secret belongs in the secret store and the site key is served to
	// every browser that is challenged -- but neither is useful alone: a
	// verifier with no site key can check an answer the page cannot ask for,
	// and a site key with no verifier renders a widget whose answer nobody
	// reads. With either missing, a challenged account waits out the window,
	// and the refusal says so rather than asking for a challenge that cannot
	// be solved. See internal/botgate and global-scale plan task 1.4.
	BotGate                    string `mapstructure:"bot_gate"`
	LoginFailChallengeAfter    int    `mapstructure:"login_fail_challenge_after"`
	LoginFailWindowSeconds     int    `mapstructure:"login_fail_window_seconds"`
	EdgeBotScoreHeader         string `mapstructure:"edge_bot_score_header"`
	EdgeBotScoreChallengeBelow int    `mapstructure:"edge_bot_score_challenge_below"`
	TurnstileSecret            string `mapstructure:"turnstile_secret"`
	TurnstileSiteKey           string `mapstructure:"turnstile_site_key"`

	// StepUpMaxAge is how old a session's last verified second factor may be
	// before StepUpGate acts. The console's Security tab wins when an operator
	// has set security.reauth_interval; this is the deployment default when
	// they have not. 15 minutes, the value the design recommends.
	StepUpMaxAge time.Duration `mapstructure:"stepup_max_age"`

	// DevAdminBypass, when true, treats every caller as admin across the
	// access-service admin surface (the inline PAM admin check and the
	// requireAdminRole gate) — a local-development convenience so a single
	// unauthenticated dev caller isn't 403'd / hidden from all entries. It is
	// an EXPLICIT opt-in (env DEV_ADMIN_BYPASS, default false) and is
	// deliberately NOT implied by APP_ENV=development: a box left in dev mode
	// must still keep the admin surface behind identity rather than exposing it
	// (read inventory AND mutations) to anonymous callers.
	DevAdminBypass bool `mapstructure:"dev_admin_bypass"`

	// AccessAPIRequireAuth forces the access-service data API (/api/v1/access/*)
	// onto the hard-blocking auth middleware even when APP_ENV=development. In dev
	// the group otherwise uses SoftAuth, which verifies a bearer when present but
	// does NOT reject anonymous callers — leaving the whole data surface (PAM
	// inventory, sessions, etc.) readable without a token. Set this (env
	// ACCESS_API_REQUIRE_AUTH=true) on any box reachable off-localhost so a
	// dev-mode install still refuses unauthenticated data reads. The Tier-0 public
	// door (POST /api/v1/access/enroll), agent enroll/report, APK download and
	// temp-access links are registered outside this group and stay reachable.
	// Default false preserves today's local-dev ergonomics. Production
	// (APP_ENV!=development) always hard-blocks regardless of this flag.
	AccessAPIRequireAuth bool `mapstructure:"access_api_require_auth"`

	// AdminAPIRequireAuth forces the admin-api surface (service accounts,
	// directories, applications, etc.) onto hard-blocking auth even when
	// APP_ENV=development. In dev the admin group otherwise uses SoftAuth, which
	// verifies a bearer when present but does NOT reject anonymous callers —
	// leaving the whole admin surface (list/create/delete of tenants' service
	// accounts and directory integrations) reachable without a token. Set this
	// (env ADMIN_API_REQUIRE_AUTH=true) on any box reachable off-localhost so a
	// dev-mode install still refuses unauthenticated admin calls. Default false
	// preserves local-dev ergonomics; production always hard-blocks.
	AdminAPIRequireAuth bool `mapstructure:"admin_api_require_auth"`

	// ShowAllAppsWhenUnassigned, when true, makes the self app portal
	// (GetMyApplications) fall back to ALL enabled applications for a user who
	// has no direct or group-derived app assignment. Default false is the
	// least-privilege behaviour: an unassigned user sees nothing (and the
	// "no apps assigned — contact your admin" empty state) rather than the whole
	// org's app catalog. Group-based assignment (migration v136) is the intended
	// way to grant apps, so the blanket fallback is off by default; set
	// SHOW_ALL_APPS_WHEN_UNASSIGNED=true only to restore the old open behaviour.
	ShowAllAppsWhenUnassigned bool `mapstructure:"show_all_apps_when_unassigned"`

	// AccessAssignmentEnforce turns application assignment from a catalogue into
	// a grant. When false (the default) every enforcement point computes the
	// decision and records a would-be denial without acting on it, so the report
	// can be reviewed before anyone loses reach. A published application's route
	// (requires_application) is not covered by the flag: assignment binds there
	// on every install. See docs/access-and-login-convergence-design.md.
	AccessAssignmentEnforce bool `mapstructure:"access_assignment_enforce"`

	// EnforcementObserveUntil (ENFORCEMENT_OBSERVE_UNTIL, YYYY-MM-DD) is the one
	// way a production install may run with an authorization control in report
	// mode: for a bounded rollout window, at most maxObserveWindow ahead, after
	// which startup refuses until the controls enforce. See enforcement.go.
	EnforcementObserveUntil string `mapstructure:"enforcement_observe_until"`

	// OAuthLoginURL is where /oauth/authorize sends a browser to sign in.
	// Empty (the default) means "<issuer>/login".
	//
	// It replaces OAUTH_LOGIN_UI, a flag that chose between the SPA login and a
	// second, server-rendered login page that no longer exists — a flag with
	// one remaining option is dead configuration. The URL is needed because the
	// SPA is not always served from the issuer's origin: the production nginx
	// puts both at openidx.acme.example, but the reference compose stack has the
	// issuer at oauth.localtest.me:8446 and the console at localhost:3000, so
	// deriving the login page from the issuer alone would 404 every sign-in
	// there.
	//
	// Set it to the console's own /login (e.g. https://console.example.com/login).
	// The login_session query parameter is appended by loginRedirectURL.
	OAuthLoginURL string `mapstructure:"oauth_login_url"`

	// OpenZiti configuration
	ZitiEnabled           bool   `mapstructure:"ziti_enabled"`
	ZitiReconcilerEnabled bool   `mapstructure:"ziti_reconciler"`
	ZitiCtrlURL           string `mapstructure:"ziti_ctrl_url"`
	// ZitiCtrlURLs optionally lists ADDITIONAL controller management endpoints
	// (comma-separated, same PKI/credentials — i.e. members of one HA cluster).
	// When set, management API calls fail over between ZitiCtrlURL and these
	// endpoints: an endpoint that errors is put in cooldown and the next healthy
	// one takes over. Empty = single-controller (ZitiCtrlURL only).
	ZitiCtrlURLs string `mapstructure:"ziti_ctrl_urls"`
	// ZitiCtrlPublicAddress is the controller address that ENROLLING CLIENTS must
	// reach (host:port), as opposed to ZitiCtrlURL which is how this backend
	// reaches the controller internally. Enrollment JWTs carry the controller's
	// advertised address in their `iss`/`ctrls`; if the controller was ever
	// bootstrapped with an internal-only name (e.g. ziti-controller.localtest.me,
	// which resolves to 127.0.0.1 on a phone) a cached JWT points a mobile client
	// back at itself -> connection refused. When set, the backend treats a cached
	// enrollment JWT whose controller host does NOT match this value as stale and
	// re-issues a fresh OTT so the device gets a reachable address. Empty disables
	// the check (single-host/dev installs where the advertised name is fine).
	ZitiCtrlPublicAddress string `mapstructure:"ziti_ctrl_public_address"`
	// ZitiRouterImageTag is the openziti/ziti-router image tag the router
	// onboarding command (POST /ziti/fabric/routers/enroll-token) pins. Keep it
	// at the controller's version; a router newer than its controller is
	// unsupported. Empty uses the bundled controller's version.
	ZitiRouterImageTag     string `mapstructure:"ziti_router_image_tag"`
	ZitiAdminUser          string `mapstructure:"ziti_admin_user"`
	ZitiAdminPassword      string `mapstructure:"ziti_admin_password"`
	ZitiIdentityDir        string `mapstructure:"ziti_identity_dir"`
	ZitiInsecureSkipVerify bool   `mapstructure:"ziti_insecure_skip_verify"`
	// ZitiHTTPTimeoutSeconds bounds every Ziti controller management API call so a
	// slow/hung controller can't stall an enroll/reconcile. Default 8s (env
	// ZITI_HTTP_TIMEOUT_SECONDS). Calls also run through a circuit breaker.
	ZitiHTTPTimeoutSeconds int `mapstructure:"ziti_http_timeout_seconds"`
	// Browser-facing URL of the controller-hosted ZAC console. When empty the
	// URL is derived from the controller URL (<ctrl>/zac/); set explicitly when
	// the browser reaches the controller on a different host/port than the
	// access-service does (e.g. compose port mappings).
	ZitiConsoleURL string `mapstructure:"ziti_console_url"`

	// Local AI provider (optional). Points at an OpenAI-compatible chat
	// completions endpoint running ON-PREMISES (Ollama `http://host:11434/v1`,
	// LM Studio, vLLM, llama.cpp server). Used strictly as an enrichment layer
	// — narratives, briefings, copilot answers — over deterministic scoring;
	// everything degrades to template output when disabled. No cloud calls.
	AIEnabled            bool   `mapstructure:"ai_enabled"`
	AIBaseURL            string `mapstructure:"ai_base_url"`
	AIModel              string `mapstructure:"ai_model"`
	AIHTTPTimeoutSeconds int    `mapstructure:"ai_http_timeout_seconds"`

	// Continuous verification
	ContinuousVerifyEnabled  bool `mapstructure:"continuous_verify_enabled"`
	ContinuousVerifyInterval int  `mapstructure:"continuous_verify_interval"`

	// PasswordBreachCheck asks api.pwnedpasswords.com whether a new password
	// has appeared in a data breach. It is sent five characters of a hash.
	PasswordBreachCheck bool `mapstructure:"password_breach_check"`

	// SAMLAllowSHA1 accepts a SAML message signed with RSA-SHA1 or with a SHA-1
	// digest, for a partner that cannot sign with anything newer.
	SAMLAllowSHA1 bool `mapstructure:"saml_allow_sha1"`

	// GeoIP service (optional)
	GeoIPServiceURL string `mapstructure:"geoip_service_url"`

	// Apache Guacamole integration (the "direct" PAM session broker — guacd
	// dials targets directly).
	GuacamoleURL           string `mapstructure:"guacamole_url"`
	GuacamoleAdminUser     string `mapstructure:"guacamole_admin_user"`
	GuacamoleAdminPassword string `mapstructure:"guacamole_admin_password"`
	GuacamoleRecordingPath string `mapstructure:"guacamole_recording_path"`
	// GuacamolePublicURL is the browser-facing base for the direct broker (behind a
	// reverse proxy, e.g. https://openidx.acme.example:8443/guacamole). Used only for the
	// connect URL handed to the client; GuacamoleURL stays the internal REST endpoint.
	// Falls back to GuacamoleURL when unset.
	GuacamolePublicURL string `mapstructure:"guacamole_public_url"`

	// Dedicated OpenZiti PAM session broker — a second Guacamole whose guacd is
	// colocated with a ziti-tunnel, so entries with reach_mode='ziti' reach their
	// target over the overlay (guacd → loopback → ziti-tunnel → edge-router).
	// When unset, ziti-reach entries fall back to the direct broker only if it can
	// see the loopback ports (normally it can't — keep them on separate brokers).
	GuacamoleZitiURL           string `mapstructure:"guacamole_ziti_url"`
	GuacamoleZitiAdminUser     string `mapstructure:"guacamole_ziti_admin_user"`
	GuacamoleZitiAdminPassword string `mapstructure:"guacamole_ziti_admin_password"`
	// GuacamoleZitiPublicURL — browser-facing base for the ziti broker (as above).
	GuacamoleZitiPublicURL string `mapstructure:"guacamole_ziti_public_url"`

	// GuacamoleHTTPTimeoutSeconds bounds every REST call to the Guacamole broker
	// so a slow/hung broker can't stall a user's PAM connect. Default 8s (env
	// GUACAMOLE_HTTP_TIMEOUT_SECONDS). Calls also run through a circuit breaker.
	GuacamoleHTTPTimeoutSeconds int `mapstructure:"guacamole_http_timeout_seconds"`

	// GuacamolePerUserIdentities gates the per-user Guacamole broker identity path
	// (PAM hardening). When true, PAM sessions broker under a standing non-admin
	// per-user Guacamole account granted READ on only the target connection, and
	// the browser token is minted as that account (never the admin token). When
	// false (default) the legacy shared-admin token path is used; even when true
	// it falls back to the shared path on any provisioning error. Env
	// GUACAMOLE_PER_USER_IDENTITIES.
	GuacamolePerUserIdentities bool `mapstructure:"guacamole_per_user_identities"`

	// BrowZer configuration (browser-native Ziti participation)
	BrowZerEnabled  bool   `mapstructure:"browzer_enabled"`
	BrowZerClientID string `mapstructure:"browzer_client_id"`
	// ZitiUserSyncBatch is how many users without a Ziti identity the user
	// sync poller creates per tick (and how many stale identities it
	// refreshes). Was a hardcoded 10, which lagged a bulk invite of stakeholder
	// users by minutes. Env ZITI_USER_SYNC_BATCH, default 100.
	ZitiUserSyncBatch int `mapstructure:"ziti_user_sync_batch"`
	// ZitiUserSyncInterval is the user sync poller tick. Env
	// ZITI_USER_SYNC_INTERVAL (Go duration), default 30s. A BrowZer sign-in
	// additionally requests an on-demand sync for that user, drained within
	// a few seconds, so a first clientless visit does not wait for the tick.
	ZitiUserSyncInterval    time.Duration `mapstructure:"ziti_user_sync_interval"`
	BrowZerTargetsPath      string        `mapstructure:"browzer_targets_path"`
	BrowZerRouterConfigPath string        `mapstructure:"browzer_router_config_path"`
	BrowZerHopConfigPath    string        `mapstructure:"browzer_hop_config_path"`
	BrowZerHopCertPath      string        `mapstructure:"browzer_hop_cert_path"`
	BrowZerHopKeyPath       string        `mapstructure:"browzer_hop_key_path"`
	BrowZerCertsPath        string        `mapstructure:"browzer_certs_path"`
	// Public per-app vhost generation (front nginx). The access-service renders
	// one TLS server block per BrowZer route into BrowZerVHostConfigPath; the
	// front nginx includes it and reloads. Forwards to BrowZerBootstrapperAddr.
	// SSL cert/key are the paths AS SEEN BY the front nginx container.
	// OIDCCallbackPaths are the external-IdP form_post callback suffixes routed to
	// the hop on hop-mode routes (comma-separated).
	BrowZerVHostConfigPath   string `mapstructure:"browzer_vhost_config_path"`
	BrowZerBootstrapperAddr  string `mapstructure:"browzer_bootstrapper_addr"`
	BrowZerVHostSSLCert      string `mapstructure:"browzer_vhost_ssl_cert"`
	BrowZerVHostSSLKey       string `mapstructure:"browzer_vhost_ssl_key"`
	BrowZerOIDCCallbackPaths string `mapstructure:"browzer_oidc_callback_paths"`
	// Host:port the access-proxy dials for the browzer-router-zt Ziti service —
	// where the BrowZer path/vhost router (nginx) runs. Defaults to the Docker
	// service name "browzer-router":80; override for non-compose topologies
	// (e.g. a native deploy running the router on 127.0.0.1:<port>).
	BrowZerRouterHost string `mapstructure:"browzer_router_host"`
	BrowZerRouterPort int    `mapstructure:"browzer_router_port"`
	// Host:port of the shared TLS hop nginx that "hop"-mode Ziti services target
	// via their host.v1 config. The hop SNI-demuxes and proxies to the real
	// upstream. Defaults to 127.0.0.1:8095.
	ZitiBrowZerHopAddr string `mapstructure:"ziti_browzer_hop_addr"`
	APISIXConfigPath   string `mapstructure:"apisix_config_path"`

	// APISIX edge (opt-in). When APISIXEdgeEnabled, the access-service pushes
	// BrowZer routes to APISIX's Admin API instead of generating nginx vhosts.
	APISIXEdgeEnabled      bool   `mapstructure:"apisix_edge_enabled"`
	APISIXAdminURL         string `mapstructure:"apisix_admin_url"`
	APISIXAdminKey         string `mapstructure:"apisix_admin_key"`
	APISIXBootstrapperNode string `mapstructure:"apisix_bootstrapper_node"`
	// APISIXForwardAuthURI is the access service's forward-auth decide
	// endpoint as APISIX reaches it, e.g.
	// http://access-service:8007/api/v1/access/auth/decide. A pool-backed
	// edge route that requires sign-in or has an inline policy carries a
	// forward-auth plugin that asks it; with it empty such a route is not
	// rendered at all.
	APISIXForwardAuthURI string `mapstructure:"apisix_forward_auth_uri"`

	// RequireDeviceTrustForClientless gates clientless (BrowZer) OIDC logins on
	// device trust: an untrusted device is refused a BrowZer session and a
	// device-trust request is filed. Off by default (opt-in). Per-device, not
	// per-route (BrowZer's data path can't carry per-route device trust).
	RequireDeviceTrustForClientless bool `mapstructure:"require_device_trust_for_clientless"`

	// WebAuthn configuration
	WebAuthn WebAuthnConfig `mapstructure:"webauthn"`

	// Push MFA configuration
	PushMFA PushMFAConfig `mapstructure:"push_mfa"`

	// SMS MFA configuration
	SMS SMSConfig `mapstructure:"sms"`

	// Adaptive MFA / Risk-based authentication
	AdaptiveMFA AdaptiveMFAConfig `mapstructure:"adaptive_mfa"`

	// Audit Stream WebSocket configuration
	AuditStreamAllowedOrigins string `mapstructure:"audit_stream_allowed_origins"`

	// AuditChainSecret is the HMAC key the audit sealer chains events with.
	// Empty means the chain does not run: audit rows are still written and
	// still readable, they simply carry no tamper evidence, and
	// GET /api/v1/audit/chain/verify says so rather than reporting an intact
	// chain over nothing. Production requires it, because the documentation
	// states the product keeps a tamper-evident log and a control that is
	// documented but silently off is the defect this whole programme exists
	// for. It is deliberately NOT derived from ENCRYPTION_KEY or
	// ACCESS_SESSION_SECRET: whoever can read the audit database must not also
	// hold the key that would let them re-seal a doctored trail.
	AuditChainSecret string `mapstructure:"audit_chain_secret"`

	// AuditChainInterval is how often the sealer sweeps for unsealed rows.
	// Shorter closes the window in which a row can be altered before it is
	// covered; longer costs less. The verification response reports the
	// unsealed count so the window is visible either way.
	AuditChainInterval time.Duration `mapstructure:"audit_chain_interval"`

	// AuditEdgeAddr, when set, is a second listener for the audit service
	// (":8014") that serves every route except event ingestion. It is for an
	// edge that cannot tell GET /api/v1/audit/events from POST -- a Kubernetes
	// Ingress cannot match on method -- so that it can route the audit prefix
	// to a listener with no ingestion on it. Empty: one listener, as before.
	AuditEdgeAddr string `mapstructure:"audit_edge_addr"`

	// Redis Sentinel configuration
	RedisSentinelEnabled    bool   `mapstructure:"redis_sentinel_enabled"`
	RedisSentinelMasterName string `mapstructure:"redis_sentinel_master_name"`
	RedisSentinelAddresses  string `mapstructure:"redis_sentinel_addresses"`
	RedisSentinelPassword   string `mapstructure:"redis_sentinel_password"`

	// CSRF protection. CSRFTrustedDomain adds one domain, and every host under
	// it, to the request's own host as an origin that may send cookie-
	// authenticated writes; empty means the request's own host only.
	CSRFEnabled       bool   `mapstructure:"csrf_enabled"`
	CSRFTrustedDomain string `mapstructure:"csrf_trusted_domain"`

	// DebugOTPInResponse controls whether OTP codes are included in API responses.
	// NEVER enable this in production as it exposes verification codes in logs/browser.
	// Default: false (auto-enabled only in development mode with explicit opt-in)
	DebugOTPInResponse bool `mapstructure:"debug_otp_in_response"`

	// TLS configuration for inter-service communication
	TLS TLSConfig `mapstructure:"tls"`

	// Database TLS configuration
	DatabaseSSLMode     string `mapstructure:"database_ssl_mode"`      // disable, require, verify-ca, verify-full
	DatabaseSSLRootCert string `mapstructure:"database_ssl_root_cert"` // Path to CA certificate
	DatabaseSSLCert     string `mapstructure:"database_ssl_cert"`      // Path to client certificate (mTLS)
	DatabaseSSLKey      string `mapstructure:"database_ssl_key"`       // Path to client private key (mTLS)

	// Redis TLS configuration
	RedisTLSEnabled    bool   `mapstructure:"redis_tls_enabled"`
	RedisTLSCACert     string `mapstructure:"redis_tls_ca_cert"`     // CA cert path
	RedisTLSCert       string `mapstructure:"redis_tls_cert"`        // Client cert path (mTLS)
	RedisTLSKey        string `mapstructure:"redis_tls_key"`         // Client key path (mTLS)
	RedisTLSSkipVerify bool   `mapstructure:"redis_tls_skip_verify"` // For dev only

	// Elasticsearch auth and TLS
	ElasticsearchUsername string `mapstructure:"elasticsearch_username"`
	ElasticsearchPassword string `mapstructure:"elasticsearch_password"`
	ElasticsearchTLS      bool   `mapstructure:"elasticsearch_tls"`
	ElasticsearchCACert   string `mapstructure:"elasticsearch_ca_cert"`
	AutoMigrate           bool   `mapstructure:"auto_migrate"`

	// Play Integrity (Phase 1+ Android agent attestation). When both
	// PlayIntegrityServiceAccountJSON and PlayIntegrityPackageName are set
	// the access service verifies Play Integrity tokens server-side via
	// Google's decodeIntegrityToken API. When unset, agent-reported tokens
	// are persisted unverified — useful for dev, dangerous in prod.
	PlayIntegrityServiceAccountJSON string `mapstructure:"play_integrity_service_account_json"`
	PlayIntegrityPackageName        string `mapstructure:"play_integrity_package_name"`

	// TURN credentials for Phase 4 remote-support. When TurnURIs and
	// TurnStaticSecret are set the access service mints short-lived TURN
	// credentials per session (coturn-style use-auth-secret). Unset leaves
	// admins to supply ICE servers per session via the start-session API.
	TurnURIs                 string `mapstructure:"turn_uris"`                   // comma-separated turn:/turns: URIs
	TurnStaticSecret         string `mapstructure:"turn_static_secret"`          // matches the TURN server's static-auth-secret
	TurnRealm                string `mapstructure:"turn_realm"`                  // optional
	TurnCredentialTTLSeconds int    `mapstructure:"turn_credential_ttl_seconds"` // default 7200

	// Remote-support recording (Phase 4 follow-up). When unset, recording
	// is disabled even if admins request it on start-session. Storage
	// preference:
	//   1. S3 (or S3-compatible: MinIO, R2, Wasabi, B2) when
	//      RecordingsS3Endpoint and RecordingsS3Bucket are set.
	//   2. Filesystem when RecordingsStoragePath is set.
	//   3. Disabled otherwise.
	RecordingsStoragePath string `mapstructure:"recordings_storage_path"`

	RecordingsS3Endpoint  string `mapstructure:"recordings_s3_endpoint"` // e.g., "s3.amazonaws.com", "play.min.io", custom host:port
	RecordingsS3Bucket    string `mapstructure:"recordings_s3_bucket"`
	RecordingsS3Region    string `mapstructure:"recordings_s3_region"`
	RecordingsS3Prefix    string `mapstructure:"recordings_s3_prefix"` // optional key prefix inside the bucket
	RecordingsS3AccessKey string `mapstructure:"recordings_s3_access_key"`
	RecordingsS3SecretKey string `mapstructure:"recordings_s3_secret_key"`
	RecordingsS3UseSSL    bool   `mapstructure:"recordings_s3_use_ssl"` // default true; set false for local MinIO dev

	// Recording retention default. Resolves at the bottom of the lookup
	// chain — session override → per-org policy → this value → hard 90d.
	RecordingsDefaultRetentionDays int `mapstructure:"recordings_default_retention_days"`

	// VendorWebJournalRetentionDays is how long the journal of an external
	// user's proxied requests is kept; 0 keeps it.
	VendorWebJournalRetentionDays int `mapstructure:"vendor_web_journal_retention_days"`

	// Optional master key for filesystem-backend encryption at rest. When
	// set, chunks are AES-GCM encrypted with HKDF-derived per-session keys
	// before they hit disk. Base64-encoded 32 raw bytes (any other length
	// is rejected at startup). Unset means the filesystem backend writes
	// plaintext — fine for dev, the S3 backend should rely on bucket-level
	// SSE-S3 / SSE-KMS instead.
	//
	// Single-key form. When RecordingsEncryptionKeys (plural) is unset,
	// this key is loaded as key-id 0 and used for both reads and writes.
	RecordingsEncryptionKey string `mapstructure:"recordings_encryption_key"`

	// Multi-key form for key rotation. Comma-separated "id:base64key"
	// entries, where id is 0-255. New recordings encrypt under
	// RecordingsEncryptionActiveKeyID; recordings written under any other
	// listed id still decrypt. Retire an old key by removing its entry
	// once every recording it protected has been purged.
	//   e.g. "1:<base64-32B>,2:<base64-32B>" with active_key_id=2
	RecordingsEncryptionKeys        string `mapstructure:"recordings_encryption_keys"`
	RecordingsEncryptionActiveKeyID int    `mapstructure:"recordings_encryption_active_key_id"`

	// Vault (PAM credential vault) key-encryption keys. Same shape as the
	// recordings keyring. When all three are empty the vault falls back to
	// EncryptionKey as KEK id 0 (raw 32-byte string, not base64). If that is
	// also unusable the vault service fails closed and does not register.
	VaultKEK                   string `mapstructure:"vault_kek"`
	VaultKEKs                  string `mapstructure:"vault_keks"`
	VaultActiveKEKID           int    `mapstructure:"vault_active_kek_id"`
	VaultRevealLeaseTTLSeconds int    `mapstructure:"vault_reveal_lease_ttl_seconds"`
	// OpenBao KEK source: when all three of addr/token/path are set, the vault
	// KEK material is read from OpenBao KV v2 at startup instead of the env
	// fields above (root key never lives in process env). Errors are fatal —
	// never silently bypassed. BaoKEKPath is "mount/path", e.g.
	// "secret/openidx/vault-kek"; BaoCACert optionally trusts a private CA.
	BaoAddr    string `mapstructure:"bao_addr"`
	BaoToken   string `mapstructure:"bao_token"`
	BaoKEKPath string `mapstructure:"bao_kek_path"`
	BaoCACert  string `mapstructure:"bao_cacert"`

	// ntfy push channel (self-hosted push notifications). Enabled when both
	// NtfyBaseURL and NtfyTopicSecret are set: per-user topics are derived as
	// HMAC-SHA256(topic_secret, user_id), so the secret is what keeps them
	// unguessable. NtfyToken authenticates publishes when the server denies
	// anonymous writes (recommended).
	NtfyBaseURL     string `mapstructure:"ntfy_base_url"`
	NtfyToken       string `mapstructure:"ntfy_token"`
	NtfyTopicSecret string `mapstructure:"ntfy_topic_secret"`

	// Credentials rotation scheduler configuration
	CredentialsRotationSchedulerIntervalSeconds int `mapstructure:"credentials_rotation_scheduler_interval_seconds"`
	CredentialsRotationDefaultLength            int `mapstructure:"credentials_rotation_default_length"`
}

// TLSConfig holds TLS configuration for service-to-service encryption
type TLSConfig struct {
	Enabled  bool   `mapstructure:"enabled"`   // Enable TLS for the HTTP server
	CertFile string `mapstructure:"cert_file"` // Path to TLS certificate file
	KeyFile  string `mapstructure:"key_file"`  // Path to TLS private key file
	CAFile   string `mapstructure:"ca_file"`   // Path to CA certificate for client verification (optional)
}

// WebAuthnConfig holds WebAuthn/FIDO2 configuration
type WebAuthnConfig struct {
	RPID      string   `mapstructure:"rp_id"`      // Relying Party ID (e.g., "example.com")
	RPOrigins []string `mapstructure:"rp_origins"` // Allowed origins
	Timeout   int      `mapstructure:"timeout"`    // Timeout in seconds (default: 60)

	// Mobile app domain-association: values published at
	// /.well-known/apple-app-site-association and /.well-known/assetlinks.json so
	// iOS/Android bind the native app to this domain for passkeys (WebAuthn) and
	// universal/app links. All optional; when unset the well-known files are not
	// served (404), so this is strictly opt-in per deployment.
	IOSAppID       string `mapstructure:"ios_app_id"`      // "<TEAMID>.<bundleId>", e.g. "ABCDE12345.org.example.openidx"
	AndroidPackage string `mapstructure:"android_package"` // e.g. "org.example.openidx"
	AndroidSHA256  string `mapstructure:"android_sha256"`  // signing-cert SHA-256 fingerprint (colon-separated hex)
}

// HasIOSAppAssociation reports whether the iOS app-site-association file should
// be served (an iOS app id was configured).
func (w WebAuthnConfig) HasIOSAppAssociation() bool { return w.IOSAppID != "" }

// HasAndroidAssetLinks reports whether the Android assetlinks file should be
// served (both a package name and a signing fingerprint were configured).
func (w WebAuthnConfig) HasAndroidAssetLinks() bool {
	return w.AndroidPackage != "" && w.AndroidSHA256 != ""
}

// PushMFAConfig holds Push MFA configuration
type PushMFAConfig struct {
	// Enabled turns the push MFA factor on. Off refuses enrolment and refuses to
	// raise a challenge, rather than raising one nothing can answer.
	Enabled bool `mapstructure:"enabled"`
	// FCMCredentialsFile is the path to a Firebase service-account JSON used for
	// FCM HTTP v1 (OAuth2 bearer token). Required for Android/web push.
	FCMCredentialsFile string `mapstructure:"fcm_credentials_file"`
	// FCMProjectID is the Firebase project ID for the v1 endpoint. Defaults to the
	// project_id found in the credentials file when left empty.
	FCMProjectID     string `mapstructure:"fcm_project_id"`
	APNSKeyID        string `mapstructure:"apns_key_id"`       // Apple Push Notification Service key ID
	APNSTeamID       string `mapstructure:"apns_team_id"`      // Apple team ID
	APNSKeyPath      string `mapstructure:"apns_key_path"`     // Path to APNS .p8 key file (token auth)
	APNSBundleID     string `mapstructure:"apns_bundle_id"`    // APNS bundle identifier (e.g., "com.openidx.app")
	APNSProduction   bool   `mapstructure:"apns_production"`   // Use the production APNS host (default: sandbox)
	ChallengeTimeout int    `mapstructure:"challenge_timeout"` // Timeout in seconds (default: 60)
	AutoApprove      bool   `mapstructure:"auto_approve"`      // Auto-approve for development (NEVER use in production)
	// StaleDeviceDays is how long a push device may go unseen (no
	// registration, no answered challenge, no report from its linked agent)
	// before the login stops offering it as the only way in and offers the
	// user's fallbacks beside it. PUSH_DEVICE_STALE_DAYS, default 30.
	StaleDeviceDays int `mapstructure:"stale_device_days"`
	// DisableDeviceDays is how long a push device may go unseen before the
	// identity-service sweep disables it (never deletes it). 0 turns the sweep
	// off. PUSH_DEVICE_DISABLE_DAYS, default 90.
	DisableDeviceDays int `mapstructure:"disable_device_days"`
}

// StaleDeviceAfter is StaleDeviceDays as a duration, with the default of 30
// days for a zero or negative value (a config built without Load).
func (p PushMFAConfig) StaleDeviceAfter() time.Duration {
	days := p.StaleDeviceDays
	if days <= 0 {
		days = 30
	}
	return time.Duration(days) * 24 * time.Hour
}

// DisableDeviceAfter is DisableDeviceDays as a duration. Zero or negative
// means the sweep is off, and the result is 0.
func (p PushMFAConfig) DisableDeviceAfter() time.Duration {
	if p.DisableDeviceDays <= 0 {
		return 0
	}
	return time.Duration(p.DisableDeviceDays) * 24 * time.Hour
}

// SMSConfig holds SMS MFA configuration
type SMSConfig struct {
	Enabled       bool   `mapstructure:"enabled"`         // Enable SMS MFA
	Provider      string `mapstructure:"provider"`        // twilio, aws_sns, netgsm, ileti_merkezi, verimor, turkcell, vodafone, turk_telekom, mutlucell, webhook, mock
	TwilioSID     string `mapstructure:"twilio_sid"`      // Twilio Account SID
	TwilioToken   string `mapstructure:"twilio_token"`    // Twilio Auth Token
	TwilioFrom    string `mapstructure:"twilio_from"`     // Twilio From Number
	AWSRegion     string `mapstructure:"aws_region"`      // AWS Region for SNS
	AWSAccessKey  string `mapstructure:"aws_access_key"`  // AWS Access Key (optional, uses IAM role if empty)
	AWSSecretKey  string `mapstructure:"aws_secret_key"`  // AWS Secret Key (optional, uses IAM role if empty)
	WebhookURL    string `mapstructure:"webhook_url"`     // Custom webhook URL for SMS delivery
	WebhookAPIKey string `mapstructure:"webhook_api_key"` // API key for webhook authentication
	MessagePrefix string `mapstructure:"message_prefix"`  // Prefix for OTP messages (default: "OpenIDX")

	// The OTP code's length, lifetime and attempt ceiling are NOT here. They are
	// installation settings stored in system_settings and edited in the admin
	// console under Settings → SMS, which the identity service picks up without
	// a restart. They were duplicated here as sms.otp_length / sms.otp_expiry /
	// sms.max_attempts, read by nothing, so an install that set them got the
	// defaults and no indication otherwise; see retired.go.

	// Turkish SMS gateway providers
	NetGSMUserCode     string `mapstructure:"netgsm_usercode"`     // NetGSM user code
	NetGSMPassword     string `mapstructure:"netgsm_password"`     // NetGSM password
	NetGSMHeader       string `mapstructure:"netgsm_header"`       // NetGSM sender header (message originator)
	IletiMerkeziKey    string `mapstructure:"iletimerkezi_key"`    // İleti Merkezi API key
	IletiMerkeziSecret string `mapstructure:"iletimerkezi_secret"` // İleti Merkezi API secret
	IletiMerkeziSender string `mapstructure:"iletimerkezi_sender"` // İleti Merkezi sender name
	VerimorUsername    string `mapstructure:"verimor_username"`    // Verimor username (908501234567 format)
	VerimorPassword    string `mapstructure:"verimor_password"`    // Verimor API password
	VerimorSourceAddr  string `mapstructure:"verimor_source_addr"` // Verimor sender ID
	TurkcellUsername   string `mapstructure:"turkcell_username"`   // Turkcell Mesajüssü username
	TurkcellPassword   string `mapstructure:"turkcell_password"`   // Turkcell Mesajüssü password
	TurkcellSender     string `mapstructure:"turkcell_sender"`     // Turkcell sender name
	VodafoneAPIKey     string `mapstructure:"vodafone_api_key"`    // Vodafone API key (OAuth2 client_id)
	VodafoneSecret     string `mapstructure:"vodafone_secret"`     // Vodafone API secret (OAuth2 client_secret)
	VodafoneSender     string `mapstructure:"vodafone_sender"`     // Vodafone sender address
	TurkTelekomAPIKey  string `mapstructure:"turktelekom_api_key"` // Türk Telekom API key
	TurkTelekomSecret  string `mapstructure:"turktelekom_secret"`  // Türk Telekom API secret
	TurkTelekomSender  string `mapstructure:"turktelekom_sender"`  // Türk Telekom sender name
	MutlucellUsername  string `mapstructure:"mutlucell_username"`  // Mutlucell username
	MutlucellPassword  string `mapstructure:"mutlucell_password"`  // Mutlucell password
	MutlucellAPIKey    string `mapstructure:"mutlucell_api_key"`   // Mutlucell API key
	MutlucellSender    string `mapstructure:"mutlucell_sender"`    // Mutlucell sender name
}

// AdaptiveMFAConfig holds adaptive/risk-based MFA configuration
type AdaptiveMFAConfig struct {
	Enabled                   bool `mapstructure:"enabled"`                      // Enable adaptive MFA
	NewDeviceRiskScore        int  `mapstructure:"new_device_risk_score"`        // Risk score for new device (default: 30)
	NewLocationRiskScore      int  `mapstructure:"new_location_risk_score"`      // Risk score for new location (default: 20)
	ImpossibleTravelRiskScore int  `mapstructure:"impossible_travel_risk_score"` // Risk score for impossible travel (default: 50)
	BlockedIPRiskScore        int  `mapstructure:"blocked_ip_risk_score"`        // Risk score for blocked IP (default: 40)
	FailedLoginRiskScore      int  `mapstructure:"failed_login_risk_score"`      // Risk score per recent failed login (default: 10)
	TrustedBrowserDays        int  `mapstructure:"trusted_browser_days"`         // Days to trust a browser (default: 30)
	LowRiskThreshold          int  `mapstructure:"low_risk_threshold"`           // Below this: skip MFA (default: 30)
	MediumRiskThreshold       int  `mapstructure:"medium_risk_threshold"`        // Below this: standard MFA (default: 50)
	HighRiskThreshold         int  `mapstructure:"high_risk_threshold"`          // Below this: strong MFA (default: 70)
	// Above high_risk_threshold: step-up auth + admin notification
}

// Load reads configuration from file and environment variables
func Load(serviceName string) (*Config, error) {
	v := viper.New()

	// Set defaults
	setDefaults(v, serviceName)

	// Read from config file
	v.SetConfigName("config")
	v.SetConfigType("yaml")
	v.AddConfigPath(".")
	v.AddConfigPath("./configs")
	v.AddConfigPath("/etc/openidx")

	// Read config file (optional)
	if err := v.ReadInConfig(); err != nil {
		if _, ok := err.(viper.ConfigFileNotFoundError); !ok {
			return nil, fmt.Errorf("error reading config file: %w", err)
		}
	}

	// Read from environment variables
	v.SetEnvPrefix("OPENIDX")
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_", "-", "_"))
	v.AutomaticEnv()

	// Also support non-prefixed env vars for common settings
	bindEnvVars(v)

	var cfg Config
	if err := v.Unmarshal(&cfg); err != nil {
		return nil, fmt.Errorf("error unmarshaling config: %w", err)
	}

	cfg.ServiceName = serviceName

	// ACCESS_PROXY_DOMAIN present and empty means the install has not said
	// where the access proxy is reachable: the Helm chart renders it so when
	// no ingress host is set, and an empty domain makes vendor-access links
	// refuse at issuance (tempAccessURL). Viper ignores an empty variable and
	// fell back to the "localhost" default, which ValidateProduction refuses,
	// so every service of such an install refused to start in production.
	if env, ok := os.LookupEnv("ACCESS_PROXY_DOMAIN"); ok && strings.TrimSpace(env) == "" {
		cfg.AccessProxyDomain = ""
	}

	// ELASTICSEARCH_URL present and empty means the install runs without
	// Elasticsearch. Viper ignored the empty variable and fell back to the
	// localhost default, so an install with no Elasticsearch could not say so:
	// the audit service kept dialling a port nothing listens on, and
	// ValidateProduction asked for Elasticsearch credentials it has no use for.
	if env, ok := os.LookupEnv("ELASTICSEARCH_URL"); ok && strings.TrimSpace(env) == "" {
		cfg.ElasticsearchURL = ""
	}

	if err := validate(&cfg); err != nil {
		return nil, fmt.Errorf("config validation failed: %w", err)
	}

	return &cfg, nil
}

// defaultSelfHealStateDir is oidx-runtime/selfheal under the home directory of
// the user the service runs as, so the default follows whoever runs it rather
// than naming one machine's account. SELFHEAL_STATE_DIR overrides it.
func defaultSelfHealStateDir() string {
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, "oidx-runtime", "selfheal")
	}
	return filepath.Join(os.TempDir(), "oidx-runtime", "selfheal")
}

func setDefaults(v *viper.Viper, serviceName string) {
	// Service defaults
	v.SetDefault("environment", "development")
	v.SetDefault("log_level", "info")
	v.SetDefault("shutdown_timeout_seconds", 30)

	// Port defaults per service
	ports := map[string]int{
		"identity-service":     8001,
		"governance-service":   8002,
		"provisioning-service": 8003,
		"audit-service":        8004,
		"admin-api":            8005,
		"oauth-service":        8006,
		"access-service":       8007,
		"gateway-service":      8008,
		// The relay serves no requests; this port carries /health and /metrics
		// only. It is in the table anyway so the chart's probe and the binary
		// agree without either of them hardcoding a number.
		"event-relay": 8009,
		// The verification tier: /.well-known/jwks.json, /health, /metrics.
		"verify-service": 8010,
	}
	if port, ok := ports[serviceName]; ok {
		v.SetDefault("port", port)
	} else {
		v.SetDefault("port", 8080)
	}

	// Bind address + dark-mode flags. Defaults preserve today's public behavior:
	// empty bind_addr = all interfaces; dark tiers off.
	v.SetDefault("bind_addr", "")
	v.SetDefault("dark_mode_tier1", false)
	v.SetDefault("dark_mode_tier2", false)
	v.SetDefault("posture_device_trust_gate", "off")
	v.SetDefault("agent_liveness_timeout", "10m")
	v.SetDefault("sso_device_gate", "off")
	v.SetDefault("pam_device_gate", "off")
	v.SetDefault("device_autotrust_mode", "off")
	v.SetDefault("device_autotrust_known_orgs", "")
	v.SetDefault("device_autotrust_require_posture", false)
	v.SetDefault("enroll_session_ttl_minutes", 15)
	v.SetDefault("agent_enrollment_quota_per_hour", 100)
	v.SetDefault("agent_downloads_dir", "deployments/downloads")
	v.SetDefault("access_request_max_duration_hours", 90*24)
	v.SetDefault("selfheal_state_dir", defaultSelfHealStateDir())
	v.SetDefault("selfheal_scripts_dir", "scripts/selfheal")
	v.SetDefault("pam_session_risk_gate", "off")
	v.SetDefault("pam_require_ztna", "off")
	v.SetDefault("abac_enforce", "off")
	v.SetDefault("access_request_barrier", "observe")
	v.SetDefault("opa_authz_mode", "enforce")
	v.SetDefault("stepup_gate", "off")
	v.SetDefault("mfa_inline_enrollment", true)
	v.SetDefault("password_breach_check", true)
	v.SetDefault("saml_idp_enabled", false)
	v.SetDefault("bot_gate", "off")
	v.SetDefault("login_fail_challenge_after", 5)
	v.SetDefault("login_fail_window_seconds", 900)
	v.SetDefault("edge_bot_score_header", "X-Edge-Bot-Score")
	v.SetDefault("edge_bot_score_challenge_below", 30)
	v.SetDefault("turnstile_secret", "")
	v.SetDefault("turnstile_site_key", "")
	v.SetDefault("stepup_max_age", "15m")
	v.SetDefault("pam_session_risk_threshold", 80)
	v.SetDefault("pam_ssh_require_host_key", false)
	v.SetDefault("pam_ssh_gate_listen_addr", "")
	v.SetDefault("pam_ssh_gate_advertised_addr", "")
	v.SetDefault("pam_ssh_gate_ziti_advertised_addr", "")
	v.SetDefault("pam_ssh_approval_timeout_seconds", 120)
	v.SetDefault("dev_admin_bypass", false)
	v.SetDefault("access_api_require_auth", false)
	v.SetDefault("admin_api_require_auth", false)
	v.SetDefault("show_all_apps_when_unassigned", false)
	v.SetDefault("access_assignment_enforce", false)
	v.SetDefault("enforcement_observe_until", "")

	// Database defaults
	v.SetDefault("database_url", "postgres://openidx:openidx_secret@localhost:5432/openidx?sslmode=disable")
	v.SetDefault("rls_mode", "session")
	// Empty: no broker, and the relay refuses to start rather than pretending.
	v.SetDefault("nats_url", "")
	v.SetDefault("nats_user", "")
	v.SetDefault("nats_password", "")
	// These two match the Helm chart's own defaults (nats.subjectPrefix and the
	// stream the sink creates), so a chart-installed relay needs neither set.
	v.SetDefault("event_stream", "OPENIDX_EVENTS")
	v.SetDefault("event_subject_prefix", "openidx")
	// Off. See the field comment: a default that deletes receipts is worse than
	// a table that grows where somebody can see it.
	v.SetDefault("outbox_keep_for_hours", 0)
	// Empty = "all": every route, i.e. today's behaviour.
	v.SetDefault("service_profile", "")
	v.SetDefault("cell_id", "")
	// Admission control is off until an operator sizes it (task 3.5).
	v.SetDefault("admission_max_inflight", 0)
	v.SetDefault("admission_queue_timeout", "")
	v.SetDefault("admission_retry_after", "")
	v.SetDefault("redis_url", "redis://:redis_secret@localhost:6379")
	// Role URLs default to empty = alias the primary (see RedisRateLimitURL).
	v.SetDefault("redis_ratelimit_url", "")
	v.SetDefault("redis_revocation_url", "")
	v.SetDefault("elasticsearch_url", "http://localhost:9200")

	// OPA defaults
	v.SetDefault("opa_url", "http://localhost:8281")
	v.SetDefault("enable_opa_authz", false)

	// Feature flag defaults
	v.SetDefault("enable_rate_limit", true)

	// Rate limiting defaults
	v.SetDefault("rate_limit_requests", 100)
	v.SetDefault("rate_limit_window", 60)
	v.SetDefault("rate_limit_auth_requests", 20)
	v.SetDefault("rate_limit_auth_window", 60)
	v.SetDefault("rate_limit_per_user", false)
	v.SetDefault("rate_limit_local_fallback_max", 60)
	v.SetDefault("rate_limit_replica_hint", 3)
	// The tenant cost budget is off, and unsized, until an operator has run it
	// in observe mode and read openidx_ratelimit_cost_rejected_total.
	v.SetDefault("ratelimit_cost_mode", "off")
	v.SetDefault("ratelimit_cost_budget", 0)
	v.SetDefault("ratelimit_cost_window", 60)

	// Public base URL of the end-user web app. The localhost default keeps
	// local development working; PUBLIC_BASE_URL must be set in any real
	// deployment or the links mailed to users point at the operator's laptop.
	v.SetDefault("public_base_url", "http://localhost:3000")

	// OAuth / OIDC defaults
	v.SetDefault("oauth_issuer", "http://localhost:8006")
	v.SetDefault("oauth_jwks_url", "http://localhost:8006/.well-known/jwks.json")

	// Access Proxy defaults
	v.SetDefault("governance_url", "http://localhost:8002")
	v.SetDefault("audit_url", "http://localhost:8004")
	v.SetDefault("access_session_secret", "change-me-in-production-32bytes!")
	v.SetDefault("access_proxy_domain", "localhost")
	v.SetDefault("vendor_web_journal_retention_days", 90)
	v.SetDefault("publish_platform_hosts", "")

	// Multi-tenancy: empty disables subdomain-based tenant resolution.
	v.SetDefault("tenant_base_domain", "")
	v.SetDefault("dcr_initial_access_token", "")
	v.SetDefault("dcr_allow_open_registration", false)
	v.SetDefault("dcr_org_id", "")
	v.SetDefault("ssf_receiver_issuer", "")
	v.SetDefault("ssf_receiver_jwks_url", "")
	v.SetDefault("ziti_per_org_attributes", false)
	v.SetDefault("oidc_pairwise_subjects", false)
	v.SetDefault("eam_enabled", false)
	v.SetDefault("eam_client_id", "")
	v.SetDefault("eam_tenant_ids", "")
	v.SetDefault("eam_require_strong_factors", true)
	// v1.7.0: tenant isolation is enforced by default — no silent default-org
	// fallback. Single-tenant installs opt back in with DEFAULT_ORG_FALLBACK=true.
	v.SetDefault("default_org_fallback", false)
	v.SetDefault("default_org_id", "00000000-0000-0000-0000-000000000010")

	// OpenZiti defaults
	v.SetDefault("ziti_enabled", false)
	// Desired-state reconciler is the default control path (DB as source of
	// truth, self-healing); set ZITI_RECONCILER=false to fall back to the
	// legacy imperative hosting path.
	v.SetDefault("ziti_reconciler", true)
	v.SetDefault("ziti_ctrl_url", "https://ziti-controller:1280")
	v.SetDefault("ziti_ctrl_urls", "")
	v.SetDefault("ziti_ctrl_public_address", "")
	v.SetDefault("ziti_router_image_tag", "1.6.12")
	v.SetDefault("ziti_admin_user", "admin")
	v.SetDefault("ziti_admin_password", defaultZitiAdminPassword)
	v.SetDefault("ziti_identity_dir", "/ziti")
	v.SetDefault("ziti_insecure_skip_verify", false)
	v.SetDefault("ziti_console_url", "")

	// Continuous verification defaults
	v.SetDefault("continuous_verify_enabled", false)
	v.SetDefault("continuous_verify_interval", 30)

	// Guacamole defaults
	v.SetDefault("guacamole_url", "")
	v.SetDefault("guacamole_admin_user", "guacadmin")
	v.SetDefault("guacamole_admin_password", defaultGuacamoleAdminPassword)
	v.SetDefault("guacamole_recording_path", "/var/lib/openidx/recordings/guacamole")
	v.SetDefault("guacamole_public_url", "")
	v.SetDefault("guacamole_ziti_url", "")
	v.SetDefault("guacamole_ziti_admin_user", "guacadmin")
	v.SetDefault("guacamole_ziti_admin_password", defaultGuacamoleAdminPassword)
	v.SetDefault("guacamole_ziti_public_url", "")
	v.SetDefault("guacamole_per_user_identities", false)
	v.SetDefault("guacamole_http_timeout_seconds", 8)
	v.SetDefault("ziti_http_timeout_seconds", 8)

	// Local AI provider defaults (disabled; Ollama's OpenAI-compatible endpoint)
	v.SetDefault("ai_enabled", false)
	v.SetDefault("ai_base_url", "http://localhost:11434/v1")
	v.SetDefault("ai_model", "llama3.2")
	v.SetDefault("ai_http_timeout_seconds", 60)

	// BrowZer defaults
	v.SetDefault("browzer_enabled", false)
	v.SetDefault("browzer_client_id", "browzer-client")
	v.SetDefault("ziti_user_sync_batch", 100)
	v.SetDefault("ziti_user_sync_interval", 30*time.Second)
	v.SetDefault("browzer_router_host", "browzer-router")
	v.SetDefault("browzer_router_port", 80)
	v.SetDefault("ziti_browzer_hop_addr", "127.0.0.1:8095")
	v.SetDefault("browzer_bootstrapper_addr", "https://127.0.0.1:8445")
	v.SetDefault("browzer_vhost_ssl_cert", "/etc/nginx/tls/fullchain.pem")
	v.SetDefault("browzer_vhost_ssl_key", "/etc/nginx/tls/privkey.pem")
	// Empty by default: when BrowZer's WSS overlay works, its service worker
	// tunnels the app's external-IdP form_post callback over the overlay, so the
	// app's session cookie stays in the overlay's context. A direct edge bypass
	// for the callback (set this to e.g. "signin-oidc,signout-callback-oidc") then
	// becomes HARMFUL — the cookie set on the direct path isn't seen on overlay
	// requests, causing a login loop. Only set it as a fallback when the SW can't
	// intercept the form_post (e.g. WSS unavailable).
	v.SetDefault("browzer_oidc_callback_paths", "")

	// APISIX edge defaults
	v.SetDefault("apisix_edge_enabled", false)
	v.SetDefault("require_device_trust_for_clientless", false)
	v.SetDefault("apisix_admin_url", "http://127.0.0.1:9180")
	v.SetDefault("apisix_bootstrapper_node", "127.0.0.1:8445")
	v.SetDefault("apisix_forward_auth_uri", "")

	// CORS defaults
	v.SetDefault("cors_allowed_origins", "*")
	v.SetDefault("oauth_protocol_cors_wildcard", true)

	// WebAuthn defaults
	v.SetDefault("webauthn.rp_id", "localhost")
	v.SetDefault("webauthn.rp_origins", []string{"http://localhost:3000", "http://localhost:8080"})
	v.SetDefault("webauthn.timeout", 60)

	// Push MFA defaults
	v.SetDefault("push_mfa.enabled", true)
	v.SetDefault("push_mfa.challenge_timeout", 60)
	v.SetDefault("push_mfa.auto_approve", false)
	v.SetDefault("push_mfa.apns_production", false)
	v.SetDefault("push_mfa.stale_device_days", 30)
	v.SetDefault("push_mfa.disable_device_days", 90)

	// SMS MFA defaults
	v.SetDefault("sms.enabled", false)
	v.SetDefault("sms.provider", "mock")
	v.SetDefault("sms.message_prefix", "OpenIDX")

	// Redis Sentinel defaults
	v.SetDefault("redis_sentinel_enabled", false)
	v.SetDefault("redis_sentinel_master_name", "mymaster")
	v.SetDefault("redis_sentinel_addresses", "")
	v.SetDefault("redis_sentinel_password", "")

	// Database TLS defaults
	v.SetDefault("database_ssl_mode", "disable")
	v.SetDefault("database_ssl_root_cert", "")
	v.SetDefault("database_ssl_cert", "")
	v.SetDefault("database_ssl_key", "")

	// Redis TLS defaults
	v.SetDefault("redis_tls_enabled", false)
	v.SetDefault("redis_tls_ca_cert", "")
	v.SetDefault("redis_tls_cert", "")
	v.SetDefault("redis_tls_key", "")
	v.SetDefault("redis_tls_skip_verify", false)

	// Elasticsearch auth/TLS defaults
	v.SetDefault("elasticsearch_username", "")
	v.SetDefault("elasticsearch_password", "")
	v.SetDefault("elasticsearch_tls", false)
	v.SetDefault("elasticsearch_ca_cert", "")

	// CSRF defaults: enabled by default. Operators who don't want CSRF
	// protection on a single-page test box still have an explicit opt-out
	// (CSRF_ENABLED=false), but the secure-by-default posture means no
	// production deployment can forget to flip the bit.
	v.SetDefault("csrf_enabled", true)
	// Empty: a cookie-authenticated write is accepted only from the request's
	// own host (see middleware.CSRFProtection).
	v.SetDefault("csrf_trusted_domain", "")

	// Debug OTP defaults (NEVER enable in production)
	v.SetDefault("debug_otp_in_response", false)

	// TLS defaults (disabled by default for backward compatibility)
	v.SetDefault("tls.enabled", false)
	v.SetDefault("tls.cert_file", "")
	v.SetDefault("tls.key_file", "")
	v.SetDefault("tls.ca_file", "")

	// Adaptive MFA defaults
	v.SetDefault("adaptive_mfa.enabled", true)
	v.SetDefault("adaptive_mfa.new_device_risk_score", 30)
	v.SetDefault("adaptive_mfa.new_location_risk_score", 20)
	v.SetDefault("adaptive_mfa.impossible_travel_risk_score", 50)
	v.SetDefault("adaptive_mfa.blocked_ip_risk_score", 40)
	v.SetDefault("adaptive_mfa.failed_login_risk_score", 10)
	v.SetDefault("adaptive_mfa.trusted_browser_days", 30)
	v.SetDefault("adaptive_mfa.low_risk_threshold", 30)
	v.SetDefault("adaptive_mfa.medium_risk_threshold", 50)
	v.SetDefault("adaptive_mfa.high_risk_threshold", 70)

	// Audit Stream WebSocket defaults (development-friendly)
	v.SetDefault("audit_stream_allowed_origins", "")
	v.SetDefault("audit_chain_secret", "")
	v.SetDefault("audit_chain_interval", 60*time.Second)

	// Vault (PAM credential vault) defaults
	v.SetDefault("vault_reveal_lease_ttl_seconds", 300)
	// OpenBao KEK source (disabled unless all three are set)
	v.SetDefault("bao_addr", "")
	v.SetDefault("bao_token", "")
	v.SetDefault("bao_kek_path", "")
	v.SetDefault("bao_cacert", "")

	// ntfy push channel (disabled unless base URL + topic secret are set)
	v.SetDefault("ntfy_base_url", "")
	v.SetDefault("ntfy_token", "")
	v.SetDefault("ntfy_topic_secret", "")

	// Credentials rotation defaults
	v.SetDefault("credentials_rotation_scheduler_interval_seconds", 60)
	v.SetDefault("credentials_rotation_default_length", 24)
}

func bindEnvVars(v *viper.Viper) {
	// Common environment variable mappings
	envMappings := map[string]string{
		"password_breach_check": "PASSWORD_BREACH_CHECK",
		"saml_allow_sha1":       "SAML_ALLOW_SHA1",

		"database_url":                                    "DATABASE_URL",
		"database_bypass_url":                             "DATABASE_BYPASS_URL",
		"rls_mode":                                        "RLS_MODE",
		"nats_url":                                        "NATS_URL",
		"nats_user":                                       "NATS_USER",
		"nats_password":                                   "NATS_PASSWORD",
		"event_stream":                                    "EVENT_STREAM",
		"event_subject_prefix":                            "EVENT_SUBJECT_PREFIX",
		"outbox_keep_for_hours":                           "OUTBOX_KEEP_FOR_HOURS",
		"service_profile":                                 "SERVICE_PROFILE",
		"cell_id":                                         "CELL_ID",
		"admission_max_inflight":                          "ADMISSION_MAX_INFLIGHT",
		"admission_queue_timeout":                         "ADMISSION_QUEUE_TIMEOUT",
		"admission_retry_after":                           "ADMISSION_RETRY_AFTER",
		"redis_url":                                       "REDIS_URL",
		"redis_ratelimit_url":                             "REDIS_RATELIMIT_URL",
		"trusted_proxies":                                 "OIDX_TRUSTED_PROXIES",
		"edge_trusted_cidrs":                              "OIDX_EDGE_TRUSTED_CIDRS",
		"redis_revocation_url":                            "REDIS_REVOCATION_URL",
		"elasticsearch_url":                               "ELASTICSEARCH_URL",
		"opa_url":                                         "OPA_URL",
		"environment":                                     "APP_ENV",
		"log_level":                                       "LOG_LEVEL",
		"port":                                            "PORT",
		"bind_addr":                                       "SERVICE_BIND_ADDR",
		"dark_mode_tier1":                                 "DARK_MODE_TIER1",
		"dark_mode_tier2":                                 "DARK_MODE_TIER2",
		"posture_device_trust_gate":                       "POSTURE_DEVICE_TRUST_GATE",
		"agent_liveness_timeout":                          "AGENT_LIVENESS_TIMEOUT",
		"sso_device_gate":                                 "SSO_DEVICE_GATE",
		"pam_device_gate":                                 "PAM_DEVICE_GATE",
		"device_autotrust_mode":                           "DEVICE_AUTOTRUST_MODE",
		"device_autotrust_known_orgs":                     "DEVICE_AUTOTRUST_KNOWN_ORGS",
		"device_autotrust_require_posture":                "DEVICE_AUTOTRUST_REQUIRE_POSTURE",
		"enroll_session_ttl_minutes":                      "ENROLL_SESSION_TTL_MINUTES",
		"agent_enrollment_quota_per_hour":                 "AGENT_ENROLLMENT_QUOTA_PER_HOUR",
		"agent_downloads_dir":                             "AGENT_DOWNLOADS_DIR",
		"access_request_max_duration_hours":               "ACCESS_REQUEST_MAX_DURATION_HOURS",
		"agentic_mode":                                    "AGENTIC_MODE",
		"assist_connect":                                  "ASSIST_CONNECT",
		"anthropic_api_key":                               "ANTHROPIC_API_KEY",
		"agentic_deny_private_model_hosts":                "AGENTIC_DENY_PRIVATE_MODEL_HOSTS",
		"selfheal_state_dir":                              "SELFHEAL_STATE_DIR",
		"selfheal_scripts_dir":                            "SELFHEAL_SCRIPTS_DIR",
		"pam_session_risk_gate":                           "PAM_SESSION_RISK_GATE",
		"pam_require_ztna":                                "PAM_REQUIRE_ZTNA",
		"pam_ssh_require_host_key":                        "PAM_SSH_REQUIRE_HOST_KEY",
		"pam_ssh_gate_listen_addr":                        "PAM_SSH_GATE_LISTEN_ADDR",
		"pam_ssh_gate_advertised_addr":                    "PAM_SSH_GATE_ADVERTISED_ADDR",
		"pam_ssh_gate_ziti_advertised_addr":               "PAM_SSH_GATE_ZITI_ADVERTISED_ADDR",
		"pam_ssh_approval_timeout_seconds":                "PAM_SSH_APPROVAL_TIMEOUT_SECONDS",
		"abac_enforce":                                    "ABAC_ENFORCE",
		"access_request_barrier":                          "ACCESS_REQUEST_BARRIER",
		"stepup_gate":                                     "STEPUP_GATE",
		"mfa_inline_enrollment":                           "MFA_INLINE_ENROLLMENT",
		"saml_idp_enabled":                                "SAML_IDP_ENABLED",
		"bot_gate":                                        "BOT_GATE",
		"login_fail_challenge_after":                      "LOGIN_FAIL_CHALLENGE_AFTER",
		"login_fail_window_seconds":                       "LOGIN_FAIL_WINDOW_SECONDS",
		"edge_bot_score_header":                           "EDGE_BOT_SCORE_HEADER",
		"edge_bot_score_challenge_below":                  "EDGE_BOT_SCORE_CHALLENGE_BELOW",
		"turnstile_secret":                                "TURNSTILE_SECRET",
		"turnstile_site_key":                              "TURNSTILE_SITE_KEY",
		"stepup_max_age":                                  "STEPUP_MAX_AGE",
		"pam_session_risk_threshold":                      "PAM_SESSION_RISK_THRESHOLD",
		"dev_admin_bypass":                                "DEV_ADMIN_BYPASS",
		"access_api_require_auth":                         "ACCESS_API_REQUIRE_AUTH",
		"admin_api_require_auth":                          "ADMIN_API_REQUIRE_AUTH",
		"show_all_apps_when_unassigned":                   "SHOW_ALL_APPS_WHEN_UNASSIGNED",
		"access_assignment_enforce":                       "ACCESS_ASSIGNMENT_ENFORCE",
		"enforcement_observe_until":                       "ENFORCEMENT_OBSERVE_UNTIL",
		"oauth_login_url":                                 "OAUTH_LOGIN_URL",
		"shutdown_timeout_seconds":                        "SHUTDOWN_TIMEOUT_SECONDS",
		"public_base_url":                                 "PUBLIC_BASE_URL",
		"oauth_issuer":                                    "OAUTH_ISSUER",
		"mcp_resource_url":                                "MCP_RESOURCE_URL",
		"tenant_base_domain":                              "TENANT_BASE_DOMAIN",
		"dcr_initial_access_token":                        "DCR_INITIAL_ACCESS_TOKEN",
		"dcr_allow_open_registration":                     "DCR_ALLOW_OPEN_REGISTRATION",
		"dcr_org_id":                                      "DCR_ORG_ID",
		"ssf_receiver_issuer":                             "SSF_RECEIVER_ISSUER",
		"ssf_receiver_jwks_url":                           "SSF_RECEIVER_JWKS_URL",
		"ssf_receiver_audience":                           "SSF_RECEIVER_AUDIENCE",
		"ziti_per_org_attributes":                         "ZITI_PER_ORG_ATTRIBUTES",
		"eam_enabled":                                     "EAM_ENABLED",
		"eam_client_id":                                   "EAM_CLIENT_ID",
		"eam_tenant_ids":                                  "EAM_TENANT_IDS",
		"eam_require_strong_factors":                      "EAM_REQUIRE_STRONG_FACTORS",
		"default_org_fallback":                            "DEFAULT_ORG_FALLBACK",
		"default_org_id":                                  "DEFAULT_ORG_ID",
		"oauth_jwks_url":                                  "OAUTH_JWKS_URL",
		"governance_url":                                  "GOVERNANCE_URL",
		"audit_url":                                       "AUDIT_URL",
		"internal_service_token":                          "INTERNAL_SERVICE_TOKEN",
		"access_session_secret":                           "ACCESS_SESSION_SECRET",
		"access_proxy_domain":                             "ACCESS_PROXY_DOMAIN",
		"access_apps_domain":                              "ACCESS_APPS_DOMAIN",
		"ziti_enabled":                                    "ZITI_ENABLED",
		"ziti_reconciler":                                 "ZITI_RECONCILER",
		"ziti_ctrl_url":                                   "ZITI_CTRL_URL",
		"ziti_ctrl_urls":                                  "ZITI_CTRL_URLS",
		"ziti_ctrl_public_address":                        "ZITI_CTRL_PUBLIC_ADDRESS",
		"ziti_router_image_tag":                           "ZITI_ROUTER_IMAGE_TAG",
		"ziti_admin_user":                                 "ZITI_ADMIN_USER",
		"ziti_admin_password":                             "ZITI_ADMIN_PASSWORD",
		"ziti_identity_dir":                               "ZITI_IDENTITY_DIR",
		"ziti_insecure_skip_verify":                       "ZITI_INSECURE_SKIP_VERIFY",
		"ziti_console_url":                                "ZITI_CONSOLE_URL",
		"continuous_verify_enabled":                       "CONTINUOUS_VERIFY_ENABLED",
		"continuous_verify_interval":                      "CONTINUOUS_VERIFY_INTERVAL",
		"geoip_service_url":                               "GEOIP_SERVICE_URL",
		"guacamole_url":                                   "GUACAMOLE_URL",
		"guacamole_admin_user":                            "GUACAMOLE_ADMIN_USER",
		"guacamole_admin_password":                        "GUACAMOLE_ADMIN_PASSWORD",
		"guacamole_recording_path":                        "GUACAMOLE_RECORDING_PATH",
		"guacamole_public_url":                            "GUACAMOLE_PUBLIC_URL",
		"guacamole_ziti_url":                              "GUACAMOLE_ZITI_URL",
		"guacamole_ziti_admin_user":                       "GUACAMOLE_ZITI_ADMIN_USER",
		"guacamole_ziti_admin_password":                   "GUACAMOLE_ZITI_ADMIN_PASSWORD",
		"guacamole_ziti_public_url":                       "GUACAMOLE_ZITI_PUBLIC_URL",
		"guacamole_per_user_identities":                   "GUACAMOLE_PER_USER_IDENTITIES",
		"guacamole_http_timeout_seconds":                  "GUACAMOLE_HTTP_TIMEOUT_SECONDS",
		"ziti_http_timeout_seconds":                       "ZITI_HTTP_TIMEOUT_SECONDS",
		"ai_enabled":                                      "AI_ENABLED",
		"ai_base_url":                                     "AI_BASE_URL",
		"ai_model":                                        "AI_MODEL",
		"ai_http_timeout_seconds":                         "AI_HTTP_TIMEOUT_SECONDS",
		"browzer_enabled":                                 "BROWZER_ENABLED",
		"browzer_client_id":                               "BROWZER_CLIENT_ID",
		"ziti_user_sync_batch":                            "ZITI_USER_SYNC_BATCH",
		"ziti_user_sync_interval":                         "ZITI_USER_SYNC_INTERVAL",
		"browzer_targets_path":                            "BROWZER_TARGETS_PATH",
		"browzer_router_config_path":                      "BROWZER_ROUTER_CONFIG_PATH",
		"browzer_hop_config_path":                         "BROWZER_HOP_CONFIG_PATH",
		"browzer_hop_cert_path":                           "BROWZER_HOP_CERT_PATH",
		"browzer_hop_key_path":                            "BROWZER_HOP_KEY_PATH",
		"browzer_certs_path":                              "BROWZER_CERTS_PATH",
		"browzer_router_host":                             "BROWZER_ROUTER_HOST",
		"browzer_router_port":                             "BROWZER_ROUTER_PORT",
		"ziti_browzer_hop_addr":                           "BROWZER_HOP_ADDR",
		"browzer_vhost_config_path":                       "BROWZER_VHOST_CONFIG_PATH",
		"browzer_bootstrapper_addr":                       "BROWZER_BOOTSTRAPPER_ADDR",
		"browzer_vhost_ssl_cert":                          "BROWZER_VHOST_SSL_CERT",
		"browzer_vhost_ssl_key":                           "BROWZER_VHOST_SSL_KEY",
		"browzer_oidc_callback_paths":                     "BROWZER_OIDC_CALLBACK_PATHS",
		"apisix_config_path":                              "APISIX_CONFIG_PATH",
		"apisix_edge_enabled":                             "APISIX_EDGE_ENABLED",
		"require_device_trust_for_clientless":             "OPENIDX_REQUIRE_DEVICE_TRUST_FOR_CLIENTLESS",
		"apisix_admin_url":                                "APISIX_ADMIN_URL",
		"apisix_admin_key":                                "APISIX_ADMIN_KEY",
		"apisix_bootstrapper_node":                        "APISIX_BOOTSTRAPPER_NODE",
		"apisix_forward_auth_uri":                         "APISIX_FORWARD_AUTH_URI",
		"enable_opa_authz":                                "ENABLE_OPA_AUTHZ",
		"opa_authz_mode":                                  "OPA_AUTHZ_MODE",
		"encryption_key":                                  "ENCRYPTION_KEY",
		"vault_kek":                                       "VAULT_KEK",
		"vault_keks":                                      "VAULT_KEKS",
		"vault_active_kek_id":                             "VAULT_ACTIVE_KEK_ID",
		"vault_reveal_lease_ttl_seconds":                  "VAULT_REVEAL_LEASE_TTL_SECONDS",
		"bao_addr":                                        "BAO_ADDR",
		"bao_token":                                       "BAO_TOKEN",
		"bao_kek_path":                                    "BAO_KEK_PATH",
		"bao_cacert":                                      "BAO_CACERT",
		"ntfy_base_url":                                   "NTFY_BASE_URL",
		"ntfy_token":                                      "NTFY_TOKEN",
		"ntfy_topic_secret":                               "NTFY_TOPIC_SECRET",
		"credentials_rotation_scheduler_interval_seconds": "CREDENTIALS_ROTATION_SCHEDULER_INTERVAL_SECONDS",
		"credentials_rotation_default_length":             "CREDENTIALS_ROTATION_DEFAULT_LENGTH",
		"smtp_host":                                       "SMTP_HOST",
		"smtp_port":                                       "SMTP_PORT",
		"smtp_username":                                   "SMTP_USERNAME",
		"smtp_password":                                   "SMTP_PASSWORD",
		"smtp_from":                                       "SMTP_FROM",
		"sms.enabled":                                     "SMS_ENABLED",
		"sms.provider":                                    "SMS_PROVIDER",
		"sms.twilio_sid":                                  "TWILIO_ACCOUNT_SID",
		"sms.twilio_token":                                "TWILIO_AUTH_TOKEN",
		"sms.twilio_from":                                 "TWILIO_FROM_NUMBER",
		"sms.aws_region":                                  "AWS_REGION",
		"sms.aws_access_key":                              "AWS_ACCESS_KEY_ID",
		"sms.aws_secret_key":                              "AWS_SECRET_ACCESS_KEY",
		"sms.webhook_url":                                 "SMS_WEBHOOK_URL",
		"sms.webhook_api_key":                             "SMS_WEBHOOK_API_KEY",
		// Push MFA's switch and its challenge window, unprefixed. Without these
		// bindings PUSH_MFA_ENABLED is ignored -- viper's prefixed AutomaticEnv
		// only matches OPENIDX_PUSH_MFA_* -- while configs/audit-service.yaml
		// writes `enabled: ${PUSH_MFA_ENABLED:true}` and the deployment guide
		// names it. Same shape as the WebAuthn bindings below.
		"push_mfa.enabled":              "PUSH_MFA_ENABLED",
		"push_mfa.challenge_timeout":    "PUSH_MFA_CHALLENGE_TIMEOUT",
		"push_mfa.fcm_credentials_file": "PUSH_MFA_FCM_CREDENTIALS_FILE",
		"push_mfa.fcm_project_id":       "PUSH_MFA_FCM_PROJECT_ID",
		"push_mfa.apns_key_id":          "PUSH_MFA_APNS_KEY_ID",
		"push_mfa.apns_team_id":         "PUSH_MFA_APNS_TEAM_ID",
		"push_mfa.apns_key_path":        "PUSH_MFA_APNS_KEY_PATH",
		"push_mfa.apns_bundle_id":       "PUSH_MFA_APNS_BUNDLE_ID",
		"push_mfa.apns_production":      "PUSH_MFA_APNS_PRODUCTION",
		"push_mfa.stale_device_days":    "PUSH_DEVICE_STALE_DAYS",
		"push_mfa.disable_device_days":  "PUSH_DEVICE_DISABLE_DAYS",
		// Turkish SMS providers
		"sms.netgsm_usercode":        "NETGSM_USERCODE",
		"sms.netgsm_password":        "NETGSM_PASSWORD",
		"sms.netgsm_header":          "NETGSM_HEADER",
		"sms.iletimerkezi_key":       "ILETIMERKEZI_API_KEY",
		"sms.iletimerkezi_secret":    "ILETIMERKEZI_API_SECRET",
		"sms.iletimerkezi_sender":    "ILETIMERKEZI_SENDER",
		"sms.verimor_username":       "VERIMOR_USERNAME",
		"sms.verimor_password":       "VERIMOR_PASSWORD",
		"sms.verimor_source_addr":    "VERIMOR_SOURCE_ADDR",
		"sms.turkcell_username":      "TURKCELL_SMS_USERNAME",
		"sms.turkcell_password":      "TURKCELL_SMS_PASSWORD",
		"sms.turkcell_sender":        "TURKCELL_SMS_SENDER",
		"sms.vodafone_api_key":       "VODAFONE_SMS_API_KEY",
		"sms.vodafone_secret":        "VODAFONE_SMS_SECRET",
		"sms.vodafone_sender":        "VODAFONE_SMS_SENDER",
		"sms.turktelekom_api_key":    "TURKTELEKOM_SMS_API_KEY",
		"sms.turktelekom_secret":     "TURKTELEKOM_SMS_SECRET",
		"sms.turktelekom_sender":     "TURKTELEKOM_SMS_SENDER",
		"sms.mutlucell_username":     "MUTLUCELL_USERNAME",
		"sms.mutlucell_password":     "MUTLUCELL_PASSWORD",
		"sms.mutlucell_api_key":      "MUTLUCELL_API_KEY",
		"sms.mutlucell_sender":       "MUTLUCELL_SENDER",
		"database_ssl_mode":          "DATABASE_SSL_MODE",
		"database_ssl_root_cert":     "DATABASE_SSL_ROOT_CERT",
		"database_ssl_cert":          "DATABASE_SSL_CERT",
		"database_ssl_key":           "DATABASE_SSL_KEY",
		"redis_tls_enabled":          "REDIS_TLS_ENABLED",
		"redis_tls_ca_cert":          "REDIS_TLS_CA_CERT",
		"redis_tls_cert":             "REDIS_TLS_CERT",
		"redis_tls_key":              "REDIS_TLS_KEY",
		"redis_tls_skip_verify":      "REDIS_TLS_SKIP_VERIFY",
		"elasticsearch_username":     "ELASTICSEARCH_USERNAME",
		"elasticsearch_password":     "ELASTICSEARCH_PASSWORD",
		"elasticsearch_tls":          "ELASTICSEARCH_TLS",
		"elasticsearch_ca_cert":      "ELASTICSEARCH_CA_CERT",
		"redis_sentinel_enabled":     "REDIS_SENTINEL_ENABLED",
		"redis_sentinel_master_name": "REDIS_SENTINEL_MASTER_NAME",
		"redis_sentinel_addresses":   "REDIS_SENTINEL_ADDRESSES",
		"redis_sentinel_password":    "REDIS_SENTINEL_PASSWORD",
		"csrf_enabled":               "CSRF_ENABLED",
		"csrf_trusted_domain":        "CSRF_TRUSTED_DOMAIN",
		"debug_otp_in_response":      "DEBUG_OTP_IN_RESPONSE",
		"tls.enabled":                "TLS_ENABLED",
		"tls.cert_file":              "TLS_CERT_FILE",
		"tls.key_file":               "TLS_KEY_FILE",
		"tls.ca_file":                "TLS_CA_FILE",
		"adaptive_mfa.enabled":       "ADAPTIVE_MFA_ENABLED",
		// WebAuthn relying party. Without these bindings the WEBAUTHN_RP_ID /
		// WEBAUTHN_RP_ORIGINS env vars are ignored (viper's prefixed AutomaticEnv
		// only matches OPENIDX_WEBAUTHN_*), so RPID stays "localhost" and browsers
		// reject registration on any real domain with "The relying party ID is not
		// a registrable domain suffix of, nor equal to the current domain".
		"webauthn.rp_id":      "WEBAUTHN_RP_ID",
		"webauthn.rp_origins": "WEBAUTHN_RP_ORIGINS",
		// Mobile domain-association (opt-in; drives /.well-known/*).
		"webauthn.ios_app_id":                 "WEBAUTHN_IOS_APP_ID",
		"webauthn.android_package":            "WEBAUTHN_ANDROID_PACKAGE",
		"webauthn.android_sha256":             "WEBAUTHN_ANDROID_SHA256",
		"enable_rate_limit":                   "ENABLE_RATE_LIMIT",
		"rate_limit_requests":                 "RATE_LIMIT_REQUESTS",
		"rate_limit_window":                   "RATE_LIMIT_WINDOW",
		"rate_limit_auth_requests":            "RATE_LIMIT_AUTH_REQUESTS",
		"rate_limit_auth_window":              "RATE_LIMIT_AUTH_WINDOW",
		"rate_limit_per_user":                 "RATE_LIMIT_PER_USER",
		"rate_limit_local_fallback_max":       "RATE_LIMIT_LOCAL_FALLBACK_MAX",
		"rate_limit_replica_hint":             "RATE_LIMIT_REPLICA_HINT",
		"ratelimit_cost_mode":                 "RATELIMIT_COST_MODE",
		"ratelimit_cost_budget":               "RATELIMIT_COST_BUDGET",
		"ratelimit_cost_window":               "RATELIMIT_COST_WINDOW",
		"cors_allowed_origins":                "CORS_ALLOWED_ORIGINS",
		"oauth_protocol_cors_wildcard":        "OAUTH_PROTOCOL_CORS_WILDCARD",
		"audit_stream_allowed_origins":        "AUDIT_STREAM_ALLOWED_ORIGINS",
		"recordings_storage_path":             "RECORDINGS_STORAGE_PATH",
		"recordings_default_retention_days":   "RECORDINGS_DEFAULT_RETENTION_DAYS",
		"vendor_web_journal_retention_days":   "VENDOR_WEB_JOURNAL_RETENTION_DAYS",
		"recordings_encryption_key":           "RECORDINGS_ENCRYPTION_KEY",
		"recordings_encryption_keys":          "RECORDINGS_ENCRYPTION_KEYS",
		"recordings_encryption_active_key_id": "RECORDINGS_ENCRYPTION_ACTIVE_KEY_ID",
		"recordings_s3_endpoint":              "RECORDINGS_S3_ENDPOINT",
		"recordings_s3_bucket":                "RECORDINGS_S3_BUCKET",
		"recordings_s3_region":                "RECORDINGS_S3_REGION",
		"recordings_s3_prefix":                "RECORDINGS_S3_PREFIX",
		"recordings_s3_access_key":            "RECORDINGS_S3_ACCESS_KEY",
		"recordings_s3_secret_key":            "RECORDINGS_S3_SECRET_KEY",
		"recordings_s3_use_ssl":               "RECORDINGS_S3_USE_SSL",
		"audit_chain_secret":                  "AUDIT_CHAIN_SECRET",
		"audit_chain_interval":                "AUDIT_CHAIN_INTERVAL",
		"audit_edge_addr":                     "AUDIT_EDGE_ADDR",
		"publish_platform_hosts":              "PUBLISH_PLATFORM_HOSTS",
	}

	for key, env := range envMappings {
		v.BindEnv(key, env)
	}
}

func validate(cfg *Config) error {
	if cfg.DatabaseURL == "" {
		return fmt.Errorf("database_url is required")
	}
	if cfg.Port < 1 || cfg.Port > 65535 {
		return fmt.Errorf("port must be between 1 and 65535")
	}
	if err := validateTriStateSettings(cfg); err != nil {
		return err
	}
	if err := validateRequestBarrier(cfg); err != nil {
		return err
	}
	if err := validateOPAAuthzMode(cfg); err != nil {
		return err
	}
	if _, ok := assistConnectModes[normalizedAssistConnect(cfg.AssistConnect)]; !ok {
		return fmt.Errorf("unrecognised value for ASSIST_CONNECT=%q: must be off, observe or on", cfg.AssistConnect)
	}
	if _, err := parseAgentLivenessTimeout(cfg.AgentLivenessTimeout); err != nil {
		return err
	}
	return nil
}

// parseAgentLivenessTimeout reads AGENT_LIVENESS_TIMEOUT. Empty means the
// default; "0" (or any zero duration) turns the rule off. A negative value or
// one that is not a duration refuses startup, so a typo cannot quietly
// disable the rule.
func parseAgentLivenessTimeout(raw string) (time.Duration, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return defaultAgentLivenessTimeout, nil
	}
	if raw == "0" {
		return 0, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("AGENT_LIVENESS_TIMEOUT=%q: want a duration such as 10m, or 0 to turn the rule off", raw)
	}
	return d, nil
}

// defaultAgentLivenessTimeout is twenty missed 30-second reports.
const defaultAgentLivenessTimeout = 10 * time.Minute

// AgentLiveness is how long an agent may go without reporting and still
// count as live; 0 means the rule is off.
func (c *Config) AgentLiveness() time.Duration {
	d, err := parseAgentLivenessTimeout(c.AgentLivenessTimeout)
	if err != nil {
		return defaultAgentLivenessTimeout
	}
	return d
}

// triStateSettings lists every off|observe|enforce switch. The gates' own
// parsers disagreed about a value they did not recognise: most read it as off,
// so ABAC_ENFORCE=enfroce looked like a working control while deciding
// nothing; POSTURE_DEVICE_TRUST_GATE read it as enforce; and
// PAM_SESSION_RISK_GATE compared the raw string, so "Off" terminated sessions.
// Refusing to start on such a value gives all of them one rule: nothing
// enforces by accident, and nothing reads as enforcing when it is not. The
// boolean switches (ACCESS_ASSIGNMENT_ENFORCE, ENABLE_OPA_AUTHZ) need no entry
// here: Load already refuses a value like "yes" or "enforce" for them.
var triStateSettings = []struct {
	env   string
	value func(*Config) string
}{
	{"ABAC_ENFORCE", func(c *Config) string { return c.ABACEnforce }},
	{"STEPUP_GATE", func(c *Config) string { return c.StepUpGate }},
	{"BOT_GATE", func(c *Config) string { return c.BotGate }},
	{"PAM_SESSION_RISK_GATE", func(c *Config) string { return c.PAMSessionRiskGate }},
	{"PAM_REQUIRE_ZTNA", func(c *Config) string { return c.PAMRequireZTNA }},
	{"POSTURE_DEVICE_TRUST_GATE", func(c *Config) string { return c.PostureDeviceTrustGate }},
	{"SSO_DEVICE_GATE", func(c *Config) string { return c.SSODeviceGate }},
	{"PAM_DEVICE_GATE", func(c *Config) string { return c.PAMDeviceGate }},
	{"DEVICE_AUTOTRUST_MODE", func(c *Config) string { return c.DeviceAutotrustMode }},
	{"RATELIMIT_COST_MODE", func(c *Config) string { return c.RateLimitCostMode }},
}

// validateTriStateSettings accepts off, observe and enforce in any case and
// with surrounding space, and an empty value, which is the setting left unset
// and means off. Every gate's parser normalises case and space the same way.
func validateTriStateSettings(cfg *Config) error {
	var bad []string
	for _, s := range triStateSettings {
		switch strings.ToLower(strings.TrimSpace(s.value(cfg))) {
		case "", "off", "observe", "enforce":
		default:
			bad = append(bad, fmt.Sprintf("%s=%q", s.env, s.value(cfg)))
		}
	}
	if len(bad) > 0 {
		return fmt.Errorf("unrecognised value for %s: each must be off, observe or enforce", strings.Join(bad, ", "))
	}
	return nil
}

// validateRequestBarrier accepts observe and enforce, and an empty value,
// which is the setting left unset and means observe.
func validateRequestBarrier(cfg *Config) error {
	switch strings.ToLower(strings.TrimSpace(cfg.AccessRequestBarrier)) {
	case "", "observe", "enforce":
		return nil
	}
	return fmt.Errorf("unrecognised value for ACCESS_REQUEST_BARRIER=%q: must be observe or enforce", cfg.AccessRequestBarrier)
}

// validateOPAAuthzMode accepts observe and enforce, and an empty value, which
// is the setting left unset and means enforce.
func validateOPAAuthzMode(cfg *Config) error {
	switch strings.ToLower(strings.TrimSpace(cfg.OPAAuthzMode)) {
	case "", "observe", "enforce":
		return nil
	}
	return fmt.Errorf("unrecognised value for OPA_AUTHZ_MODE=%q: must be observe or enforce", cfg.OPAAuthzMode)
}

// OPADecides reports whether OPA's answer is enforced. A service's own check
// that steps aside for the policy asks this, not EnableOPAAuthz: while OPA only
// observes, nothing else would decide.
func (c *Config) OPADecides() bool {
	return c != nil && c.EnableOPAAuthz && !strings.EqualFold(strings.TrimSpace(c.OPAAuthzMode), "observe")
}

// ListenAddr is the address the HTTP server binds. An empty BindAddr yields
// ":<port>" (all interfaces — today's behavior); BindAddr "127.0.0.1" yields
// "127.0.0.1:<port>" (loopback-only, i.e. "dark": reachable only over the
// OpenZiti overlay). See the dark-platform spec.
func (c *Config) ListenAddr() string {
	return fmt.Sprintf("%s:%d", c.BindAddr, c.Port)
}

// DarkModeEnabled reports whether any dark-platform tier is active. When true the
// service is meant to be reachable ONLY over the OpenZiti overlay, so it must
// bind loopback rather than a public interface.
func (c *Config) DarkModeEnabled() bool {
	return c.DarkModeTier1 || c.DarkModeTier2
}

// isLoopbackBindAddr reports whether a BindAddr keeps the listener on the local
// host only. Empty ("all interfaces") and 0.0.0.0/:: are explicitly NOT loopback.
func isLoopbackBindAddr(addr string) bool {
	switch strings.TrimSpace(addr) {
	case "127.0.0.1", "::1", "localhost":
		return true
	default:
		return false
	}
}

// ValidateDarkModeBind fails closed when a dark tier is enabled but the service
// would still bind a public interface. A dark service that is actually reachable
// from the internet is a silent security hole (the whole point is overlay-only
// reach), so we refuse to start rather than advertise a false posture. Returns
// nil when no dark tier is set (today's default) or when BindAddr is loopback.
func (c *Config) ValidateDarkModeBind() error {
	if !c.DarkModeEnabled() {
		return nil
	}
	if !isLoopbackBindAddr(c.BindAddr) {
		return fmt.Errorf("dark mode enabled (tier1=%v tier2=%v) but SERVICE_BIND_ADDR=%q is not loopback; "+
			"set SERVICE_BIND_ADDR=127.0.0.1 so the service is reachable only over the OpenZiti overlay",
			c.DarkModeTier1, c.DarkModeTier2, c.BindAddr)
	}
	return nil
}

// GetRedisSentinelAddresses returns the sentinel addresses as a slice
func (c *Config) GetRedisSentinelAddresses() []string {
	if c.RedisSentinelAddresses == "" {
		return nil
	}
	addrs := strings.Split(c.RedisSentinelAddresses, ",")
	result := make([]string, 0, len(addrs))
	for _, a := range addrs {
		a = strings.TrimSpace(a)
		if a != "" {
			result = append(result, a)
		}
	}
	return result
}

// GetRedisPassword extracts the password from the Redis URL for Sentinel mode
func (c *Config) GetRedisPassword() string {
	// Redis URL format: redis://:password@host:port
	url := c.RedisURL
	if idx := strings.Index(url, "://"); idx >= 0 {
		url = url[idx+3:]
	}
	if idx := strings.Index(url, "@"); idx >= 0 {
		userInfo := url[:idx]
		if idx2 := strings.Index(userInfo, ":"); idx2 >= 0 {
			return userInfo[idx2+1:]
		}
	}
	return ""
}

// ConsoleOrigins are the origins whose pages may read a service's answers and
// open its sockets: the configured ones and, outside production, the console's
// development servers. A "*" in the setting is the whole list.
func (c *Config) ConsoleOrigins() []string {
	var out []string
	if !c.IsProduction() {
		out = append(out, "http://localhost:3000", "http://localhost:5173")
	}
	for _, o := range c.GetCORSOrigins() {
		switch o = strings.TrimSpace(o); o {
		case "":
		case "*":
			return []string{"*"}
		default:
			out = append(out, o)
		}
	}
	return out
}

// GetCORSOrigins returns CORS allowed origins as a slice
func (c *Config) GetCORSOrigins() []string {
	if c.CORSAllowedOrigins == "*" {
		return []string{"*"}
	}
	return strings.Split(c.CORSAllowedOrigins, ",")
}

// GetAuditStreamAllowedOrigins returns audit stream WebSocket allowed origins as a slice.
// If the config is empty, returns a same-origin policy (only the host itself).
// Supports comma-separated values and wildcard subdomains (e.g., *.example.com).
func (c *Config) GetAuditStreamAllowedOrigins() []string {
	if c.AuditStreamAllowedOrigins == "" {
		// Default to same-origin policy - only allow connections from the same host
		return nil // nil indicates same-origin only
	}
	if c.AuditStreamAllowedOrigins == "*" {
		return []string{"*"}
	}
	origins := strings.Split(c.AuditStreamAllowedOrigins, ",")
	result := make([]string, 0, len(origins))
	for _, o := range origins {
		o = strings.TrimSpace(o)
		if o != "" {
			result = append(result, o)
		}
	}
	return result
}

// ShutdownTimeout returns the configured graceful-shutdown timeout, defaulting to
// 30s when unset or non-positive.
func (c *Config) ShutdownTimeout() time.Duration {
	if c.ShutdownTimeoutSeconds <= 0 {
		return 30 * time.Second
	}
	return time.Duration(c.ShutdownTimeoutSeconds) * time.Second
}

// IsDevelopment returns true if running in development mode
func (c *Config) IsDevelopment() bool {
	return c.Environment == "development" || c.Environment == "dev"
}

// IsProduction returns true if running in production mode
func (c *Config) IsProduction() bool {
	return c.Environment == "production" || c.Environment == "prod"
}

// ProductionWarnings returns a list of configuration issues that should be
// addressed before deploying to production. Returns nil if no issues found.
func (c *Config) ProductionWarnings() []string {
	if !c.IsProduction() {
		return nil
	}
	var warnings []string
	if c.EncryptionKey == "" || strings.Contains(strings.ToLower(c.EncryptionKey), "change") {
		warnings = append(warnings, "encryption_key uses a default or placeholder value")
	}
	if strings.Contains(c.AccessSessionSecret, "change-me") {
		warnings = append(warnings, "access_session_secret uses the default placeholder")
	}
	if c.CORSAllowedOrigins == "*" {
		warnings = append(warnings, "cors_allowed_origins is wildcard '*'; set specific origins for production")
	}
	if !c.CSRFEnabled {
		warnings = append(warnings, "csrf_enabled is false; enable CSRF protection for production deployments")
	}
	if m := c.effectiveDatabaseSSLMode(); m == "" || m == "disable" {
		warnings = append(warnings, "database sslmode is 'disable' (from DATABASE_URL or database_ssl_mode); use 'verify-full' for production")
	}
	if !c.RedisTLSEnabled {
		warnings = append(warnings, "redis_tls_enabled is false; enable TLS for Redis in production")
	}

	// Empty is the secure default (loopback only) and, in every topology this
	// repo ships, also the useless one: the edge is a different container or
	// pod, so every request resolves to its address and per-IP rate limits,
	// audit IPs, known-IP device trust and geo rules all see one client. Behind
	// a CDN or anycast edge the effect is worse — the whole world shares a
	// bucket and one attacker can 429 everyone. The services already warn
	// once per untrusted hop; this names the setting up front.
	if strings.TrimSpace(c.TrustedProxies) == "" && strings.TrimSpace(c.EdgeTrustedCIDRs) == "" {
		warnings = append(warnings, "OIDX_TRUSTED_PROXIES is empty; every request resolves to the edge's address (one shared per-IP rate-limit bucket). Set it to the edge/ingress CIDRs, or use OIDX_EDGE_TRUSTED_CIDRS for a provider list kept in sync")
	}
	if !c.TLS.Enabled {
		warnings = append(warnings, "tls.enabled is false; enable inter-service TLS for production")
	}
	return warnings
}

// effectiveDatabaseSSLMode returns the sslmode that will actually govern the DB
// connection. The value embedded in DatabaseURL wins, because the pool is built
// from that URL verbatim (pgxpool.ParseConfig); the standalone DatabaseSSLMode
// field is only a fallback for when the URL omits it. This prevents a passing
// production gate while DATABASE_URL carries sslmode=disable.
func (c *Config) effectiveDatabaseSSLMode() string {
	if m := sslmodeRe.FindStringSubmatch(c.DatabaseURL); len(m) == 2 {
		return m[1]
	}
	return c.DatabaseSSLMode
}

// ValidateProduction performs critical security validation for production deployments.
// Returns an error if any critical security misconfigurations are detected that MUST
// be fixed before production deployment. This is called automatically at service startup
// in production mode and will block server startup if validation fails.
func (c *Config) ValidateProduction() error {
	if !c.IsProduction() {
		return nil
	}

	var criticalIssues []string

	// Critical: Insecure session secrets can lead to session hijacking
	if c.AccessSessionSecret == "" || strings.Contains(c.AccessSessionSecret, "change-me") {
		criticalIssues = append(criticalIssues,
			"access_session_secret must be set to a secure random value (at least 32 bytes)")
	}

	// Critical: Encryption key for sensitive data
	if c.EncryptionKey == "" || strings.Contains(strings.ToLower(c.EncryptionKey), "change") {
		criticalIssues = append(criticalIssues,
			"encryption_key must be set to a secure random value of exactly 32 bytes")
	} else if n := len(c.EncryptionKey); n != 32 {
		// Critical: AES-256 takes no other length, and each service would
		// otherwise write its secrets unencrypted, with only a warning.
		criticalIssues = append(criticalIssues,
			fmt.Sprintf("encryption_key must be exactly 32 bytes, got %d; secrets would be stored unencrypted", n))
	} else if strings.TrimSpace(os.Getenv("ENCRYPTION_KEYS")) != "" {
		// Critical: the same for a keyring that is set and unusable.
		if _, err := secretcrypt.New(c.EncryptionKey); err != nil {
			criticalIssues = append(criticalIssues, "ENCRYPTION_KEYS is set and unusable: "+err.Error())
		}
	}

	// Critical: the PAM vault must have an explicit KEK in production. vault
	// KeyringFromConfig falls back to ENCRYPTION_KEY when neither VAULT_KEK nor
	// VAULT_KEKS is set; that silently couples the vault's key-encryption key to
	// the general encryption key, defeating independent rotation/scoping of the
	// most sensitive secret store. Require an explicit vault KEK in production.
	if c.VaultKEK == "" && c.VaultKEKs == "" {
		criticalIssues = append(criticalIssues,
			"vault_kek or vault_keks must be set in production; do not rely on the ENCRYPTION_KEY fallback for the vault key-encryption key")
	}

	// Critical: the audit trail's tamper evidence must actually run. The docs
	// index, the architecture page, the audit reference page and the README's
	// readiness checklist all state that OpenIDX keeps a tamper-evident
	// HMAC hash-chain audit log. Without a chain secret the sealer does not
	// start and every audit row is unchained -- editable in the database with
	// nothing to show for it. A documented control that is silently off is
	// worse than an absent one, because the evidence package still claims it.
	// Deliberately not defaulted to another secret: whoever can read the audit
	// store must not also hold the key to re-seal a doctored trail.
	if c.AuditChainSecret == "" || strings.Contains(strings.ToLower(c.AuditChainSecret), "change") {
		criticalIssues = append(criticalIssues,
			"audit_chain_secret must be set to a secure random value; without it the audit hash chain does not run and the trail carries no tamper evidence")
	}

	// Critical: "*" trusts every hop's X-Forwarded-For, so the caller picks
	// its own client IP. Behind an edge that means one attacker can spread a
	// flood across as many per-IP rate-limit buckets as it likes, or drop a
	// victim's address into the auth-path bucket and lock them out; audit
	// records, known-IP device trust and geo rules all read the same lie.
	if strings.TrimSpace(c.TrustedProxies) == "*" {
		criticalIssues = append(criticalIssues,
			"OIDX_TRUSTED_PROXIES must not be \"*\" in production: list the edge's CIDRs (and the pod/compose network the edge forwards from) so the client IP comes from a hop you run, not from the caller")
	}

	// Critical: Wildcard CORS in production allows any origin
	if c.CORSAllowedOrigins == "*" {
		criticalIssues = append(criticalIssues,
			"cors_allowed_origins cannot be wildcard '*' in production; specify allowed origins")
	}

	// Critical: CSRF protection must be enabled in production
	if !c.CSRFEnabled {
		criticalIssues = append(criticalIssues,
			"csrf_enabled must be true in production to prevent CSRF attacks")
	}

	// Critical: Database connections must use TLS in production. Check the
	// EFFECTIVE sslmode — the one in DATABASE_URL (what pgx actually connects
	// with) wins over the standalone database_ssl_mode field, so a URL carrying
	// sslmode=disable can't slip past a field set to 'require'.
	if m := c.effectiveDatabaseSSLMode(); m == "" || m == "disable" {
		criticalIssues = append(criticalIssues,
			"database sslmode must be 'require', 'verify-ca', or 'verify-full' in production (not 'disable') — set it in DATABASE_URL and/or database_ssl_mode")
	}

	// Critical: Redis connections must use TLS in production
	if !c.RedisTLSEnabled {
		criticalIssues = append(criticalIssues,
			"redis_tls_enabled must be true in production")
	}

	// Critical: if Elasticsearch is configured in production, it must be authenticated
	// (the compose ES now runs with xpack.security on). No ES URL ⇒ ES unused ⇒ no check.
	if c.ElasticsearchURL != "" && (c.ElasticsearchUsername == "" || c.ElasticsearchPassword == "") {
		criticalIssues = append(criticalIssues,
			"elasticsearch_username and elasticsearch_password must be set in production when elasticsearch_url is configured")
	}

	// Critical: Inter-service TLS must be enabled in production
	if !c.TLS.Enabled {
		criticalIssues = append(criticalIssues,
			"tls.enabled must be true in production for inter-service encryption")
	}

	// Critical: Audit stream WebSocket must have origin validation in production
	auditOrigins := c.GetAuditStreamAllowedOrigins()
	if len(auditOrigins) == 0 && c.AuditStreamAllowedOrigins == "" {
		criticalIssues = append(criticalIssues,
			"audit_stream_allowed_origins must be configured in production; set specific origins for WebSocket audit stream")
	}
	if c.AuditStreamAllowedOrigins == "*" {
		criticalIssues = append(criticalIssues,
			"audit_stream_allowed_origins cannot be wildcard '*' in production; specify allowed WebSocket origins")
	}

	// Critical: OTP debug mode must NEVER be enabled in production
	if c.DebugOTPInResponse {
		criticalIssues = append(criticalIssues,
			"debug_otp_in_response must be false in production; OTP codes must never be exposed in API responses")
	}

	// Critical: TLS skip-verify flags must NEVER be true in production.
	// These flags exist as dev-loop escape hatches against self-signed
	// certs in a local docker stack; in production they erase the entire
	// trust chain on the link they cover.
	if c.RedisTLSSkipVerify {
		criticalIssues = append(criticalIssues,
			"redis_tls_skip_verify must be false in production; setting it to true disables Redis server-cert validation")
	}
	if c.ZitiInsecureSkipVerify {
		criticalIssues = append(criticalIssues,
			"ziti_insecure_skip_verify must be false in production; setting it to true disables Ziti controller TLS validation")
	}

	// Critical: the published default admin passwords must be overridden in
	// production. These defaults exist only so the local docker stack boots
	// without extra config; leaving them lets anyone who read the source log
	// into the Ziti controller / Guacamole with a known credential. Only guard
	// components that are actually enabled.
	if c.ZitiEnabled && c.ZitiAdminPassword == defaultZitiAdminPassword {
		criticalIssues = append(criticalIssues,
			"ziti_admin_password is the built-in default; set ZITI_ADMIN_PASSWORD to a unique secret in production")
	}
	if c.GuacamoleURL != "" && c.GuacamoleAdminPassword == defaultGuacamoleAdminPassword {
		criticalIssues = append(criticalIssues,
			"guacamole_admin_password is the built-in default; set GUACAMOLE_ADMIN_PASSWORD to a unique secret in production")
	}

	// Critical: DEV_ADMIN_BYPASS treats every caller as an admin across the
	// access service's admin surface. It is a local-development convenience
	// and nothing else stops it in production today.
	if c.DevAdminBypass {
		criticalIssues = append(criticalIssues,
			"dev_admin_bypass must be false in production; it treats every caller as an admin on the access-service admin surface")
	}

	// Critical: a mock SMS provider delivers nothing. With SMS enabled, that
	// means a factor a user can enrol into, that answers "code sent", and that
	// strands them at verification.
	if c.SMS.Enabled && strings.EqualFold(strings.TrimSpace(c.SMS.Provider), "mock") {
		criticalIssues = append(criticalIssues,
			"sms.provider is \"mock\" with SMS enabled; the mock provider delivers nothing — configure a real provider or set SMS_ENABLED=false")
	}

	// Critical: PAM_REQUIRE_ZTNA=enforce is a promise about where privileged
	// sessions travel, and half of it is configuration rather than code.
	//
	// Refusing a non-ziti target hop is this process's decision to make. The
	// other leg — the connect URL the browser opens — is closed only by the
	// broker being reachable at an overlay address and nowhere else, and the
	// setting that expresses it is GUACAMOLE_ZITI_PUBLIC_URL. Left empty, the
	// client falls back to its internal base; set to the SAME value as the
	// direct broker's public URL, the "overlay" broker is being published at
	// the ordinary address and the second leg is open with the flag reading
	// "enforce". Both are refusals rather than warnings: an operator who set
	// this flag asked for the property, and starting anyway would hand them the
	// word without the thing.
	//
	// With no broker configured there is no connect URL and nothing to close:
	// enforce then refuses every privileged session by itself.
	hasBroker := strings.TrimSpace(c.GuacamoleURL+c.GuacamoleZitiURL+c.GuacamolePublicURL) != ""
	if hasBroker && strings.EqualFold(strings.TrimSpace(c.PAMRequireZTNA), "enforce") {
		zitiPublic := strings.TrimSpace(c.GuacamoleZitiPublicURL)
		switch {
		case zitiPublic == "":
			criticalIssues = append(criticalIssues,
				"pam_require_ztna is \"enforce\" but guacamole_ziti_public_url is empty; the overlay broker has no browser-facing address of its own, so the connect URL cannot be overlay-only")
		case strings.EqualFold(zitiPublic, strings.TrimSpace(c.GuacamolePublicURL)):
			criticalIssues = append(criticalIssues,
				"pam_require_ztna is \"enforce\" but guacamole_ziti_public_url equals guacamole_public_url; the overlay broker is published at the same address as the direct one, so a connect URL reaches it without the client")
		}
	}

	// A temporary access link is a URL mailed to somebody outside the network,
	// and access_proxy_domain is the only thing that decides where it points.
	// The setting defaults to "localhost", so an install that never set it
	// issues https://localhost/temp-access/<token> — an address that resolves,
	// loads, and reaches the VENDOR'S OWN machine. The link looks issued and is
	// sent before anyone discovers it goes nowhere. The old fallback for an
	// empty value, browzer.localtest.me, was the same defect wearing a domain
	// name: *.localtest.me resolves to 127.0.0.1 by design.
	//
	// Refused in production only. In development the loopback value is the
	// correct one — the person redeeming the link is at the same machine — and
	// the issuing handler still refuses an empty domain everywhere, because that
	// produces no address at all.
	if host := loopbackVendorHost(c.AccessProxyDomain); host != "" {
		criticalIssues = append(criticalIssues, fmt.Sprintf(
			"access_proxy_domain is %q, which resolves to the loopback interface; a temporary "+
				"access link built from it points at the recipient's own machine rather than "+
				"this deployment. Set it to the externally reachable name of the access proxy.",
			host))
	}

	// Critical: the authorization controls must enforce, or the install is
	// inside a declared, bounded observe window. A production install that
	// only reported what it would have refused was, until this check, the
	// default outcome of forgetting a flag.
	criticalIssues = append(criticalIssues, c.enforcementIssues(time.Now())...)

	// Critical: background work must read across tenants as the bypass role,
	// not by setting a GUC on the application role (issue #964).
	if strings.TrimSpace(c.DatabaseBypassURL) == "" {
		criticalIssues = append(criticalIssues,
			"database_bypass_url must be set in production: without a BYPASSRLS role, background work lifts the tenant boundary with a session setting the application role can also set (docs/runbooks/enforce-rollout.md)")
	}

	if len(criticalIssues) > 0 {
		return fmt.Errorf("production security validation failed:\n  - %s",
			strings.Join(criticalIssues, "\n  - "))
	}

	return nil
}

// loopbackVendorHost returns the offending host when a domain intended for an
// outside party would resolve to the machine that opens it, and "" when it is
// usable.
//
// Deliberately narrow. It names values that CANNOT work for an outside party —
// the config default, the loopback literals, and the two wildcard DNS services
// whose whole purpose is resolving to 127.0.0.1 — and says nothing about
// private or split-horizon names, which are a legitimate deployment choice this
// process has no way to evaluate.
func loopbackVendorHost(domain string) string {
	host := strings.TrimSpace(domain)
	if host == "" {
		// Empty is refused at issuance instead: it yields no address at all,
		// and a deployment that never issues vendor links is entitled to leave
		// the setting unset.
		return ""
	}
	// Strip a port and any IPv6 brackets so "localhost:8443" and "[::1]" are
	// judged on their host.
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")

	bare := strings.ToLower(strings.TrimSuffix(host, "."))
	if bare == "localhost" || strings.HasSuffix(bare, ".localhost") ||
		strings.HasSuffix(bare, ".localtest.me") || bare == "localtest.me" ||
		strings.HasSuffix(bare, ".nip.io") {
		return host
	}
	if addr, err := netip.ParseAddr(bare); err == nil {
		if addr.Unmap().IsLoopback() || addr.IsUnspecified() {
			return host
		}
	}
	return ""
}

// ReportModeGates lists the authorization controls that are configured but not
// enforcing, with the value each currently has.
//
// It exists because ValidateProduction checked secrets, TLS, CORS, CSRF and
// default passwords thoroughly and not one enforcement flag — an install could
// pass the production gate with assignment enforcement off, ABAC off, OPA off,
// the PAM session risk gate off and the device posture gate off, which is to
// say with every authorization control in the product observing rather than
// deciding. These are NOT errors: shipping in report mode first is the
// designed rollout, and failing startup for it would punish the safe path.
//
// NOTE, corrected in v1.34.0: this comment used to say "the first-run gate and
// the ops cockpit surface it". They do not, and never have -- this function had
// no caller anywhere outside its own test, so the list an operator is supposed
// to read reached no operator. That is the same defect one layer up from the
// gates it describes: a report nothing displays. Its own test could not notice,
// because a test that calls the function IS a caller, and the list therefore
// looked read.
//
// The reader is now ValidateProductionConfig (internal/common/config/
// security_check.go), which every cmd/*/main.go calls at startup: one line per
// open control plus a summary carrying the count, in every environment, before
// the production branch can abort. report_mode_reader_test.go tests the READER
// rather than the list -- it goes through ValidateProductionConfig, so deleting
// the call reddens it. Nothing renders this in the console; the startup log is
// the whole of the claim.
func (c *Config) ReportModeGates() []string {
	var open []string
	if !c.AccessAssignmentEnforce {
		open = append(open, "ACCESS_ASSIGNMENT_ENFORCE=false — application assignment is a catalogue, not a grant (a published application admits only the people assigned to it whatever this says)")
	}
	if !strings.EqualFold(strings.TrimSpace(c.ABACEnforce), "enforce") {
		open = append(open, "ABAC_ENFORCE="+valueOrOff(c.ABACEnforce)+" — attribute policies do not refuse anything")
	}
	if !strings.EqualFold(strings.TrimSpace(c.AccessRequestBarrier), "enforce") {
		open = append(open, "ACCESS_REQUEST_BARRIER=observe — another application's request with a person's session is recorded, not refused")
	}
	if c.EAMEnabled && !c.EAMRequireStrongFactors {
		open = append(open, "EAM_REQUIRE_STRONG_FACTORS=false — Entra is told a second factor was possession or inherence when it may have been an emailed or texted code")
	}
	if !strings.EqualFold(strings.TrimSpace(c.StepUpGate), "enforce") {
		open = append(open, "STEPUP_GATE="+valueOrOff(c.StepUpGate)+" — a PAM launch or an admin write never asks for a fresh second factor")
	}
	if !strings.EqualFold(strings.TrimSpace(c.BotGate), "enforce") {
		open = append(open, "BOT_GATE="+valueOrOff(c.BotGate)+" — a credential spray spread across many addresses is never asked to prove a human")
	}
	if c.AgentEnrollmentQuotaPerHour <= 0 {
		open = append(open, "AGENT_ENROLLMENT_QUOTA_PER_HOUR=0 — a tenant may mint device-enrolment tokens without limit")
	}
	if !c.EnableOPAAuthz {
		open = append(open, "ENABLE_OPA_AUTHZ=false — OPA is not in the request path")
	} else if !c.OPADecides() {
		open = append(open, "OPA_AUTHZ_MODE=observe — what the OPA policy would refuse is logged, not refused")
	}
	if !strings.EqualFold(strings.TrimSpace(c.PAMSessionRiskGate), "enforce") {
		open = append(open, "PAM_SESSION_RISK_GATE="+valueOrOff(c.PAMSessionRiskGate)+" — risky privileged sessions are scored but never terminated")
	}
	if !strings.EqualFold(strings.TrimSpace(c.PostureDeviceTrustGate), "enforce") {
		open = append(open, "POSTURE_DEVICE_TRUST_GATE="+valueOrOff(c.PostureDeviceTrustGate)+" — device posture never changes overlay reach")
	}
	if !strings.EqualFold(strings.TrimSpace(c.SSODeviceGate), "enforce") {
		open = append(open, "SSO_DEVICE_GATE="+valueOrOff(c.SSODeviceGate)+" — single sign-on to an application that requires a trusted device never checks for a live agent")
	}
	if !strings.EqualFold(strings.TrimSpace(c.PAMDeviceGate), "enforce") {
		open = append(open, "PAM_DEVICE_GATE="+valueOrOff(c.PAMDeviceGate)+" — a privileged session starts whether or not the person has a live agent")
	}
	if c.AgentLiveness() == 0 {
		open = append(open, "AGENT_LIVENESS_TIMEOUT=0 — a device that stops reporting stays trusted on its last report")
	}
	if !strings.EqualFold(strings.TrimSpace(c.PAMRequireZTNA), "enforce") {
		open = append(open, "PAM_REQUIRE_ZTNA="+valueOrOff(c.PAMRequireZTNA)+" — a privileged session may still dial its target directly, off the overlay")
	}
	if !c.AccessAPIRequireAuth {
		open = append(open, "ACCESS_API_REQUIRE_AUTH=false — the access API accepts anonymous callers under APP_ENV=development")
	}
	if !c.AdminAPIRequireAuth {
		open = append(open, "ADMIN_API_REQUIRE_AUTH=false — the admin API accepts anonymous callers under APP_ENV=development")
	}
	return open
}

func valueOrOff(v string) string {
	if strings.TrimSpace(v) == "" {
		return "off"
	}
	return v
}

// DebugOTPsEnabled returns true only if explicitly enabled via config.
// This replaces the unsafe IsDevelopment() check for OTP exposure.
func (c *Config) DebugOTPsEnabled() bool {
	return c.DebugOTPInResponse
}

// assistConnectModes are the values ASSIST_CONNECT accepts.
var assistConnectModes = map[string]bool{"off": true, "observe": true, "on": true}

func normalizedAssistConnect(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "" {
		return "observe"
	}
	return v
}

// AssistConnectMode is ASSIST_CONNECT as off, observe or on. With no config
// (a test service) it is observe, the default.
func (c *Config) AssistConnectMode() string {
	if c == nil {
		return "observe"
	}
	if m := normalizedAssistConnect(c.AssistConnect); assistConnectModes[m] {
		return m
	}
	return "off" // unreachable after validate; never show cards on a value nobody chose
}

// PlatformEndpoints is the stores and controllers the platform keeps for
// itself, as URLs. No address an organization configures may reach them
// (netutil.RegisterPlatformEndpoints).
func (c *Config) PlatformEndpoints() []string {
	return []string{
		c.DatabaseURL, c.RedisURL, c.RedisRateLimitURL, c.RedisRevocationURL, c.ElasticsearchURL,
		c.NATSURL, c.OPAURL, c.APISIXAdminURL, c.BaoAddr,
	}
}
