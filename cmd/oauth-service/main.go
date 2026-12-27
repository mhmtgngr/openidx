// Package main is the entry point for the OAuth/OIDC Service
// OAuth Service provides OAuth 2.0 and OpenID Connect capabilities
package main

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"go.opentelemetry.io/contrib/instrumentation/github.com/gin-gonic/gin/otelgin"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/api"
	"github.com/openidx/openidx/internal/apikeys"
	"github.com/openidx/openidx/internal/audit"
	"github.com/openidx/openidx/internal/auth"
	"github.com/openidx/openidx/internal/common/config"
	"github.com/openidx/openidx/internal/common/database"
	"github.com/openidx/openidx/internal/common/logger"
	"github.com/openidx/openidx/internal/common/middleware"
	"github.com/openidx/openidx/internal/common/netutil"
	"github.com/openidx/openidx/internal/common/secretcrypt"
	"github.com/openidx/openidx/internal/common/tlsutil"
	"github.com/openidx/openidx/internal/common/tracing"
	"github.com/openidx/openidx/internal/directory"
	"github.com/openidx/openidx/internal/email"
	newhealth "github.com/openidx/openidx/internal/health"
	"github.com/openidx/openidx/internal/identity"
	"github.com/openidx/openidx/internal/metrics"
	"github.com/openidx/openidx/internal/oauth"
	"github.com/openidx/openidx/internal/organization"
	"github.com/openidx/openidx/internal/risk"
	"github.com/openidx/openidx/internal/server"
	"github.com/openidx/openidx/internal/webhooks"
)

var (
	Version    = "dev"
	BuildTime  = "unknown"
	CommitHash = "unknown"
)

func main() {
	// Initialize logger
	log := logger.New()
	defer log.Sync()

	log.Info("Starting OAuth/OIDC Service",
		zap.String("version", Version),
		zap.String("build_time", BuildTime),
		zap.String("commit", CommitHash),
	)

	// Load configuration
	cfg, err := config.Load("oauth-service")
	if err != nil {
		log.Fatal("Failed to load configuration", zap.Error(err))
	}

	netutil.RegisterPlatformEndpoints(cfg.PlatformEndpoints()...)

	// The configured level reaches the logger built above, which had to be
	// constructed before the config existed. Without this, `log_level:` in a
	// configuration file is read into a field nothing consults.
	if err := logger.SetLevel(cfg.LogLevel); err != nil {
		log.Fatal("Invalid log level", zap.Error(err))
	}

	// Validate production security settings (blocking)
	if err := config.ValidateProductionConfig(cfg, log); err != nil {
		log.Fatal("Production security validation failed", zap.Error(err))
	}

	// Dark-platform: refuse to start on a public bind when a DARK_MODE tier is on
	// (a "dark" service must be reachable only over the OpenZiti overlay).
	if err := cfg.ValidateDarkModeBind(); err != nil {
		log.Fatal("Dark-mode bind validation failed", zap.Error(err))
	}

	cfg.LogSecurityWarnings(log)

	// Initialize tracing
	tracingCfg := tracing.ConfigFromEnv("oauth-service", cfg.Environment)
	shutdownTracer, err := tracing.Init(context.Background(), tracingCfg, log)
	if err != nil {
		log.Warn("Failed to initialize tracing", zap.Error(err))
	} else {
		defer shutdownTracer(context.Background())
	}

	// Initialize database connection
	// Tenant scope transport (global-scale plan task 2.1): RLS_MODE=local makes
	// the scope transaction-local (SET LOCAL) so a transaction pooler can
	// multiplex safely; the default "session" is today's checkout stamping.
	database.SetRLSMode(database.ParseRLSMode(cfg.RLSMode))

	db, err := database.NewPostgres(cfg.DatabaseURL, database.PostgresTLSConfig{
		SSLMode:     cfg.DatabaseSSLMode,
		SSLRootCert: cfg.DatabaseSSLRootCert,
		SSLCert:     cfg.DatabaseSSLCert,
		SSLKey:      cfg.DatabaseSSLKey,
	})
	if err != nil {
		log.Fatal("Failed to connect to database", zap.Error(err))
	}
	if cfg.IsProduction() {
		if err := db.RefuseExemptRole(context.Background()); err != nil {
			log.Fatal("Tenant isolation is off for this database role", zap.Error(err))
		}
	}
	defer db.Close()

	// Same gate as the identity-service: this binary serves the login flow,
	// so it too refuses production traffic while the seeded default admin
	// password still authenticates.
	if cfg.IsProduction() {
		if err := identity.EnsureDefaultAdminRotated(context.Background(), db, log); err != nil {
			log.Fatal("Default-credential validation failed", zap.Error(err))
		}
	}

	// Initialize Redis connection
	// Export DB pool saturation gauges (openidx_db_connections{state=...}).
	metrics.NewTracedPool(db.Pool.Raw(), "oauth-service").StartPoolStatsCollector(context.Background())

	redis, err := database.NewRedisFromConfig(database.RedisConfig{
		URL:                cfg.RedisURL,
		SentinelEnabled:    cfg.RedisSentinelEnabled,
		SentinelMasterName: cfg.RedisSentinelMasterName,
		SentinelAddresses:  cfg.GetRedisSentinelAddresses(),
		SentinelPassword:   cfg.RedisSentinelPassword,
		Password:           cfg.GetRedisPassword(),
		TLSEnabled:         cfg.RedisTLSEnabled,
		TLSCACert:          cfg.RedisTLSCACert,
		TLSCert:            cfg.RedisTLSCert,
		TLSKey:             cfg.RedisTLSKey,
		TLSSkipVerify:      cfg.RedisTLSSkipVerify,
		RateLimitURL:       cfg.RedisRateLimitURL,
		RevocationURL:      cfg.RedisRevocationURL,
	})
	if err != nil {
		log.Fatal("Failed to connect to Redis", zap.Error(err))
	}
	defer redis.Close()

	// Set Gin mode
	if cfg.Environment == "production" {
		gin.SetMode(gin.ReleaseMode)
	}

	// Initialize router
	router := gin.New()
	// Restrict which proxy hops gin trusts when resolving the client IP from
	// X-Forwarded-For. Default trusts all proxies, making c.ClientIP() spoofable
	// (bypasses device-trust known-IP auto-approve, geo-block, spoofs audit IPs).
	middleware.ConfigureTrustedProxies(router, log)
	middleware.UseRecovery(router)
	// Both knobs are refused at startup rather than defaulted: a duration that
	// does not parse, or a cost mode spelled "enfroce", must not look like a
	// working configuration.
	admissionQueueTimeout, admissionRetryAfter, admissionErr := middleware.ParseAdmissionDurations(
		cfg.AdmissionQueueTimeout, cfg.AdmissionRetryAfter)
	if admissionErr != nil {
		log.Fatal("Invalid admission control configuration", zap.Error(admissionErr))
	}
	costMode, costModeErr := middleware.ParseCostMode(cfg.RateLimitCostMode)
	if costModeErr != nil {
		log.Fatal("Invalid RATELIMIT_COST_MODE", zap.Error(costModeErr))
	}

	// Admission control (task 3.5): a bound on how many requests this process
	// carries AT ONCE, which is a different question from how fast they arrive.
	// Mounted this early on purpose -- a request refused here costs one channel
	// send, and everything below it (tracing, access logging, the limiter's
	// Redis round trip) is work a process that is already full cannot afford.
	// The plane name matches the database plane this service connects as
	// (values.yaml database.planeRoles.assignments), so the two halves of the
	// same design read the same in metrics. Off until an operator sizes
	// ADMISSION_MAX_INFLIGHT against the pool behind this service.
	router.Use(middleware.Admission(middleware.AdmissionConfig{
		Plane:        "issue",
		MaxInflight:  cfg.AdmissionMaxInflight,
		QueueTimeout: admissionQueueTimeout,
		RetryAfter:   admissionRetryAfter,
	}))
	// Body cap (token, login and SAML POST bindings are all well under 1 MiB); oversize is 413 before any handler runs (task 0.3).
	router.Use(middleware.MaxBodySize(1 << 20))
	router.Use(otelgin.Middleware("oauth-service"))
	router.Use(middleware.SecurityHeadersForEnv(cfg.IsProduction()))
	router.Use(logger.GinMiddleware(log))
	if cfg.EnableRateLimit {
		router.Use(middleware.DistributedRateLimit(redis.RateLimitDB(), middleware.RateLimitConfig{
			Requests:     cfg.RateLimitRequests,
			Window:       time.Duration(cfg.RateLimitWindow) * time.Second,
			AuthRequests: cfg.RateLimitAuthRequests,
			AuthWindow:   time.Duration(cfg.RateLimitAuthWindow) * time.Second,
			PerUser:      cfg.RateLimitPerUser,
			// Ride out a Redis restart/failover on a bounded local counter
			// before failing closed (task 0.7).
			LocalFallbackMax: time.Duration(cfg.RateLimitLocalFallbackMax) * time.Second,
			ReplicaCountHint: cfg.RateLimitReplicaHint,
			// Everybody's sign-in to a published application ends in a code
			// exchange made by access-service, from its one address.
			TrustedCaller: oauth.IsProxyCodeExchange(cfg.InternalServiceToken),
		}, log))
	}

	// CORS (global-scale plan task 0.6). This used to write
	// Access-Control-Allow-Origin: * on every response, which contradicted the
	// production gate that refuses a wildcard CORS_ALLOWED_ORIGINS: the gate
	// held for seven services and this one wrote the wildcard by hand. The
	// protocol endpoints (token, introspect, revoke, userinfo, discovery, JWKS,
	// device flow, DCR) keep "*" by design — a public client on a relying
	// party's origin must reach them and "*" can never carry cookies. The
	// session-carrying UI paths (login, MFA, consent, step-up) follow the
	// configured origin list like every other service.
	router.Use(middleware.OAuthCORSWithConsole(oauth.ConsoleOrigin(cfg.OAuthLoginURL), cfg.OAuthProtocolCORSWildcard, cfg.GetCORSOrigins()...))
	router.Use(middleware.PrometheusMetrics("oauth-service"))
	router.Use(api.StandardVersionMiddleware())

	// Resolve the tenant for every request and attach it to the request
	// context (v1.7.0 #2). Mounted globally, this runs BEFORE route-level
	// auth, so it resolves from the gateway-set X-Org-Slug header or the
	// default-org fallback and nothing else: the JWT-claim path and the
	// platform-admin X-Org-ID path both read roles/claims out of the gin
	// context, which auth has not filled in yet.
	//
	// The predicate and the audit hook are still wired, deliberately. They
	// cost nothing while the ordering makes them unreachable, and if this
	// mount ever moves behind auth they are what keeps a cross-org access
	// from happening without the mandatory audit row. Logger reports the
	// mismatch if a caller actually sends X-Org-ID here, so it stops being
	// an invisible no-op — it was one for a full release.
	//
	// cmd/admin-api mounts the same middleware on its authenticated
	// /api/v1 group; that is where the platform-admin path is live, and
	// test/integration/cross_org_test.go asserts both sides.
	//
	// DefaultOrgFallback keeps single-tenant installs on the default
	// org — the final v1.7.0 PR flips it off.
	orgLookup := organization.NewOrgLookup(organization.NewService(db, redis, cfg, log))
	// A verified signature does not say whether the token was revoked since.
	router.Use(middleware.RevocationRecord(redis.RevocationDB(), log))

	router.Use(middleware.TenantResolver(orgLookup, middleware.TenantResolverConfig{
		DefaultOrgFallback:     cfg.DefaultOrgFallback,
		DefaultOrgID:           cfg.DefaultOrgID,
		PlatformAdminPredicate: auth.SuperAdminPredicate,
		OnPlatformCrossOrg:     audit.CrossOrgAuditor(db.Pool, log),
		Logger:                 log,
	}))

	// Per-tenant request-cost budget (task 3.5). Mounted AFTER the tenant
	// resolver, which is not a matter of taste: the budget is per tenant, and
	// before the resolver every request falls into the unattributed "_" bucket,
	// so one tenant's flood would shed every other tenant's expensive work --
	// the exact failure the budget exists to prevent. Off by default.
	router.Use(middleware.TenantCostLimit(redis.RateLimitDB(), middleware.CostConfig{
		Mode:   costMode,
		Budget: cfg.RateLimitCostBudget,
		Window: time.Duration(cfg.RateLimitCostWindow) * time.Second,
	}, log))

	// Metrics endpoint
	router.GET("/metrics", metrics.Handler())

	// Initialize Identity service
	identityService := identity.NewService(db, redis, cfg, log)

	// Wire the email service so the OAuth flows that depend on it work:
	// magic-link login delivery and email OTP challenges both call through the
	// identity service. Emails are enqueued to a shared Redis queue; this
	// service also drains it so it can deliver its own mail without depending
	// on another service being up.
	emailService := email.NewService(cfg.SMTPHost, cfg.SMTPPort, cfg.SMTPUsername, cfg.SMTPPassword, cfg.SMTPFrom, redis, log)
	emailService.SetTemplateStore(db.Pool)
	identityService.SetEmailService(emailService)

	// One ENCRYPTION_KEY cipher for what this service keeps sealed at rest:
	// the directories' credentials, which the directory service opens to sign
	// in with, and the webhooks' signing secrets.
	secretCipher, err := secretcrypt.New(cfg.EncryptionKey)
	if err != nil {
		log.Warn("directory credentials and webhook signing secrets will NOT be encrypted at rest; set a 32-byte ENCRYPTION_KEY to enable", zap.Error(err))
		secretCipher = secretcrypt.NewNoop()
	}

	// Wire the directory service so LDAP / Active Directory users can log in
	// against their directory (bind check) at /oauth/login. Without this,
	// directory-sourced users fall through to a local bcrypt check against the
	// sync-time placeholder hash and can never authenticate ("invalid username
	// or password"). We construct the directory service for auth only and do NOT
	// call Start() — the sync scheduler is owned by identity-service; here we
	// just need the per-directory bind (AuthenticateUser), which opens the
	// stored bind password with the cipher.
	dirService := directory.NewService(db, log, secretCipher)
	identityService.SetDirectoryService(dirService)

	// Initialize risk service (conditional access)
	riskService := risk.NewService(db, redis, log)
	riskService.SetGeoIPService(cfg.GeoIPServiceURL)

	// Initialize webhook service
	webhookService := webhooks.NewService(db, redis, log, secretCipher)
	ctx, cancelWorkers := context.WithCancel(context.Background())
	go webhookService.ProcessDeliveries(ctx)
	go webhookService.ProcessRetries(ctx)
	go emailService.ProcessQueue(ctx)
	defer cancelWorkers()

	// Initialize OAuth service
	oauthService, err := oauth.NewService(db, redis, cfg, log, identityService)
	if err != nil {
		log.Fatal("Failed to initialize OAuth service", zap.Error(err))
	}
	oauthService.SetRiskService(riskService)
	oauthService.SetWebhookService(webhookService)

	// Start background session expiry worker
	oauthService.StartSessionWorker(ctx)
	oauthService.StartClientSecretUpkeep(ctx)

	// SSF/CAEP transmitter: drain the SET outbox and push signed security event
	// tokens to subscribed receivers. Idle until a stream is configured.
	//
	// This and the two drainers below stay PostgreSQL-backed and UNCONDITIONAL
	// (decided 2026-09-20). The plan's alternative -- these as consumers on the
	// NATS path -- would deliver nothing in the default install, where no
	// broker is configured. pg_backed_starters_test.go pins that no condition
	// gates them.
	oauthService.StartSSFPushWorker(ctx)
	// The seam from the severing paths in other binaries: rows they wrote to
	// ssf_pending_events become signed SETs here, where the key is. Same
	// shape as the push worker above; see internal/oauth/ssf_signal_drain.go.
	oauthService.StartSSFSignalDrainer(ctx)
	// The seam from the paths that END SESSIONS in other binaries: captures
	// they wrote to backchannel_logout_pending become logout tokens here,
	// where the key is. See internal/oauth/backchannel_logout_drain.go.
	oauthService.StartBackchannelLogoutDrainer(ctx)

	// The client-management API (/api/v1/oauth/clients) is ALWAYS authenticated
	// — it creates/modifies OAuth clients, so it must never be reachable
	// unauthenticated, including in development. authMW only authenticates;
	// RegisterRoutes puts the admin role, and on writes the STEPUP_GATE
	// freshness gate admin-api applies, behind it on that API, the SAML
	// service-provider API and SSF stream management. The interactive OIDC flow
	// endpoints (consent, step-up) are authenticated only outside development,
	// preserving the friction-free local login flow.
	// Accept both OAuth JWTs and minted API keys / service-account PATs on the
	// authenticated surfaces (client-management API, and the flow endpoints
	// outside development).
	apiKeyService := apikeys.NewService(db, redis, log)
	authMW := middleware.AuthWithAPIKey(cfg.OAuthJWKSURL, apiKeyService.MiddlewareValidator())
	var flowAuth []gin.HandlerFunc
	if cfg.Environment != "development" {
		flowAuth = append(flowAuth, authMW)
	}
	oauth.RegisterRoutes(router, oauthService, authMW, flowAuth...)

	// Initialize health service with database and Redis checks
	healthService := newhealth.NewHealthService(log)
	healthService.SetVersion(Version)
	healthService.RegisterCheck(newhealth.NewPostgresChecker(db))
	healthService.RegisterCheck(newhealth.NewReadReplicaChecker(db))
	healthService.RegisterCheck(newhealth.NewRedisChecker(redis))
	// An expiring TLS certificate is a scheduled outage; the health endpoint
	// says so weeks ahead when the service serves TLS from a file.
	newhealth.RegisterCertCheck(healthService, cfg.TLS.Enabled, cfg.TLS.CertFile)

	// Register standard health check endpoints (/health/live, /health/ready, /health)
	healthService.RegisterStandardRoutes(router, "")

	// Keep legacy /ready endpoint for backward compatibility
	router.GET("/ready", healthService.ReadyHandler())

	// Create HTTP server
	port := cfg.Port
	if port == 0 {
		port = 8006
	}

	// Hardened listener: ReadHeaderTimeout 5s, 16 KiB header cap and 100 HTTP/2
	// streams per connection come from server.NewHTTP and cannot be disabled
	// here (global-scale plan task 0.3).
	httpServer := server.NewHTTP(server.HTTPOptions{
		Addr:         fmt.Sprintf("%s:%d", cfg.BindAddr, port),
		Handler:      router,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  60 * time.Second,
	})

	// Build shutdownables list
	var shutdownables []server.Shutdownable
	shutdownables = append(shutdownables, server.CloseDB(db))
	shutdownables = append(shutdownables, server.CloseRedis(redis))
	if shutdownTracer != nil {
		shutdownables = append(shutdownables, server.CloseTracer(shutdownTracer))
	}

	// Create graceful manager
	graceful := server.New(server.Config{
		Server:          httpServer,
		Logger:          log,
		Shutdownables:   shutdownables,
		ShutdownTimeout: cfg.ShutdownTimeout(),
	})

	// Start server in goroutine
	go func() {
		log.Info("Starting OAuth service", zap.Int("port", port))
		if err := tlsutil.ListenAndServe(httpServer, cfg.TLS, log); err != nil && err != http.ErrServerClosed {
			log.Fatal("Failed to start server", zap.Error(err))
		}
	}()

	// Wait for shutdown signal
	graceful.Start()
}
