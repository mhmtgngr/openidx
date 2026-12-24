// Package main is the entry point for the Governance Service
// Governance Service handles access reviews, certifications, and compliance
package main

import (
	"context"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"go.opentelemetry.io/contrib/instrumentation/github.com/gin-gonic/gin/otelgin"

	"github.com/openidx/openidx/internal/api"
	"github.com/openidx/openidx/internal/audit"
	"github.com/openidx/openidx/internal/auth"
	"github.com/openidx/openidx/internal/common/cell"
	"github.com/openidx/openidx/internal/common/config"
	"github.com/openidx/openidx/internal/common/database"
	"github.com/openidx/openidx/internal/common/health"
	"github.com/openidx/openidx/internal/common/logger"
	"github.com/openidx/openidx/internal/common/middleware"
	"github.com/openidx/openidx/internal/common/opa"
	"github.com/openidx/openidx/internal/common/secretcrypt"
	"github.com/openidx/openidx/internal/common/tlsutil"
	"github.com/openidx/openidx/internal/common/tracing"
	"github.com/openidx/openidx/internal/governance"
	newhealth "github.com/openidx/openidx/internal/health"
	"github.com/openidx/openidx/internal/metrics"
	"github.com/openidx/openidx/internal/organization"
	"github.com/openidx/openidx/internal/server"
	"github.com/openidx/openidx/internal/vault"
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

	log.Info("Starting Governance Service",
		zap.String("version", Version),
		zap.String("build_time", BuildTime),
		zap.String("commit", CommitHash),
	)

	// Load configuration
	cfg, err := config.Load("governance-service")
	if err != nil {
		log.Fatal("Failed to load configuration", zap.Error(err))
	}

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
	tracingCfg := tracing.ConfigFromEnv("governance-service", cfg.Environment)
	shutdownTracer, err := tracing.Init(context.Background(), tracingCfg, log)
	if err != nil {
		log.Warn("Failed to initialize tracing", zap.Error(err))
	}

	// When OPA authz is enabled, fail fast if the policy engine isn't reachable at
	// boot in production; warn and continue in dev so a slightly-late OPA doesn't
	// crash-loop the stack. Guard matches the actual OPA-usage condition below
	// (cfg.EnableOPAAuthz) so a deploy that doesn't use OPA never blocks on it.
	if cfg.EnableOPAAuthz && cfg.OPAURL != "" {
		opaCtx, opaCancel := context.WithTimeout(context.Background(), 60*time.Second)
		if err := health.WaitForDependency(opaCtx, log, "opa", 10, 3*time.Second, health.ProbeOPA(cfg.OPAURL, 2*time.Second)); err != nil {
			if cfg.IsProduction() {
				log.Fatal("OPA policy engine not reachable at startup", zap.Error(err))
			}
			log.Warn("OPA policy engine not reachable at startup; continuing (non-production)", zap.Error(err))
		}
		opaCancel()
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

	// Initialize Redis connection
	// Export DB pool saturation gauges (openidx_db_connections{state=...}).
	metrics.NewTracedPool(db.Pool.Raw(), "governance-service").StartPoolStatsCollector(context.Background())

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
		Plane:        "admin",
		MaxInflight:  cfg.AdmissionMaxInflight,
		QueueTimeout: admissionQueueTimeout,
		RetryAfter:   admissionRetryAfter,
	}))
	// Body cap (policy and review payloads are small JSON); oversize is 413 before any handler runs (task 0.3).
	router.Use(middleware.MaxBodySize(1 << 20))
	router.Use(otelgin.Middleware("governance-service"))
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
		}, log))
	}
	router.Use(metrics.Middleware("governance-service"))

	// Metrics endpoint
	router.GET("/metrics", metrics.Handler())

	// API versioning middleware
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
	router.Use(middleware.TenantResolver(orgLookup, middleware.TenantResolverConfig{
		DefaultOrgFallback:     cfg.DefaultOrgFallback,
		DefaultOrgID:           cfg.DefaultOrgID,
		PlatformAdminPredicate: auth.SuperAdminPredicate,
		OnPlatformCrossOrg:     audit.CrossOrgAuditor(db.Pool, log),
		Logger:                 log,
		// access-service's policy checks name the route's organization.
		InternalCall: func(c *gin.Context) bool {
			return governance.IsInternalEvaluate(c, cfg.InternalServiceToken)
		},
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

	// Initialize governance service
	governanceService := governance.NewService(db, redis, cfg, log)

	// Construct in-process vault (fail-closed): governance issues its own
	// jit_credential.* audit events so the vault Auditor is nil here.
	vaultRing, err := vault.KeyringFromConfig(vault.KeyConfig{
		KEK: cfg.VaultKEK, KEKs: cfg.VaultKEKs, ActiveKEKID: cfg.VaultActiveKEKID,
		EncryptionKey: cfg.EncryptionKey,
		Bao: vault.BaoConfig{Addr: cfg.BaoAddr, Token: cfg.BaoToken,
			SecretPath: cfg.BaoKEKPath, CACertFile: cfg.BaoCACert},
	})
	if err != nil {
		log.Fatal("vault keyring unavailable (fail-closed)", zap.Error(err))
	}
	vaultSvc, err := vault.NewService(db, vaultRing, nil,
		time.Duration(cfg.VaultRevealLeaseTTLSeconds)*time.Second, log)
	if err != nil {
		log.Fatal("vault service init failed", zap.Error(err))
	}
	governanceService.SetVaultService(vaultSvc)

	// The access-request events go to the tenant's webhook subscribers. This
	// service only publishes them; the webhook workers of the admin, identity
	// and OAuth services deliver them. The cipher is the one those services
	// seal subscription secrets with, though publishing never opens one.
	webhookCipher, err := secretcrypt.New(cfg.EncryptionKey)
	if err != nil {
		log.Warn("webhook signing secrets are not encrypted at rest; set a 32-byte ENCRYPTION_KEY", zap.Error(err))
		webhookCipher = secretcrypt.NewNoop()
	}
	governanceService.SetWebhookPublisher(webhooks.NewService(db, redis, log, webhookCipher))

	// Register routes (with optional OPA authorization)
	var opaMiddleware []gin.HandlerFunc
	if cfg.EnableOPAAuthz {
		opaClient := opa.NewClient(cfg.OPAURL, log)
		opaMiddleware = append(opaMiddleware, middleware.OPAAuthz(opaClient, log, cfg.IsDevelopment()))
	}
	// The cell guard runs after this service's own authentication, so the
	// cell it reads is one a signature covered.
	opaMiddleware = append(opaMiddleware, cell.Guard(cfg.CellID, log))
	governance.RegisterRoutes(router, governanceService, opaMiddleware...)

	// Start background workers
	bgCtx, bgCancel := context.WithCancel(context.Background())
	governanceService.StartJITExpirationChecker(bgCtx)
	go governanceService.StartCampaignScheduler(bgCtx)

	// Initialize health service with database and Redis checks
	healthService := newhealth.NewHealthService(log)
	healthService.SetVersion(Version)
	healthService.RegisterCheck(newhealth.NewPostgresChecker(db))
	healthService.RegisterCheck(newhealth.NewReadReplicaChecker(db))
	healthService.RegisterCheck(newhealth.NewRedisChecker(redis))
	// An expiring TLS certificate is a scheduled outage; the health endpoint
	// says so weeks ahead when the service serves TLS from a file.
	newhealth.RegisterCertCheck(healthService, cfg.TLS.Enabled, cfg.TLS.CertFile)

	// Register standard health check endpoints
	healthService.RegisterStandardRoutes(router, "")

	// Keep legacy /ready endpoint for backward compatibility
	router.GET("/ready", healthService.ReadyHandler())

	// Create HTTP server
	// Hardened listener: ReadHeaderTimeout 5s, 16 KiB header cap and 100 HTTP/2
	// streams per connection come from server.NewHTTP and cannot be disabled
	// here (global-scale plan task 0.3).
	httpServer := server.NewHTTP(server.HTTPOptions{
		Addr:         cfg.ListenAddr(),
		Handler:      router,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  60 * time.Second,
	})

	// Setup graceful shutdown manager
	shutdownables := []server.Shutdownable{
		server.CloseDB(db),
		server.CloseRedis(redis),
		server.CancelContext(bgCancel),
	}
	if shutdownTracer != nil {
		shutdownables = append(shutdownables, server.CloseTracer(shutdownTracer))
	}

	graceful := server.New(server.Config{
		Server:          httpServer,
		Logger:          log,
		Shutdownables:   shutdownables,
		ShutdownTimeout: cfg.ShutdownTimeout(),
	})

	// Start server in goroutine
	go func() {
		log.Info("Server listening", zap.Int("port", cfg.Port))
		if err := tlsutil.ListenAndServe(httpServer, cfg.TLS, log); err != nil && err != http.ErrServerClosed {
			log.Fatal("Failed to start server", zap.Error(err))
		}
	}()

	// Wait for shutdown signal
	graceful.Start()

	log.Info("Server exited")
}
