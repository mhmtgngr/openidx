// Package main is the entry point for the Zero Trust Access Proxy Service
// Access Service provides identity-aware reverse proxying with policy enforcement
package main

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	goredis "github.com/redis/go-redis/v9"
	"go.opentelemetry.io/contrib/instrumentation/github.com/gin-gonic/gin/otelgin"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/access"
	"github.com/openidx/openidx/internal/api"
	"github.com/openidx/openidx/internal/apikeys"
	"github.com/openidx/openidx/internal/audit"
	"github.com/openidx/openidx/internal/auth"
	"github.com/openidx/openidx/internal/common/cell"
	"github.com/openidx/openidx/internal/common/config"
	"github.com/openidx/openidx/internal/common/database"
	"github.com/openidx/openidx/internal/common/leader"
	"github.com/openidx/openidx/internal/common/logger"
	"github.com/openidx/openidx/internal/common/middleware"
	"github.com/openidx/openidx/internal/common/netutil"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/common/secretcrypt"
	"github.com/openidx/openidx/internal/common/tlsutil"
	"github.com/openidx/openidx/internal/common/tracing"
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

// dialGuacBrokerWithRetry authenticates to a Guacamole broker, retrying with a
// bounded linear backoff (2,4,6,8,10s ~= 30s max) so a broker that is still
// coming up — e.g. after a co-restart — doesn't leave the client permanently
// nil and every PAM launch through it 503ing until the next service restart.
// Returns nil only after exhausting retries; launches then fail until the
// broker recovers (unchanged from before, just after a real retry window).
func dialGuacBrokerWithRetry(broker string, log *zap.Logger, mk func() (*access.GuacamoleClient, error)) *access.GuacamoleClient {
	var gc *access.GuacamoleClient
	var err error
	for attempt := 1; attempt <= 5; attempt++ {
		if gc, err = mk(); err == nil {
			return gc
		}
		log.Warn("Guacamole broker not ready; retrying",
			zap.String("broker", broker), zap.Int("attempt", attempt), zap.Int("max", 5), zap.Error(err))
		time.Sleep(time.Duration(attempt) * 2 * time.Second)
	}
	log.Error("Guacamole broker init failed after retries -- launches via this broker unavailable until it recovers",
		zap.String("broker", broker), zap.Error(err))
	return nil
}

// maxAPIBodyBytes is the largest request the service's own routes take. The
// largest legitimate one is an agent's command result with its 8 MiB file.
const maxAPIBodyBytes = 16 << 20

func main() {
	// Initialize logger
	log := logger.New()
	defer log.Sync()

	log.Info("Starting Zero Trust Access Proxy Service",
		zap.String("version", Version),
		zap.String("build_time", BuildTime),
		zap.String("commit", CommitHash),
	)

	// Load configuration
	cfg, err := config.Load("access-service")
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

	// Dark-platform: if a DARK_MODE tier is enabled, refuse to start unless the
	// service binds loopback-only. A "dark" service that is actually reachable on
	// a public interface is a false posture, so fail closed rather than advertise
	// overlay-only reach we aren't enforcing.
	if err := cfg.ValidateDarkModeBind(); err != nil {
		log.Fatal("Dark-mode bind validation failed", zap.Error(err))
	}

	cfg.LogSecurityWarnings(log)

	// The audit service writes an event only for a service presenting the
	// internal token, so without one every event this service posts is refused.
	if cfg.AuditURL != "" && cfg.InternalServiceToken == "" {
		log.Warn("INTERNAL_SERVICE_TOKEN is not set: the audit service will refuse every audit event " +
			"this service posts (PAM reveals, proxy decisions). Set the same value on access-service and audit-service.")
	}

	// Initialize tracing
	tracingCfg := tracing.ConfigFromEnv("access-service", cfg.Environment)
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

	// Initialize Redis connection
	// Export DB pool saturation gauges (openidx_db_connections{state=...}).
	metrics.NewTracedPool(db.Pool.Raw(), "access-service").StartPoolStatsCollector(context.Background())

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
	admission := middleware.Admission(middleware.AdmissionConfig{
		Plane:        "admin",
		MaxInflight:  cfg.AdmissionMaxInflight,
		QueueTimeout: admissionQueueTimeout,
		RetryAfter:   admissionRetryAfter,
	})
	tracingMiddleware := otelgin.Middleware("access-service")
	accessLog := logger.GinMiddleware(log)
	router.Use(admission)
	router.Use(tracingMiddleware)
	router.Use(middleware.SecurityHeadersForEnv(cfg.IsProduction()))
	router.Use(middleware.MaxRouteBodySize(maxAPIBodyBytes, access.RecordingChunkRoute))
	router.Use(accessLog)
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
			// The sign-in endpoints have a limit of their own.
			SkipPrefixes: access.OwnLimitPrefixes(),
		}, log))
	}

	// CSRF protection for cookie-authenticated proxy sessions
	csrf := middleware.CSRFProtection(middleware.CSRFConfig{
		Enabled:       cfg.CSRFEnabled,
		TrustedDomain: cfg.CSRFTrustedDomain,
	}, log)
	router.Use(csrf)

	// CORS middleware
	router.Use(middleware.CORSAllowlist(cfg.ConsoleOrigins()))
	requestMetrics := middleware.PrometheusMetrics("access-service")
	router.Use(requestMetrics)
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
	tenantResolver := middleware.TenantResolver(orgLookup, middleware.TenantResolverConfig{
		DefaultOrgFallback:     cfg.DefaultOrgFallback,
		DefaultOrgID:           cfg.DefaultOrgID,
		PlatformAdminPredicate: auth.SuperAdminPredicate,
		OnPlatformCrossOrg:     audit.CrossOrgAuditor(db.Pool, log),
		Logger:                 log,
	})
	// A verified signature does not say whether the token was revoked since.
	router.Use(middleware.RevocationRecord(redis.RevocationDB(), log))
	router.Use(access.HostOrganization(tenantResolver))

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

	// Keep legacy /access/health and /access/ready endpoints for backward compatibility
	router.GET("/access/health", healthService.Handler())
	router.GET("/access/ready", healthService.ReadyHandler())

	// Initialize access proxy service
	accessService := access.NewService(db, redis, cfg, log)

	// Construct in-process vault (fail-closed): access-service issues its own
	// guacamole.credential_injected audit events so the vault Auditor is nil here.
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
	accessService.SetVaultService(vaultSvc)

	// The privileged-access events go to the tenant's webhook subscribers.
	// This service only publishes them; the webhook workers of the admin,
	// identity and OAuth services deliver them. The cipher is the one those
	// services seal subscription secrets with, though publishing never opens one.
	webhookCipher, err := secretcrypt.New(cfg.EncryptionKey)
	if err != nil {
		log.Warn("webhook signing secrets are not encrypted at rest; set a 32-byte ENCRYPTION_KEY", zap.Error(err))
		webhookCipher = secretcrypt.NewNoop()
	}
	accessService.SetWebhookPublisher(webhooks.NewService(db, redis, log, webhookCipher))

	// Background context for long-running goroutines
	bgCtx, bgCancel := context.WithCancel(context.Background())
	defer bgCancel()

	// Initialize BrowZer Target Manager for dynamic bootstrapper config
	var browzerTargetManager *access.BrowZerTargetManager
	if cfg.BrowZerTargetsPath != "" {
		browzerTargetManager = access.NewBrowZerTargetManager(db, log, cfg.BrowZerTargetsPath)
		if cfg.BrowZerRouterConfigPath != "" {
			browzerTargetManager.SetRouterConfigPath(cfg.BrowZerRouterConfigPath)
		}
		if cfg.BrowZerCertsPath != "" {
			browzerTargetManager.SetCertsPath(cfg.BrowZerCertsPath)
		}
		browzerTargetManager.SetHopConfigPath(cfg.BrowZerHopConfigPath)
		browzerTargetManager.SetHopCert(cfg.BrowZerHopCertPath, cfg.BrowZerHopKeyPath)
		_, hopPort := access.ParseHopAddr(cfg.ZitiBrowZerHopAddr)
		browzerTargetManager.SetHopPort(hopPort)
		// Public per-app vhost generation (front nginx).
		browzerTargetManager.SetVHostConfigPath(cfg.BrowZerVHostConfigPath)
		browzerTargetManager.SetBootstrapperPass(cfg.BrowZerBootstrapperAddr)
		browzerTargetManager.SetVHostSSL(cfg.BrowZerVHostSSLCert, cfg.BrowZerVHostSSLKey)
		browzerTargetManager.SetOIDCCallbacks(access.SplitCSV(cfg.BrowZerOIDCCallbackPaths))
		// Load configured domain from DB
		if err := browzerTargetManager.LoadDomainFromDB(bgCtx); err != nil {
			log.Warn("Failed to load BrowZer domain config", zap.Error(err))
		}
		accessService.SetBrowZerTargetManager(browzerTargetManager)
		log.Info("BrowZer Target Manager initialized",
			zap.String("targets_path", cfg.BrowZerTargetsPath),
			zap.String("router_config_path", cfg.BrowZerRouterConfigPath),
			zap.String("certs_path", cfg.BrowZerCertsPath),
			zap.String("domain", browzerTargetManager.GetDomain()))
	}

	// APISIX edge (opt-in): push BrowZer public routes to APISIX's Admin API
	// instead of generating nginx vhosts. Independent of the Ziti reconciler.
	if cfg.APISIXEdgeEnabled && browzerTargetManager != nil {
		apisixClient := access.NewAPISIXClient(cfg.APISIXAdminURL, cfg.APISIXAdminKey)
		_, apisixHopPort := access.ParseHopAddr(cfg.ZitiBrowZerHopAddr)
		apisixRec := access.NewAPISIXReconciler(db, log, apisixClient, browzerTargetManager,
			access.APISIXRouteOpts(cfg.APISIXBootstrapperNode, apisixHopPort, access.SplitCSV(cfg.BrowZerOIDCCallbackPaths),
				cfg.APISIXForwardAuthURI).ServingApplicationHosts(cfg))
		browzerTargetManager.SetAPISIXReconciler(apisixRec)
		go func() {
			if err := apisixRec.Reconcile(bgCtx); err != nil {
				log.Warn("initial APISIX reconcile failed", zap.Error(err))
			} else {
				log.Info("APISIX edge routes reconciled")
			}
		}()
		log.Info("APISIX edge enabled (pushing BrowZer routes to Admin API)")
	}

	// Initialize APISIX SSL management
	if cfg.APISIXConfigPath != "" {
		accessService.SetAPISIXConfigPath(cfg.APISIXConfigPath)
		log.Info("APISIX SSL management initialized", zap.String("config_path", cfg.APISIXConfigPath))
	}

	// Initialize Feature Manager for unified service management
	featureManager := access.NewFeatureManager(db, log)
	if browzerTargetManager != nil {
		featureManager.SetBrowZerTargetManager(browzerTargetManager)
	}
	accessService.SetFeatureManager(featureManager)
	log.Info("Feature Manager initialized")

	// Guacamole feature passwords were stored in plaintext before they were
	// sealed. Seal the ones still waiting now, where the key is, rather than
	// at each feature's next enable.
	sealCtx, cancelSeal := context.WithTimeout(context.Background(), 30*time.Second)
	if n, err := featureManager.SealStoredSecrets(sealCtx); err != nil {
		log.Warn("could not seal the stored Guacamole feature passwords; each is sealed at its feature's next enable", zap.Error(err))
	} else if n > 0 {
		log.Info("sealed stored Guacamole feature passwords", zap.Int("count", n))
	}
	cancelSeal()

	// Initialize Unified Audit Service
	auditService := access.NewUnifiedAuditService(db, log)
	accessService.SetAuditService(auditService)
	log.Info("Unified Audit Service initialized")

	// Shared Ziti provider: the admin panel connects/reconnects/disconnects the
	// OpenZiti controller at runtime by swapping the manager held here. Wired to
	// all three services BEFORE routes are registered so the settings handlers
	// and every read site see the same provider.
	zitiProvider := access.NewZitiProvider()
	accessService.SetZitiProvider(zitiProvider)

	// Wire the Relations & Integrity Doctor engine. Must run after the
	// browzerTargetManager and zitiProvider setters above, since registerChecks
	// captures svc.db / svc.browzerTargetManager / svc.zitiProvider / svc.logger.
	// Checks are lazy (nothing is dialed at construction).
	accessService.SetHealthEngine(access.NewHealthEngine(accessService))

	// Initialize Apache Guacamole client if configured
	if cfg.GuacamoleURL != "" {
		log.Info("Initializing Apache Guacamole integration (direct PAM broker)...", zap.String("url", cfg.GuacamoleURL))
		gc := dialGuacBrokerWithRetry("direct", log, func() (*access.GuacamoleClient, error) {
			return access.NewGuacamoleClient(cfg, db, log)
		})
		if gc != nil {
			accessService.SetGuacamoleClient(gc)
			featureManager.SetGuacamoleClient(gc)
			auditService.SetGuacamoleClient(gc)
			log.Info("Apache Guacamole integration ready (direct PAM broker)")
		}
	}

	// Dedicated OpenZiti PAM broker — a second Guacamole whose guacd is colocated
	// with a ziti-tunnel, so entries with reach_mode='ziti' reach their target
	// over the overlay. Independent endpoint + admin credential from the direct
	// broker, so a connection is chosen per-entry (the Ziti enable/disable toggle)
	// and routed to the matching broker at connect time.
	if cfg.GuacamoleZitiURL != "" {
		log.Info("Initializing dedicated OpenZiti PAM broker...", zap.String("url", cfg.GuacamoleZitiURL))
		zgc := dialGuacBrokerWithRetry("ziti", log, func() (*access.GuacamoleClient, error) {
			return access.NewGuacamoleZitiClient(cfg, db, log)
		})
		if zgc != nil {
			accessService.SetGuacamoleZitiClient(zgc)
			log.Info("Dedicated OpenZiti PAM broker ready")
		}
	}

	// Per-user Guacamole identities: sweep stale per-connection grants + deprovision
	// accounts for disabled/removed users. Only started when the feature is enabled.
	if cfg.GuacamolePerUserIdentities {
		accessService.StartGuacGrantSweeper(context.Background())
		log.Info("Per-user Guacamole identities enabled; grant sweeper started")
	}

	// Start the EDR/MDM posture ingestion worker: polls configured EDR/MDM
	// sources (CrowdStrike/Intune/Jamf) and feeds device compliance into the
	// Ziti-bound posture pipeline. Idle until a source is configured.
	accessService.StartEDRIngestionWorker(context.Background())

	// Start the network revocation worker: severs live Ziti circuits for users
	// the governance service revoked (access-review/certification/JIT expiry).
	accessService.StartNetworkRevocationWorker(context.Background())

	// Start the JIT network grant worker: adds time-bound Ziti attributes when a
	// network_service access request is fulfilled (Wave B1).
	accessService.StartNetworkGrantWorker(context.Background())

	// Start continuous session verification if enabled
	if cfg.ContinuousVerifyEnabled {
		log.Info("Starting continuous session verifier", zap.Int("interval_seconds", cfg.ContinuousVerifyInterval))
		accessService.StartContinuousVerification(bgCtx, cfg.ContinuousVerifyInterval)
	}

	// Cross-pillar lifecycle enforcement: revoke live PAM access (vault
	// leases, JIT elevations, Guacamole sessions) of users disabled through
	// any path — the PAM counterpart of the Ziti deprovision sweep.
	accessService.StartLifecycleEnforcement(bgCtx, 30*time.Second)

	// Open connections on published applications close as soon as another
	// service or replica signals a cut, and this replica answers for them.
	accessService.StartLiveCutSubscriber(bgCtx)
	accessService.StartVendorWebJournalPurger(bgCtx)

	// The Ziti reconciler starts with the first connection to OpenZiti, at boot
	// below or later from the admin settings.
	if cfg.ZitiReconcilerEnabled {
		accessService.SetZitiReconcilerStarter(func() *access.ZitiReconciler {
			reconciler := access.NewZitiReconciler(db, log, zitiProvider, cfg.ZitiBrowZerHopAddr).
				SetPerOrgAttributes(cfg.ZitiPerOrgAttributes).
				SetAssignmentEnforce(cfg.AccessAssignmentEnforce)
			// Dark-platform: when a DARK_MODE tier is enabled, the reconciler
			// also models OpenIDX's OWN surfaces as tier'd overlay-only Ziti
			// services (host.v1 → loopback, tier dial policy). Inert otherwise.
			if cfg.DarkModeTier1 || cfg.DarkModeTier2 {
				reconciler.EnableDefaultDarkServices()
				log.Info("dark-platform: reconciler will model OpenIDX surfaces as tier'd dark services",
					zap.Bool("tier1", cfg.DarkModeTier1), zap.Bool("tier2", cfg.DarkModeTier2))
			}
			// Process-lifetime context, not a connection's: an admin-panel
			// reconnect Swaps the provider slot and cancels that one, which
			// used to kill the reconciler loop for good. The loop is cheap and
			// no-ops while no live manager is present, so it rides across swaps.
			reconciler.Start(orgctx.WithBypassRLS(context.Background()))
			// Network-resource objects that outlived their service (a pass
			// that failed between config and service create, a prune whose
			// config deletes failed) are invisible to the reconciler's own
			// service-driven prune. One replica per interval lists them by
			// object; observe (ZITI_ORPHAN_SWEEP default) only reports.
			var orphanLeader *goredis.Client
			if redis != nil {
				orphanLeader = redis.Client
			}
			reconciler.StartNetworkOrphanSweep(orgctx.WithBypassRLS(context.Background()),
				orphanLeader, access.NetworkOrphanSweepConfigFromEnv())
			log.Info("Ziti reconciler started (default; ZITI_RECONCILER=false for legacy imperative hosting)")
			return reconciler
		})
	}

	// Resolve the OpenZiti connection: persisted admin-panel settings win, else
	// env (cfg.Ziti*). Lets a box that booted disabled be connected later from
	// the panel with no restart, and vice-versa.
	bootCtx := orgctx.WithBypassRLS(context.Background())
	zCtrlURL, zUser, zPwd, zDir, zInsecure, zEnabled, zErr := access.ResolveBootZitiConn(
		bootCtx, db, cfg.EncryptionKey,
		cfg.ZitiCtrlURL, cfg.ZitiAdminUser, cfg.ZitiAdminPassword, cfg.ZitiIdentityDir,
		cfg.ZitiEnabled, cfg.ZitiInsecureSkipVerify)
	if zErr != nil {
		log.Error("Failed to resolve Ziti connection settings", zap.Error(zErr))
	}
	if zEnabled {
		log.Info("OpenZiti integration enabled, initializing ZitiManager...")
		zm, err := access.NewZitiManagerWithConn(cfg, zCtrlURL, zUser, zPwd, zDir, zInsecure, db, log)
		// In production, an enabled Ziti is a hard dependency: retry a bounded number of
		// times (the controller may still be coming up) and fail fast rather than
		// silently disabling it. In non-production keep the existing best-effort behavior
		// (single attempt, warn, continue) so a dev box without Ziti still boots.
		for attempt := 1; err != nil && cfg.IsProduction() && attempt < 5; attempt++ {
			log.Warn("ZitiManager init failed, retrying", zap.Int("attempt", attempt), zap.Int("max", 5), zap.Error(err))
			time.Sleep(3 * time.Second)
			zm, err = access.NewZitiManagerWithConn(cfg, zCtrlURL, zUser, zPwd, zDir, zInsecure, db, log)
		}
		if err != nil {
			if cfg.IsProduction() {
				log.Fatal("Ziti enabled but ZitiManager failed to initialize after retries", zap.Error(err))
			}
			log.Error("Failed to initialize ZitiManager -- Ziti features disabled", zap.Error(err))
		} else {
			// Start background monitors on a context owned by the provider slot
			// so a runtime reconnect can cancel them.
			// Bypass RLS: the Ziti/BrowZer startup + monitors host services and
			// read proxy_routes/ziti_services install-wide, with no request org.
			zitiCtx, zitiCancel := context.WithCancel(orgctx.WithBypassRLS(context.Background()))
			zitiProvider.Swap(zm, zitiCancel)
			// The health cycle's metric half is install-wide (routers online,
			// service and identity counts are fabric facts, not pod facts), so
			// it runs on one replica per tick; the health check and re-auth
			// stay per-process. nil here means one replica, which is correct.
			var healthLeader *goredis.Client
			if redis != nil {
				healthLeader = redis.Client
			}
			zm.StartHealthMonitor(zitiCtx, healthLeader)
			zm.StartCertificateMonitor(zitiCtx)
			zm.SetSyncRequestQueue(healthLeader)
			zm.StartUserSyncPoller(zitiCtx)
			zm.StartPostureResultExpiryChecker(zitiCtx)

			// BrowZer bootstrap + bootstrapper-target/router-config generation are
			// independent of WHO hosts the Ziti services (reconciler vs imperative),
			// so they run in BOTH modes. Only imperative hosting is reconciler-gated.
			if cfg.BrowZerEnabled {
				log.Info("Bootstrapping BrowZer configuration...")
				if err := zm.BootstrapBrowZer(zitiCtx, cfg.OAuthIssuer, cfg.OAuthJWKSURL, cfg.BrowZerClientID); err != nil {
					log.Error("BrowZer bootstrap failed -- BrowZer features disabled", zap.Error(err))
				} else {
					log.Info("BrowZer bootstrap complete")
				}
			}

			writeBrowZerConfigs := func() {
				if browzerTargetManager != nil {
					if err := browzerTargetManager.WriteBrowZerTargets(zitiCtx); err != nil {
						log.Warn("Failed to write initial BrowZer targets", zap.Error(err))
					} else {
						log.Info("Initial BrowZer targets file generated")
					}
					if err := browzerTargetManager.WriteBrowZerRouterConfig(zitiCtx); err != nil {
						log.Warn("Failed to write initial BrowZer router config", zap.Error(err))
					} else {
						log.Info("Initial BrowZer router config generated")
					}
					if err := browzerTargetManager.WriteBrowZerHopConfig(zitiCtx); err != nil {
						log.Warn("Failed to write initial BrowZer hop config", zap.Error(err))
					} else {
						log.Info("Initial BrowZer hop config generated")
					}
					if err := browzerTargetManager.WriteBrowZerVHostConfig(zitiCtx); err != nil {
						log.Warn("Failed to write initial BrowZer public vhost config", zap.Error(err))
					} else {
						log.Info("Initial BrowZer public vhost config generated")
					}
				}
			}

			if cfg.ZitiReconcilerEnabled {
				accessService.StartZitiReconciler()
				// The reconciler creates/hosts the per-app Ziti services; we still
				// (re)generate the bootstrapper targets so the browser dials them.
				go writeBrowZerConfigs()
			} else {
				// Imperative path: the access-proxy SDK hosts the services.
				zm.HostAllServices(zitiCtx)
				go func() {
					accessService.EnsureZitiServicesForRoutes(zitiCtx, zm)
					accessService.EnsureBrowZerRouterService(zitiCtx, zm)
					writeBrowZerConfigs()
				}()
			}

			log.Info("OpenZiti integration ready (health + certificate monitors started, services hosted)")
		}
	} else {
		log.Info("OpenZiti integration disabled (set ZITI_ENABLED=true to enable)")
	}

	// Start background audit event sync (every 5 minutes).
	//
	// LEADER-GATED, and it was not. This ran on a bare ticker in every replica
	// and the ingest inserts each remote session with a FRESH uuid as the
	// primary key, so the ON CONFLICT DO NOTHING on that key can never fire for
	// a logically duplicate event: two replicas polling the same window wrote
	// two audit rows for one recorded session. On a compliance product that is
	// not waste, it is a wrong answer -- an auditor counting privileged remote
	// sessions gets the replica count times the truth. The source is also an
	// external API polled on the customer's quota, and the sync advances a
	// single shared cursor (external_audit_sync_state.last_sync_at) that no
	// replica holds a lock on.
	//
	// access-service ships at two replicas and autoscales to eight.
	go func() {
		var syncLeader *goredis.Client
		if redis != nil {
			syncLeader = redis.Client
		}
		sync := func(ctx context.Context) {
			if err := auditService.SyncExternalAuditEvents(ctx); err != nil {
				log.Warn("External audit sync failed", zap.Error(err))
			}
		}
		// The original 30-second settle and the initial pass after it are both
		// kept: the external source is not reachable the instant this process
		// starts, and RunPeriodic's first tick is one full interval away -- so
		// without this the first sync would slip from 30 seconds to five and a
		// half minutes. The initial pass takes the tick lock too, or a rolling
		// restart would fire one sync per replica.
		time.Sleep(30 * time.Second)
		if leader.IsLeaderForTick(bgCtx, syncLeader, "access:external-audit-sync", 5*time.Minute) {
			sync(bgCtx)
		}
		leader.RunPeriodic(bgCtx, syncLeader, log, "access:external-audit-sync", 5*time.Minute, sync)
	}()
	log.Info("Background audit sync scheduled (every 5 minutes)")

	// Register routes with an auth middleware ALWAYS attached — never with a
	// bare (unauthenticated) group. Production hard-blocks and accepts both OAuth
	// JWTs and minted API keys / service-account PATs; development uses SoftAuth,
	// which still verifies and attaches a bearer identity (so user_id flows to the
	// handlers) but does not hard-block unauthenticated local calls. Registering
	// the group with no middleware in dev previously left the entire
	// /api/v1/access surface unauthenticated (see the PAM endpoint-control fix).
	if cfg.Environment != "development" {
		apiKeyService := apikeys.NewService(db, redis, log)
		access.RegisterRoutes(router, accessService, middleware.AuthWithAPIKey(cfg.OAuthJWKSURL, apiKeyService.MiddlewareValidator()), cell.Guard(cfg.CellID, log))
	} else if cfg.AccessAPIRequireAuth {
		// Dev mode but the box is reachable off-localhost: force the same
		// hard-blocking auth as production so the data API refuses anonymous
		// callers, while keeping the rest of dev-mode ergonomics. The Tier-0
		// enroll door / agent / APK / temp-access routes sit outside this group
		// and stay public.
		apiKeyService := apikeys.NewService(db, redis, log)
		log.Warn("ACCESS_API_REQUIRE_AUTH=true: forcing hard auth on /api/v1/access data API despite APP_ENV=development")
		access.RegisterRoutes(router, accessService, middleware.AuthWithAPIKey(cfg.OAuthJWKSURL, apiKeyService.MiddlewareValidator()), cell.Guard(cfg.CellID, log))
	} else {
		access.RegisterRoutes(router, accessService, middleware.SoftAuth(cfg.OAuthJWKSURL), cell.Guard(cfg.CellID, log))
	}
	// After the routes, which is where the platform's names are registered.
	go access.WarmPublishPlatform(bgCtx)

	// Create HTTP server
	port := cfg.Port
	if port == 0 {
		port = 8007
	}

	// An application's host is served by a chain of its own, which holds only
	// what ApplicationHandler lists and the route's controls: none of the service's
	// response headers, its rate limit or its OPTIONS answer (access/app_hosts.go).
	// No tenant resolver: the route names the organization there. No CSRF
	// middleware either: the proxy's request barrier is the one judge of a
	// request there, and admits the origins a route names (access/request_barrier.go).
	handler := accessService.ApplicationHandler(router, log, admission)

	// Hardened listener: ReadHeaderTimeout 5s and 100 HTTP/2 streams per
	// connection come from server.NewHTTP and cannot be disabled here (global-scale
	// plan task 0.3). The header limit is raised to 64 KiB for application hosts
	// by access.ApplyListenerLimits; the service's own paths keep 20 KiB.
	listener := server.HTTPOptions{
		Addr:         fmt.Sprintf("%s:%d", cfg.BindAddr, port),
		Handler:      handler,
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 60 * time.Second,
		IdleTimeout:  120 * time.Second,
	}
	access.ApplyListenerLimits(&listener)
	httpServer := server.NewHTTP(listener)

	// The SSH gate guacd relays through for entries with command rules. Off
	// unless PAM_SSH_GATE_LISTEN_ADDR is set; without it such a launch is
	// refused, so a failure to listen does not open an unchecked path.
	if err := accessService.StartSSHGate(); err != nil {
		log.Error("SSH gate did not start", zap.Error(err))
	}

	// Build shutdownables list
	var shutdownables []server.Shutdownable
	shutdownables = append(shutdownables, server.NewShutdownFunc("ssh-gate",
		func(context.Context) error { accessService.StopSSHGate(); return nil }))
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

	// PAM C2: leader-gated privileged-session risk scorer. No-op when the gate
	// is "off" (default); "observe" audits what would be suspended; "enforce"
	// terminates risky sessions. Started after the Guacamole clients are wired
	// so it can terminate live connections.
	access.NewPAMSessionRiskScorer(accessService, 60*time.Second, cfg.PAMSessionRiskGate, cfg.PAMSessionRiskThreshold, log).
		Start(orgctx.WithBypassRLS(context.Background()))

	// Start server in goroutine
	go func() {
		log.Info("Starting Access Proxy service", zap.Int("port", port))
		if err := tlsutil.ListenAndServe(httpServer, cfg.TLS, log); err != nil && err != http.ErrServerClosed {
			log.Fatal("Failed to start server", zap.Error(err))
		}
	}()

	// Wait for shutdown signal
	graceful.Start()
}
