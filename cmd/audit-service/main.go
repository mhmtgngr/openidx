// Package main is the entry point for the Audit Service
// Audit Service handles logging, compliance reporting, and SIEM integration
package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	goredis "github.com/redis/go-redis/v9"
	"go.opentelemetry.io/contrib/instrumentation/github.com/gin-gonic/gin/otelgin"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/api"
	"github.com/openidx/openidx/internal/audit"
	"github.com/openidx/openidx/internal/auth"
	"github.com/openidx/openidx/internal/common/cell"
	"github.com/openidx/openidx/internal/common/config"
	"github.com/openidx/openidx/internal/common/database"
	"github.com/openidx/openidx/internal/common/logger"
	"github.com/openidx/openidx/internal/common/middleware"
	"github.com/openidx/openidx/internal/common/tlsutil"
	"github.com/openidx/openidx/internal/common/tracing"
	newhealth "github.com/openidx/openidx/internal/health"
	"github.com/openidx/openidx/internal/metrics"
	"github.com/openidx/openidx/internal/organization"
	"github.com/openidx/openidx/internal/server"
)

var (
	Version    = "dev"
	BuildTime  = "unknown"
	CommitHash = "unknown"
)

func main() {
	log := logger.New()
	defer log.Sync()

	log.Info("Starting Audit Service",
		zap.String("version", Version),
		zap.String("build_time", BuildTime),
		zap.String("commit", CommitHash),
	)

	cfg, err := config.Load("audit-service")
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
	tracingCfg := tracing.ConfigFromEnv("audit-service", cfg.Environment)
	shutdownTracer, err := tracing.Init(context.Background(), tracingCfg, log)
	if err != nil {
		log.Warn("Failed to initialize tracing", zap.Error(err))
	} else {
		defer shutdownTracer(context.Background())
	}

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

	// Initialize Redis connection (used for distributed rate limiting)
	// Export DB pool saturation gauges (openidx_db_connections{state=...}).
	metrics.NewTracedPool(db.Pool.Raw(), "audit-service").StartPoolStatsCollector(context.Background())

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
		log.Warn("Failed to connect to Redis, rate limiting will fail open", zap.Error(err))
	} else {
		defer redis.Close()
	}

	// Initialize Elasticsearch client (best-effort — audit works without ES)
	var es *database.ElasticsearchClient
	if cfg.ElasticsearchURL != "" {
		es, err = database.NewElasticsearchFromConfig(database.ElasticsearchConfig{
			URL:      cfg.ElasticsearchURL,
			Username: cfg.ElasticsearchUsername,
			Password: cfg.ElasticsearchPassword,
			TLS:      cfg.ElasticsearchTLS,
			CACert:   cfg.ElasticsearchCACert,
		})
		if err != nil {
			log.Warn("Elasticsearch unavailable, full-text search disabled", zap.Error(err))
		}
	}

	if cfg.Environment == "production" {
		gin.SetMode(gin.ReleaseMode)
	}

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
		Plane:        "event",
		MaxInflight:  cfg.AdmissionMaxInflight,
		QueueTimeout: admissionQueueTimeout,
		RetryAfter:   admissionRetryAfter,
	}))
	// Body cap (audit reads are query-driven; no legitimate large body); oversize is 413 before any handler runs (task 0.3).
	router.Use(middleware.MaxBodySize(1 << 20))
	router.Use(otelgin.Middleware("audit-service"))
	router.Use(middleware.SecurityHeadersForEnv(cfg.IsProduction()))
	router.Use(logger.GinMiddleware(log))
	if cfg.EnableRateLimit {
		var redisClient *goredis.Client
		if redis != nil {
			redisClient = redis.RateLimitDB()
		}
		router.Use(middleware.DistributedRateLimit(redisClient, middleware.RateLimitConfig{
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
	router.Use(middleware.PrometheusMetrics("audit-service"))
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
	router.Use(middleware.RefuseRevokedTokens(redis.RevocationDB(), log))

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
	var costRedis *goredis.Client
	if redis != nil {
		costRedis = redis.RateLimitDB()
	}
	router.Use(middleware.TenantCostLimit(costRedis, middleware.CostConfig{
		Mode:   costMode,
		Budget: cfg.RateLimitCostBudget,
		Window: time.Duration(cfg.RateLimitCostWindow) * time.Second,
	}, log))

	// Metrics endpoint
	router.GET("/metrics", metrics.Handler())

	auditService := audit.NewService(db, es, cfg, log)
	if es != nil {
		if err := auditService.InitElasticsearch(); err != nil {
			log.Warn("Failed to initialize ES index, search may not work", zap.Error(err))
		}
		// Backfill any audit event the fire-and-forget ES write missed.
		//
		// This stays the PostgreSQL-backed path (decided 2026-09-20). The
		// plan's alternative -- the indexer on the outbox/NATS path and this
		// reconciler retired -- would stop the backfill in the default
		// install, where Elasticsearch is on and no broker is configured.
		// Only `es != nil` may gate it; pg_backed_starters_test.go pins that.
		var reconcilerLeader *goredis.Client
		if redis != nil {
			reconcilerLeader = redis.Client
		}
		auditService.StartESReconciler(context.Background(), reconcilerLeader)
	}

	// The audit hash chain: seal each org's events into a tamper-evident
	// sequence so GET /api/v1/audit/chain/verify can answer whether the trail
	// has been altered. Warns and does nothing without AUDIT_CHAIN_SECRET;
	// ValidateProduction refuses a production start without it, because the
	// product's documentation states this control exists.
	auditService.StartChainSealer(context.Background())

	// SIEM forwarder: stream the unified audit trail to an external SIEM
	// (syslog/CEF/Splunk HEC). No-op unless AUDIT_SIEM_ENABLED=true.
	auditService.StartSIEMForwarder(context.Background())

	// Start the usage metering aggregator: rolls up Ziti fabric events into daily
	// per-org/service/identity counters (Wave A4, the MSP billing substrate).
	auditService.StartUsageMetering(context.Background())

	// Initialize EventStreamer with WebSocket origin validation
	streamConfig := audit.StreamConfigFromAppConfig(cfg)
	eventStreamer := audit.NewEventStreamerWithConfig(log, auditService, streamConfig)
	// Enable JWT auth on the stream (WebSocket ticket + REST middleware).
	eventStreamer.SetJWKSURL(cfg.OAuthJWKSURL)
	if redis != nil {
		eventStreamer.SetTicketStore(redis.Client)
	}

	// The audit trail is sensitive security data: every READ/report/export/stream
	// route must be authenticated. The server-to-server ingestion endpoint
	// (POST /events) carries no user token and takes the internal service token
	// instead -- see RegisterRoutes. Historically NONE of the audit routes had
	// auth, so the whole trail was readable/streamable unauthenticated; the
	// ingestion endpoint stayed open to anyone who could reach it for longer.
	if cfg.InternalServiceToken == "" {
		log.Warn("INTERNAL_SERVICE_TOKEN is not set: POST /api/v1/audit/events refuses every event, " +
			"so access-service's audit events (PAM reveals, proxy decisions) will not reach the trail. " +
			"Set the same value on audit-service and access-service.")
	}
	var auditAuth []gin.HandlerFunc
	if cfg.OAuthJWKSURL != "" {
		auditAuth = append(auditAuth, middleware.Auth(cfg.OAuthJWKSURL))
	} else if cfg.IsProduction() {
		log.Error("OAUTH_JWKS_URL is not set — the audit trail read/export/stream routes would be UNAUTHENTICATED in production. Refusing to serve them open; set OAUTH_JWKS_URL.")
		os.Exit(1)
	} else {
		log.Warn("OAUTH_JWKS_URL not set — audit read/export/stream routes are UNAUTHENTICATED (dev only). Set OAUTH_JWKS_URL to enable auth.")
	}

	// Register standard audit routes
	// The cell guard runs after this service's own authentication, so the
	// cell it reads is one a signature covered.
	auditAuth = append(auditAuth, cell.Guard(cfg.CellID, log))
	audit.RegisterRoutes(router, auditService, auditAuth...)
	audit.RegisterReportRoutes(router.Group("/api/v1/audit"), auditService, auditAuth...)

	// Register WebSocket streaming routes with origin validation
	eventStreamer.RegisterRoutes(router.Group("/api/v1/audit"))

	// Log the WebSocket origin configuration
	log.Info("Audit WebSocket streamer initialized",
		zap.Int("allowed_origins_count", len(streamConfig.AllowedOrigins)),
		zap.Bool("security_logging_enabled", streamConfig.EnableSecurityLogging),
		zap.Int("max_message_size", streamConfig.MaxMessageSize))

	// Initialize health service with database check
	healthService := newhealth.NewHealthService(log)
	healthService.SetVersion(Version)
	healthService.RegisterCheck(newhealth.NewPostgresChecker(db))
	healthService.RegisterCheck(newhealth.NewReadReplicaChecker(db))
	healthService.RegisterCheck(newhealth.NewRedisChecker(redis))

	// Add Elasticsearch check if configured (optional dependency)
	if es != nil {
		healthService.RegisterCheck(&elasticsearchChecker{client: es})
		// An expiring TLS certificate is a scheduled outage; the health endpoint
		// says so weeks ahead when the service serves TLS from a file.
		newhealth.RegisterCertCheck(healthService, cfg.TLS.Enabled, cfg.TLS.CertFile)
	}

	// Register standard health check endpoints (/health/live, /health/ready, /health)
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

	// Build shutdownables list
	var shutdownables []server.Shutdownable

	// The edge listener: the same routes, without event ingestion. An edge
	// that cannot refuse POST /api/v1/audit/events while passing the GET --
	// a Kubernetes Ingress cannot match on method -- routes the audit prefix
	// here instead (the Helm chart does). Every other edge refuses the POST
	// itself and routes to the main listener.
	var edgeServer *http.Server
	if addr := strings.TrimSpace(cfg.AuditEdgeAddr); addr != "" {
		edgeServer = server.NewHTTP(server.HTTPOptions{
			Addr:         addr,
			Handler:      router,
			ReadTimeout:  15 * time.Second,
			WriteTimeout: 15 * time.Second,
			IdleTimeout:  60 * time.Second,
		})
		edgeServer.ConnContext = audit.MarkEdgeListener
		shutdownables = append(shutdownables, server.NewShutdownFunc("edge listener", edgeServer.Shutdown))
	}
	shutdownables = append(shutdownables, server.CloseDB(db))
	if redis != nil {
		shutdownables = append(shutdownables, server.CloseRedis(redis))
	}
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
		log.Info("Server listening", zap.Int("port", cfg.Port))
		if err := tlsutil.ListenAndServe(httpServer, cfg.TLS, log); err != nil && err != http.ErrServerClosed {
			log.Fatal("Failed to start server", zap.Error(err))
		}
	}()
	if edgeServer != nil {
		go func() {
			log.Info("Edge listener serving every route but event ingestion", zap.String("addr", edgeServer.Addr))
			if err := tlsutil.ListenAndServe(edgeServer, cfg.TLS, log); err != nil && err != http.ErrServerClosed {
				log.Fatal("Failed to start the edge listener", zap.Error(err))
			}
		}()
	}

	// Wait for shutdown signal
	graceful.Start()
}

// elasticsearchChecker implements health.HealthChecker for Elasticsearch
type elasticsearchChecker struct {
	client *database.ElasticsearchClient
}

func (e *elasticsearchChecker) Name() string {
	return "elasticsearch"
}

func (e *elasticsearchChecker) IsCritical() bool {
	return false // Elasticsearch is optional for audit service
}

func (e *elasticsearchChecker) Check(ctx context.Context) newhealth.ComponentStatus {
	start := time.Now()

	err := e.client.Ping()
	latency := time.Since(start)

	if err != nil {
		return newhealth.ComponentStatus{
			Status:    "down",
			LatencyMS: float64(latency.Milliseconds()),
			Details:   fmt.Sprintf("ping failed: %v", err),
			CheckedAt: time.Now().UTC().Format(time.RFC3339),
		}
	}

	status := "up"
	details := ""
	if latency > 500*time.Millisecond {
		status = "degraded"
		details = fmt.Sprintf("high latency: %s", latency.String())
	}

	return newhealth.ComponentStatus{
		Status:    status,
		LatencyMS: float64(latency.Milliseconds()),
		Details:   details,
		CheckedAt: time.Now().UTC().Format(time.RFC3339),
	}
}
