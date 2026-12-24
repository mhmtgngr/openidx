// Package main is the entry point for the Gateway Service
// Gateway Service provides unified API gateway functionality with JWT validation,
// rate limiting, request routing, and distributed tracing support.
package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"go.opentelemetry.io/contrib/instrumentation/github.com/gin-gonic/gin/otelgin"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/api"
	"github.com/openidx/openidx/internal/common/config"
	"github.com/openidx/openidx/internal/common/logger"
	commonmiddleware "github.com/openidx/openidx/internal/common/middleware"
	"github.com/openidx/openidx/internal/common/redisclient"
	"github.com/openidx/openidx/internal/common/tlsutil"
	"github.com/openidx/openidx/internal/common/tracing"
	"github.com/openidx/openidx/internal/gateway"
	gwmiddleware "github.com/openidx/openidx/internal/gateway/middleware"
	"github.com/openidx/openidx/internal/gateway/routes"
	"github.com/openidx/openidx/internal/metrics"
	"github.com/openidx/openidx/internal/server"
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

	log.Info("Starting Gateway Service",
		zap.String("version", Version),
		zap.String("build_time", BuildTime),
		zap.String("commit", CommitHash),
	)

	// Load configuration
	cfg, err := config.Load("gateway-service")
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

	cfg.LogSecurityWarnings(log)

	// Initialize tracing
	tracingCfg := tracing.ConfigFromEnv("gateway-service", cfg.Environment)
	shutdownTracer, err := tracing.Init(context.Background(), tracingCfg, log)
	if err != nil {
		log.Warn("Failed to initialize tracing", zap.Error(err))
	}

	// Initialize Redis connection for rate limiting
	redisClient, err := redisclient.NewFromConfig(redisclient.Config{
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
	commonmiddleware.ConfigureTrustedProxies(router, log)
	commonmiddleware.UseRecovery(router)
	// Refused at startup rather than defaulted: a duration that does not parse
	// must not look like a working configuration.
	admissionQueueTimeout, admissionRetryAfter, admissionErr := commonmiddleware.ParseAdmissionDurations(
		cfg.AdmissionQueueTimeout, cfg.AdmissionRetryAfter)
	if admissionErr != nil {
		log.Fatal("Invalid admission control configuration", zap.Error(admissionErr))
	}
	// No per-tenant cost budget here, and it is not an oversight: this service
	// never resolves a tenant. It derives an X-Org-Slug from the Host for the
	// backends to resolve (internal/gateway/middleware/tenant.go) and does no
	// lookup of its own, so there is no org id to key a budget by. Keying by
	// slug instead would open a second key space for the same tenant, and the
	// two budgets would each be wrong. Budgeting at the edge needs the
	// slug-to-org resolution the gateway deliberately does not do.

	// Admission control (task 3.5): a bound on how many requests this process
	// carries AT ONCE, which is a different question from how fast they arrive.
	// Mounted this early on purpose -- a request refused here costs one channel
	// send, and everything below it (tracing, access logging, the limiter's
	// Redis round trip) is work a process that is already full cannot afford.
	// The plane name matches the database plane this service connects as
	// (values.yaml database.planeRoles.assignments), so the two halves of the
	// same design read the same in metrics. Off until an operator sizes
	// ADMISSION_MAX_INFLIGHT against the pool behind this service.
	router.Use(commonmiddleware.Admission(commonmiddleware.AdmissionConfig{
		Plane:        "admin",
		MaxInflight:  cfg.AdmissionMaxInflight,
		QueueTimeout: admissionQueueTimeout,
		RetryAfter:   admissionRetryAfter,
	}))
	// Security response headers, on the service that faces the internet.
	//
	// The other seven service mains have mounted this since it existed; the
	// gateway did not, and nothing else in internal/gateway set a security
	// header, so the one host a browser actually talks to was the one sending
	// no HSTS, no nosniff and no frame-options. Every response the gateway
	// produces itself — /metrics, the combined OpenAPI spec, and each 404, 429
	// and 502 the proxy generates — went out bare.
	//
	// Proxied responses already carry the backend's headers, so this duplicates
	// them there. That is harmless and worth stating: the gateway forwards only
	// the six /api/v1 JSON groups, browsers enforce the intersection of repeated
	// CSP headers, and the policy is the same one from the same function. The
	// Guacamole path overrides do not apply here because those prefixes are not
	// proxied by this service.
	router.Use(commonmiddleware.SecurityHeadersForEnv(cfg.IsProduction()))
	router.Use(otelgin.Middleware("gateway-service"))
	router.Use(logger.GinMiddleware(log))
	router.Use(metrics.Middleware("gateway-service"))
	router.Use(api.StandardVersionMiddleware())

	// Rate limiting, on the service that faces the internet.
	//
	// gateway.Config has carried EnableRateLimit (defaulting true) and a
	// RateLimitConfig of 100/min with 20/min for auth paths since it was
	// written, read from ENABLE_RATE_LIMIT and rate_limit.* and passed in
	// below — and consumed by nothing. The only thing that would have read it
	// was internal/gateway/middleware.RateLimitMiddleware, a second limiter no
	// binary ever constructed. So the front door answered an unlimited number
	// of requests while its own configuration said otherwise.
	//
	// This is the limiter the other five services mount, and it fails CLOSED on
	// auth paths when Redis is unavailable, which is the property that matters
	// on the host taking the traffic.
	if cfg.EnableRateLimit {
		router.Use(commonmiddleware.DistributedRateLimit(redisClient.RateLimitDB(), commonmiddleware.RateLimitConfig{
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

	// Tenant header production (v1.7.0 #3): strip any client-supplied
	// X-Org-Slug and, when TENANT_BASE_DOMAIN is set, derive it from
	// the request's subdomain. Backends' TenantResolver consumes it as
	// their highest-priority tenant signal.
	router.Use(gwmiddleware.OrgSlugHeader(cfg.TenantBaseDomain))

	// Metrics endpoint
	router.GET("/metrics", metrics.Handler())

	// Create gateway config with wrapper types
	var shutdownTracerWrapper gateway.TracerShutdownFunc
	if shutdownTracer != nil {
		shutdownTracerWrapper = func(ctx interface{}) error {
			var stdctx context.Context
			if c, ok := ctx.(context.Context); ok {
				stdctx = c
			} else {
				stdctx = context.Background()
			}
			return shutdownTracer(stdctx)
		}
	}
	gatewayCfg := createGatewayConfig(cfg, redisClient.Client, log, shutdownTracerWrapper)

	// Initialize gateway service
	gatewayService, err := gateway.NewService(gatewayCfg)
	if err != nil {
		log.Fatal("Failed to initialize gateway service", zap.Error(err))
	}

	// Register gateway utility routes (health, etc)
	gatewayService.RegisterRoutes(router)

	// Create service URL provider
	provider := &serviceURLProvider{}

	// Register service routes through the routes package
	registerServiceRoutes(router, provider)

	// Health endpoints (/health, /ready) are registered by
	// gatewayService.RegisterRoutes above; the gateway's k8s liveness/readiness
	// probes and the compose healthcheck all hit /health. We deliberately do NOT
	// also register the standardized newhealth routes or the routes-package
	// health set here — registering /health (or /ready) twice on the same gin
	// engine panics ("handlers are already registered for path '/health'").

	// Create HTTP server
	// Hardened listener: ReadHeaderTimeout 5s, 16 KiB header cap and 100 HTTP/2
	// streams per connection come from server.NewHTTP and cannot be disabled
	// here (global-scale plan task 0.3).
	httpServer := server.NewHTTP(server.HTTPOptions{
		Addr:         cfg.ListenAddr(),
		Handler:      router,
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  120 * time.Second,
	})

	// Setup graceful shutdown
	shutdownables := []server.Shutdownable{
		server.CloseRedis(redisClient),
		gatewayService,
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
		log.Info("Gateway server listening", zap.Int("port", cfg.Port))
		if err := tlsutil.ListenAndServe(httpServer, cfg.TLS, log); err != nil && err != http.ErrServerClosed {
			log.Fatal("Failed to start server", zap.Error(err))
		}
	}()

	// Wait for shutdown signal
	graceful.Start()

	log.Info("Gateway server exited")
}

// createGatewayConfig creates a gateway config from common config
func createGatewayConfig(cfg *config.Config, redis *redis.Client, log *zap.Logger, shutdownTracer gateway.TracerShutdownFunc) gateway.Config {
	// Default service URLs
	services := map[string]string{
		"identity":   "http://localhost:8501",
		"oauth":      "http://localhost:8502",
		"governance": "http://localhost:8503",
		"audit":      "http://localhost:8504",
		"admin":      "http://localhost:8505",
		"risk":       "http://localhost:8506",
	}

	return gateway.Config{
		Services:        services,
		JWKSURL:         cfg.OAuthJWKSURL,
		EnableRateLimit: cfg.EnableRateLimit,
		RateLimitConfig: gateway.RateLimitConfig{
			RequestsPerMinute:     100,
			AuthRequestsPerMinute: 20,
			WindowSeconds:         60,
		},
		AllowedOrigins:  cfg.GetCORSOrigins(),
		RequestTimeout:  30 * time.Second,
		ShutdownTimeout: cfg.ShutdownTimeout(),
		Redis:           &redisClientWrapper{client: redis},
		Logger:          &zapLoggerWrapper{logger: log},
		TracerShutdown:  shutdownTracer,
	}
}

// redisClientWrapper wraps redis.Client to implement gateway.RedisClient
type redisClientWrapper struct {
	client *redis.Client
}

func (w *redisClientWrapper) Get(ctx interface{}, key string) *gateway.RedisStringCmd {
	// Convert context interface to context.Context
	var stdctx context.Context
	if ctx, ok := ctx.(context.Context); ok {
		stdctx = ctx
	} else {
		stdctx = context.Background()
	}

	val, err := w.client.Get(stdctx, key).Result()
	return &gateway.RedisStringCmd{Val: val, Err: err}
}

func (w *redisClientWrapper) Set(ctx interface{}, key string, value interface{}, expiration time.Duration) *gateway.RedisStatusCmd {
	var stdctx context.Context
	if ctx, ok := ctx.(context.Context); ok {
		stdctx = ctx
	} else {
		stdctx = context.Background()
	}

	err := w.client.Set(stdctx, key, value, expiration).Err()
	return &gateway.RedisStatusCmd{Val: "OK", Err: err}
}

func (w *redisClientWrapper) Incr(ctx interface{}, key string) *gateway.RedisIntCmd {
	var stdctx context.Context
	if ctx, ok := ctx.(context.Context); ok {
		stdctx = ctx
	} else {
		stdctx = context.Background()
	}

	val, err := w.client.Incr(stdctx, key).Result()
	return &gateway.RedisIntCmd{Val: val, Err: err}
}

func (w *redisClientWrapper) Expire(ctx interface{}, key string, expiration time.Duration) *gateway.RedisBoolCmd {
	var stdctx context.Context
	if ctx, ok := ctx.(context.Context); ok {
		stdctx = ctx
	} else {
		stdctx = context.Background()
	}

	val, err := w.client.Expire(stdctx, key, expiration).Result()
	return &gateway.RedisBoolCmd{Val: val, Err: err}
}

func (w *redisClientWrapper) Pipeline() gateway.RedisPipeline {
	// Return a wrapper for the pipeline
	return nil
}

func (w *redisClientWrapper) Close() error {
	return w.client.Close()
}

// zapLoggerWrapper wraps zap.Logger to implement gateway.Logger
type zapLoggerWrapper struct {
	logger *zap.Logger
}

func (w *zapLoggerWrapper) Debug(msg string, fields ...interface{}) {
	zapFields := make([]zap.Field, 0, len(fields))
	for _, f := range fields {
		if zf, ok := f.(zap.Field); ok {
			zapFields = append(zapFields, zf)
		}
	}
	w.logger.Debug(msg, zapFields...)
}

func (w *zapLoggerWrapper) Info(msg string, fields ...interface{}) {
	zapFields := make([]zap.Field, 0, len(fields))
	for _, f := range fields {
		if zf, ok := f.(zap.Field); ok {
			zapFields = append(zapFields, zf)
		}
	}
	w.logger.Info(msg, zapFields...)
}

func (w *zapLoggerWrapper) Warn(msg string, fields ...interface{}) {
	zapFields := make([]zap.Field, 0, len(fields))
	for _, f := range fields {
		if zf, ok := f.(zap.Field); ok {
			zapFields = append(zapFields, zf)
		}
	}
	w.logger.Warn(msg, zapFields...)
}

func (w *zapLoggerWrapper) Error(msg string, fields ...interface{}) {
	zapFields := make([]zap.Field, 0, len(fields))
	for _, f := range fields {
		if zf, ok := f.(zap.Field); ok {
			zapFields = append(zapFields, zf)
		}
	}
	w.logger.Error(msg, zapFields...)
}

func (w *zapLoggerWrapper) Fatal(msg string, fields ...interface{}) {
	zapFields := make([]zap.Field, 0, len(fields))
	for _, f := range fields {
		if zf, ok := f.(zap.Field); ok {
			zapFields = append(zapFields, zf)
		}
	}
	w.logger.Fatal(msg, zapFields...)
}

func (w *zapLoggerWrapper) Sync() error {
	return w.logger.Sync()
}

// serviceURLProvider implements routes.ServiceURLProvider
type serviceURLProvider struct{}

func (p *serviceURLProvider) GetServiceURL(serviceName string) (string, error) {
	// Default URLs match the services' actual listen ports (see docker-compose).
	// Override any of them with <SERVICE>_SERVICE_URL, e.g. IDENTITY_SERVICE_URL.
	urls := map[string]string{
		"identity":   "http://localhost:8001",
		"oauth":      "http://localhost:8006",
		"governance": "http://localhost:8002",
		"audit":      "http://localhost:8004",
		"admin":      "http://localhost:8005",
		"risk":       "http://localhost:8005",
	}

	def, ok := urls[serviceName]
	if !ok {
		return "", fmt.Errorf("unknown service: %s", serviceName)
	}
	if v := os.Getenv(strings.ToUpper(serviceName) + "_SERVICE_URL"); v != "" {
		return v, nil
	}
	return def, nil
}

// registerServiceRoutes registers all service routes
func registerServiceRoutes(router *gin.Engine, provider *serviceURLProvider) {
	// Create route groups for each service
	identityGroup := router.Group("/api/v1/identity")
	oauthGroup := router.Group("/api/v1/oauth")
	governanceGroup := router.Group("/api/v1/governance")
	auditGroup := router.Group("/api/v1/audit")
	adminGroup := router.Group("/api/v1/admin")
	riskGroup := router.Group("/api/v1/risk")

	// Register routes for each service
	routes.RegisterIdentityRoutes(identityGroup, provider)
	routes.RegisterOAuthRoutes(oauthGroup, provider)
	routes.RegisterGovernanceRoutes(governanceGroup, provider)
	routes.RegisterAuditRoutes(auditGroup, provider)
	routes.RegisterAdminRoutes(adminGroup, provider)
	routes.RegisterRiskRoutes(riskGroup, provider)

	// Docs routes only. Health endpoints come from gatewayService.RegisterRoutes
	// (see main) — registering them here too would panic on duplicate paths.
	routes.RegisterDocsRoutes(router, provider)
}
