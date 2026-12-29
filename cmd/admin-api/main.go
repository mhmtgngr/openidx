// Package main is the entry point for the Admin API
// Admin API provides the REST API for the Admin Console
package main

import (
	"context"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/prometheus/client_golang/prometheus"
	"go.opentelemetry.io/contrib/instrumentation/github.com/gin-gonic/gin/otelgin"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/access"
	"github.com/openidx/openidx/internal/admin"
	adminhandlers "github.com/openidx/openidx/internal/admin/handlers"
	"github.com/openidx/openidx/internal/api"
	"github.com/openidx/openidx/internal/apikeys"
	"github.com/openidx/openidx/internal/audit"
	"github.com/openidx/openidx/internal/auth"
	"github.com/openidx/openidx/internal/common/cell"
	"github.com/openidx/openidx/internal/common/config"
	"github.com/openidx/openidx/internal/common/database"
	"github.com/openidx/openidx/internal/common/logger"
	"github.com/openidx/openidx/internal/common/middleware"
	"github.com/openidx/openidx/internal/common/netutil"
	"github.com/openidx/openidx/internal/common/opa"
	"github.com/openidx/openidx/internal/common/secretcrypt"
	"github.com/openidx/openidx/internal/common/tlsutil"
	"github.com/openidx/openidx/internal/common/tracing"
	"github.com/openidx/openidx/internal/credentials"
	"github.com/openidx/openidx/internal/directory"
	"github.com/openidx/openidx/internal/email"
	newhealth "github.com/openidx/openidx/internal/health"
	"github.com/openidx/openidx/internal/metrics"
	"github.com/openidx/openidx/internal/notifications"
	"github.com/openidx/openidx/internal/organization"
	"github.com/openidx/openidx/internal/revocation"
	"github.com/openidx/openidx/internal/risk"
	"github.com/openidx/openidx/internal/server"
	"github.com/openidx/openidx/internal/vault"
	"github.com/openidx/openidx/internal/webhooks"
)

var (
	Version    = "dev"
	BuildTime  = "unknown"
	CommitHash = "unknown"
)

// @title OpenIDX Admin API
// @version 1.0
// @description Admin API for OpenIDX Identity Platform

// @contact.name API Support
// @contact.url https://github.com/mhmtgngr/openidx/blob/main/SUPPORT.md

// @license.name Apache 2.0
// @license.url http://www.apache.org/licenses/LICENSE-2.0.html

// @host localhost:8005
// @BasePath /api/v1

// @securityDefinitions.apikey BearerAuth
// @in header
// @name Authorization
func main() {
	log := logger.New()
	defer log.Sync()

	log.Info("Starting Admin API",
		zap.String("version", Version),
		zap.String("build_time", BuildTime),
		zap.String("commit", CommitHash),
	)

	cfg, err := config.Load("admin-api")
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
	tracingCfg := tracing.ConfigFromEnv("admin-api", cfg.Environment)
	shutdownTracer, err := tracing.Init(context.Background(), tracingCfg, log)
	if err != nil {
		log.Warn("Failed to initialize tracing", zap.Error(err))
	} else {
		defer shutdownTracer(context.Background())
	}

	opa.RequireAtStart(cfg, log)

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

	// Export DB pool saturation gauges (openidx_db_connections{state=...}).
	metrics.NewTracedPool(db.Pool.Raw(), "admin-api").StartPoolStatsCollector(context.Background())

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
		Plane:        "admin",
		MaxInflight:  cfg.AdmissionMaxInflight,
		QueueTimeout: admissionQueueTimeout,
		RetryAfter:   admissionRetryAfter,
	}))
	// Body cap (settings and branding writes carry inline images); oversize is 413 before any handler runs (task 0.3).
	router.Use(middleware.MaxBodySize(5 << 20))
	router.Use(otelgin.Middleware("admin-api"))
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
	// CORS allowlist: the configured production origin(s) from
	// CORS_ALLOWED_ORIGINS plus the local dev origins. The middleware 403s any
	// browser request whose Origin isn't listed, and browsers always send Origin
	// on state-changing methods (POST/PUT/DELETE) — so omitting the production
	// origin silently blocked every admin write (create service account, etc.)
	// with an empty-body 403 while same-origin GETs (no Origin header) still
	// passed. Merge config + dev defaults, de-duplicated. A wildcard config short
	// -circuits to "*" (the middleware only treats a lone "*" as allow-all).
	configuredOrigins := cfg.GetCORSOrigins()
	var corsOrigins []string
	isWildcard := false
	for _, o := range configuredOrigins {
		if strings.TrimSpace(o) == "*" {
			isWildcard = true
			break
		}
	}
	if isWildcard {
		corsOrigins = []string{"*"}
	} else {
		merged := append([]string{
			"http://localhost:3000", "http://localhost:5173",
		}, configuredOrigins...)
		seenOrigin := make(map[string]bool, len(merged))
		for _, o := range merged {
			o = strings.TrimSpace(o)
			if o == "" || seenOrigin[o] {
				continue
			}
			seenOrigin[o] = true
			corsOrigins = append(corsOrigins, o)
		}
	}
	router.Use(middleware.CORS(corsOrigins...))
	router.Use(middleware.RequestID())
	router.Use(middleware.PrometheusMetrics("admin-api"))
	router.Use(api.StandardVersionMiddleware())

	// Metrics endpoint
	router.GET("/metrics", metrics.Handler())
	// The Compose install mounts its backup-scheduler's directory here, read-only.
	if dir := os.Getenv("BACKUP_WATCH_DIR"); dir != "" {
		prometheus.MustRegister(metrics.NewBackupFreshnessGauge(dir, time.Now()))
	}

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

	// Initialize directory service
	// One ENCRYPTION_KEY cipher for what this service keeps sealed at rest:
	// the directories' credentials, which the directory service opens to sign
	// in with, and the webhooks' signing secrets.
	secretCipher, err := secretcrypt.New(cfg.EncryptionKey)
	if err != nil {
		log.Warn("directory credentials and webhook signing secrets will NOT be encrypted at rest; set a 32-byte ENCRYPTION_KEY to enable", zap.Error(err))
		secretCipher = secretcrypt.NewNoop()
	}
	dirService := directory.NewService(db, log, secretCipher)
	// Seal what earlier releases stored in plaintext. Here, not in a
	// migration: the migration runner has no key. Each value that is left
	// keeps working and is sealed when its directory is next saved.
	sealCtx, cancelSeal := context.WithTimeout(context.Background(), 30*time.Second)
	if n, err := dirService.SealStoredSecrets(sealCtx); err != nil {
		log.Warn("could not seal the directories' stored credentials; each is sealed when its directory is next saved", zap.Error(err))
	} else if n > 0 {
		log.Info("sealed directory credentials stored in plaintext", zap.Int("directories", n))
	}
	cancelSeal()
	if redis != nil {
		dirService.SetRedis(redis.Client) // leader-gate the sync tick across replicas
		// And cut the tokens of anyone a sync deprovisions. The sync engine
		// holds a database handle and a logger; the marker belongs in the
		// REVOCATION Redis, which is why the callback is built here, where the
		// three roles are already distinguished, rather than by handing the
		// engine a client and hoping it picks the right one.
		dirService.SetRevoker(revocation.Revoker(redis.RevocationDB(), log))
	}
	if err := dirService.Start(context.Background()); err != nil {
		log.Error("Directory service failed to start", zap.Error(err))
	}
	defer dirService.Stop()

	// Initialize risk service (conditional access)
	riskService := risk.NewService(db, redis, log)
	riskService.SetGeoIPService(cfg.GeoIPServiceURL)

	// Initialize email service
	emailService := email.NewService(cfg.SMTPHost, cfg.SMTPPort, cfg.SMTPUsername, cfg.SMTPPassword, cfg.SMTPFrom, redis, log)
	emailService.SetTemplateStore(db.Pool)

	// Initialize API key service
	apiKeyService := apikeys.NewService(db, redis, log)

	// Initialize webhook service
	webhookService := webhooks.NewService(db, redis, log, secretCipher)

	// Start background workers
	ctx, cancelWorkers := context.WithCancel(context.Background())
	go emailService.ProcessQueue(ctx)
	go webhookService.ProcessDeliveries(ctx)
	go webhookService.ProcessRetries(ctx)
	defer cancelWorkers()

	// Initialize admin service
	adminService := admin.NewService(db, redis, cfg, log)
	adminService.SetDirectoryService(&directorySyncAdapter{dirService: dirService})
	adminService.SetRiskService(&riskServiceAdapter{riskService: riskService})
	adminService.SetAPIKeyService(&apiKeyAdapter{svc: apiKeyService})
	adminService.SetWebhookService(&webhookAdapter{svc: webhookService})
	adminService.SetSecurityService(&securityAdapter{riskService: riskService})

	// Start the background DSAR processor. Auto-executes pending `export`
	// requests on a 5-minute tick (delete/restrict stay manual). Shares
	// the same cancellable workers context so it stops cleanly on shutdown.
	adminService.StartDSARProcessor(ctx, 5*time.Minute)

	// Initialize organization service
	orgService := organization.NewService(db, redis, cfg, log)

	// Initialize notification service
	notifService := notifications.NewService(db, log)
	notifService.SetNtfy(notifications.NtfyConfig{
		BaseURL: cfg.NtfyBaseURL, Token: cfg.NtfyToken, TopicSecret: cfg.NtfyTopicSecret,
	})

	// API v1 routes
	v1 := router.Group("/api/v1")
	// A verified signature does not say whether the token was revoked since.
	v1.Use(middleware.RevocationRecord(redis.RevocationDB(), log))
	if cfg.Environment != "development" {
		// Accept both OAuth JWTs and minted API keys / service-account PATs.
		v1.Use(middleware.AuthWithAPIKey(cfg.OAuthJWKSURL, apiKeyService.MiddlewareValidator()))
	} else if cfg.AdminAPIRequireAuth {
		// Dev mode but the box is reachable off-localhost: force the same
		// hard-blocking auth as production so the admin surface (service accounts,
		// directories, etc.) refuses anonymous callers instead of serving them via
		// the default-org fallback.
		log.Warn("ADMIN_API_REQUIRE_AUTH=true: forcing hard auth on /api/v1 admin surface despite APP_ENV=development")
		v1.Use(middleware.AuthWithAPIKey(cfg.OAuthJWKSURL, apiKeyService.MiddlewareValidator()))
	} else {
		// In dev mode, use soft auth to identify caller without blocking
		v1.Use(middleware.SoftAuth(cfg.OAuthJWKSURL))
	}

	// After authentication, whichever branch above supplied it: the cell claim
	// is only worth reading once a signature has covered it.
	v1.Use(cell.Guard(cfg.CellID, log))

	// Resolve permissions from roles (cached in Redis)
	v1.Use(middleware.PermissionResolver(db.Pool, redis.Client))

	// Resolve the tenant for every request and attach it to the request
	// context (v1.7.0 #2). Group-level and after Auth, so unlike the
	// other services the JWT org_id claim path is live here, not just
	// X-Org-Slug — and so is the platform-admin X-Org-ID path, which
	// makes this the only service where a platform admin (super_admin held
	// in the default organization, middleware.IsPlatformAdmin) can cross a
	// tenant boundary and where CrossOrgAuditor's mandatory row is written.
	// test/integration/cross_org_test.go asserts that, and asserts a
	// plain admin cannot. Keep this mount behind auth.
	// DefaultOrgFallback keeps single-tenant installs on the default
	// org — the final v1.7.0 PR flips it off.
	v1.Use(middleware.TenantResolver(organization.NewOrgLookup(orgService), middleware.TenantResolverConfig{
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
	// On the v1 group, not the engine: gin copies an engine's middleware into a
	// group when the group is CREATED, so a router.Use() here -- after v1
	// exists -- would never run for any route under it.
	v1.Use(middleware.TenantCostLimit(redis.RateLimitDB(), middleware.CostConfig{
		Mode:   costMode,
		Budget: cfg.RateLimitCostBudget,
		Window: time.Duration(cfg.RateLimitCostWindow) * time.Second,
	}, log))

	// OPA authorization (opt-in via ENABLE_OPA_AUTHZ)
	if cfg.EnableOPAAuthz {
		opaClient := opa.NewClient(cfg.OPAURL, log)
		opaGate := middleware.OPAAuthz(opaClient, log, cfg.IsDevelopment())
		if !cfg.OPADecides() {
			opaGate = middleware.OPAObserve(opaClient, log)
		}
		v1.Use(middleware.DelegatedPermissions(db.Pool), opaGate)
	}

	// MFA freshness on admin writes (opt-in via STEPUP_GATE). Mounted here,
	// after auth / permissions / tenant resolution, because it needs the
	// caller's roles, the sid claim and the resolved org. With the gate off it
	// makes no query, so it is mounted unconditionally: a gate that is only
	// wired when a flag is set is a gate whose wiring is never exercised.
	v1.Use(middleware.RequireFreshMFA(db, middleware.StepUpConfig{
		Gate:   cfg.StepUpGate,
		MaxAge: cfg.StepUpMaxAge,
		Source: "admin-api",
	}, access.NewUnifiedAuditService(db, log).RecordEvent, log))

	{
		admin.RegisterRoutes(v1, adminService)
		organization.RegisterRoutes(v1, orgService)
		notifications.RegisterRoutes(v1, notifService)

		// Register admin console handlers (dashboard, settings). Settings
		// mutations are gated behind admin; reads/validate stay open.
		adminhandlers.RegisterAllRoutes(v1, db.Pool, log, admin.RequireAdmin())

		// Self-heal control panel. Reads are RequireAdmin; mutations
		// (mode/kill-switch/sweep) additionally require selfheal:manage and an
		// administrator of the default organization (RequirePlatformAdmin),
		// because they act on the whole install, and are written to the admin
		// audit log. Always-on auth — no dev bypass.
		selfhealHandler := adminhandlers.NewSelfHealHandler(log, cfg.SelfHealStateDir, cfg.SelfHealScriptsDir,
			func(c *gin.Context, action string, before, after interface{}) {
				actorID, _ := c.Get("user_id")
				email, _ := c.Get("email")
				aid, _ := actorID.(string)
				em, _ := email.(string)
				if err := adminService.RecordAdminAction(c.Request.Context(), aid, em, action,
					"selfheal", "", "", c.ClientIP(), c.Request.UserAgent(), c.GetString("request_id"),
					before, after); err != nil {
					log.Warn("selfheal audit write failed", zap.String("action", action), zap.Error(err))
				}
			})
		adminhandlers.SelfHealRoutes(v1, selfhealHandler, admin.RequireAdmin(),
			middleware.RequirePermission("selfheal", "manage"),
			middleware.RequirePlatformAdmin(db, log))

		// Vault (PAM credential store) — fail-closed: service must not start
		// without a usable KEK. Falls back to EncryptionKey as id 0.
		vaultRing, err := vault.KeyringFromConfig(vault.KeyConfig{
			KEK:           cfg.VaultKEK,
			KEKs:          cfg.VaultKEKs,
			ActiveKEKID:   cfg.VaultActiveKEKID,
			EncryptionKey: cfg.EncryptionKey,
			Bao: vault.BaoConfig{Addr: cfg.BaoAddr, Token: cfg.BaoToken,
				SecretPath: cfg.BaoKEKPath, CACertFile: cfg.BaoCACert},
		})
		if err != nil {
			log.Fatal("vault keyring unavailable (fail-closed)", zap.Error(err))
		}
		unifiedAudit := access.NewUnifiedAuditService(db, log)
		vaultSvc, err := vault.NewService(db, vaultRing, unifiedAudit,
			time.Duration(cfg.VaultRevealLeaseTTLSeconds)*time.Second, log)
		if err != nil {
			log.Fatal("vault service init failed", zap.Error(err))
		}
		vaultGroup := v1.Group("")
		vaultGroup.Use(admin.RequireAdmin())
		vaultSvc.RegisterRoutes(vaultGroup)
		go vaultSvc.StartSweeper(ctx, redis.Client)

		// Credential rotation engine — wired into the same admin-guarded group as vault.
		// dirService is already constructed above; use it for the directory rotator.
		rotators := []credentials.Rotator{
			credentials.NewDirectoryRotator(dirService),
			credentials.NewGenerateOnlyRotator(),
			credentials.NewSSHRotator(vaultSvc),
			credentials.NewSSHKeyRotator(vaultSvc),
			credentials.NewPostgresRotator(vaultSvc),
			credentials.NewMySQLRotator(vaultSvc),
			credentials.NewAWSIAMRotator(vaultSvc),
			credentials.NewGCPSARotator(vaultSvc),
		}
		credSvc := credentials.NewService(db, vaultSvc, rotators, unifiedAudit, cfg.CredentialsRotationDefaultLength, log)
		credSvc.RegisterRoutes(vaultGroup)
		go credSvc.StartScheduler(ctx, redis.Client, time.Duration(cfg.CredentialsRotationSchedulerIntervalSeconds)*time.Second)

		// PAM overview stats for the admin console's PAM dashboard — same
		// admin-guarded group as the vault and rotation routes.
		admin.RegisterPAMRoutes(vaultGroup, adminService)
	}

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
		log.Info("Server listening", zap.Int("port", cfg.Port))
		if err := tlsutil.ListenAndServe(httpServer, cfg.TLS, log); err != nil && err != http.ErrServerClosed {
			log.Fatal("Failed to start server", zap.Error(err))
		}
	}()

	// Wait for shutdown signal
	graceful.Start()
}

// directorySyncAdapter adapts directory.Service to admin.DirectorySyncer interface
type directorySyncAdapter struct {
	dirService *directory.Service
}

func (a *directorySyncAdapter) TestConnection(ctx context.Context, dirType string, configBytes []byte) error {
	return a.dirService.TestConnection(ctx, dirType, configBytes)
}

func (a *directorySyncAdapter) TriggerSync(ctx context.Context, directoryID string, fullSync bool) error {
	return a.dirService.TriggerSync(ctx, directoryID, fullSync)
}

func (a *directorySyncAdapter) GetSyncLogs(ctx context.Context, directoryID string, limit int) (interface{}, error) {
	return a.dirService.GetSyncLogs(ctx, directoryID, limit)
}

func (a *directorySyncAdapter) GetSyncState(ctx context.Context, directoryID string) (interface{}, error) {
	return a.dirService.GetSyncState(ctx, directoryID)
}

func (a *directorySyncAdapter) Diagnose(ctx context.Context, dirType string, configBytes []byte) (interface{}, error) {
	return a.dirService.Diagnose(ctx, dirType, configBytes)
}

// riskServiceAdapter adapts risk.Service to admin.RiskAssessor interface
type riskServiceAdapter struct {
	riskService *risk.Service
}

func (a *riskServiceAdapter) GetAllDevices(ctx context.Context, limit, offset int) (interface{}, int, error) {
	return a.riskService.GetAllDevices(ctx, limit, offset)
}

func (a *riskServiceAdapter) GetUserDevices(ctx context.Context, userID string) (interface{}, error) {
	return a.riskService.GetUserDevices(ctx, userID)
}

func (a *riskServiceAdapter) TrustDevice(ctx context.Context, deviceID string) error {
	return a.riskService.TrustDevice(ctx, deviceID)
}

func (a *riskServiceAdapter) RevokeDevice(ctx context.Context, deviceID string) error {
	return a.riskService.RevokeDevice(ctx, deviceID)
}

func (a *riskServiceAdapter) GetRiskStats(ctx context.Context) (map[string]interface{}, error) {
	return a.riskService.GetRiskStats(ctx)
}

func (a *riskServiceAdapter) GetLoginHistory(ctx context.Context, userID string, limit int) (interface{}, error) {
	return a.riskService.GetLoginHistory(ctx, userID, limit)
}

// apiKeyAdapter adapts apikeys.Service to admin.APIKeyManager interface
type apiKeyAdapter struct {
	svc *apikeys.Service
}

func (a *apiKeyAdapter) CreateServiceAccount(ctx context.Context, name, description, ownerID string) (interface{}, error) {
	return a.svc.CreateServiceAccount(ctx, name, description, ownerID)
}

func (a *apiKeyAdapter) ListServiceAccounts(ctx context.Context, limit, offset int) (interface{}, int, error) {
	accounts, total, err := a.svc.ListServiceAccounts(ctx, limit, offset)
	return accounts, total, err
}

func (a *apiKeyAdapter) GetServiceAccount(ctx context.Context, id string) (interface{}, error) {
	return a.svc.GetServiceAccount(ctx, id)
}

func (a *apiKeyAdapter) DeleteServiceAccount(ctx context.Context, id string) error {
	return a.svc.DeleteServiceAccount(ctx, id)
}

func (a *apiKeyAdapter) CreateAPIKey(ctx context.Context, name string, userID, serviceAccountID *string, scopes []string, expiresAt *time.Time) (string, interface{}, error) {
	return a.svc.CreateAPIKey(ctx, name, userID, serviceAccountID, scopes, expiresAt)
}

func (a *apiKeyAdapter) RotateServiceAccountKey(ctx context.Context, serviceAccountID string) (string, interface{}, error) {
	return a.svc.RotateServiceAccountKey(ctx, serviceAccountID)
}

func (a *apiKeyAdapter) ListAPIKeys(ctx context.Context, ownerID string, ownerType string) (interface{}, error) {
	return a.svc.ListAPIKeys(ctx, ownerID, ownerType)
}

func (a *apiKeyAdapter) RevokeAPIKey(ctx context.Context, keyID string) error {
	return a.svc.RevokeAPIKey(ctx, keyID)
}

// webhookAdapter adapts webhooks.Service to admin.WebhookManager interface
type webhookAdapter struct {
	svc *webhooks.Service
}

func (a *webhookAdapter) CreateSubscription(ctx context.Context, name, url, secret string, events []string, createdBy string) (interface{}, error) {
	return a.svc.CreateSubscription(ctx, name, url, secret, events, createdBy)
}

func (a *webhookAdapter) ListSubscriptions(ctx context.Context) (interface{}, error) {
	return a.svc.ListSubscriptions(ctx)
}

func (a *webhookAdapter) GetSubscription(ctx context.Context, id string) (interface{}, error) {
	return a.svc.GetSubscription(ctx, id)
}

func (a *webhookAdapter) DeleteSubscription(ctx context.Context, id string) error {
	return a.svc.DeleteSubscription(ctx, id)
}

func (a *webhookAdapter) GetDeliveryHistory(ctx context.Context, subscriptionID string, limit int) (interface{}, error) {
	return a.svc.GetDeliveryHistory(ctx, subscriptionID, limit)
}

func (a *webhookAdapter) RetryDelivery(ctx context.Context, deliveryID string) error {
	return a.svc.RetryDelivery(ctx, deliveryID)
}

func (a *webhookAdapter) Publish(ctx context.Context, eventType string, payload interface{}) error {
	return a.svc.Publish(ctx, eventType, payload)
}

func (a *webhookAdapter) PingSubscription(ctx context.Context, subscriptionID string) (interface{}, error) {
	return a.svc.PingSubscription(ctx, subscriptionID)
}

func (a *webhookAdapter) GetDeliveryStats(ctx context.Context, subscriptionID string) (interface{}, error) {
	return a.svc.GetDeliveryStats(ctx, subscriptionID)
}

// securityAdapter adapts risk.Service to admin.SecurityService interface
type securityAdapter struct {
	riskService *risk.Service
}

func (a *securityAdapter) ListSecurityAlerts(ctx context.Context, status, severity, alertType string, limit, offset int) (interface{}, int, error) {
	alerts, total, err := a.riskService.ListSecurityAlerts(ctx, status, severity, alertType, limit, offset)
	return alerts, total, err
}

func (a *securityAdapter) GetSecurityAlert(ctx context.Context, id string) (interface{}, error) {
	return a.riskService.GetSecurityAlert(ctx, id)
}

func (a *securityAdapter) UpdateAlertStatus(ctx context.Context, id, status, resolvedBy string) error {
	return a.riskService.UpdateAlertStatus(ctx, id, status, resolvedBy)
}

func (a *securityAdapter) ListIPThreats(ctx context.Context, limit, offset int) (interface{}, int, error) {
	entries, total, err := a.riskService.ListIPThreats(ctx, limit, offset)
	return entries, total, err
}

func (a *securityAdapter) AddToThreatList(ctx context.Context, ip, threatType, reason string, permanent bool, blockedUntil *time.Time) error {
	return a.riskService.AddToThreatList(ctx, ip, threatType, reason, permanent, blockedUntil)
}

func (a *securityAdapter) RemoveFromThreatList(ctx context.Context, id string) error {
	return a.riskService.RemoveFromThreatList(ctx, id)
}
