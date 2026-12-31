// Package identity provides identity management functionality
package identity

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/subtle"
	"database/sql"
	"encoding/base32"
	"encoding/base64"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"go.uber.org/zap"
	"golang.org/x/crypto/bcrypt"

	"github.com/openidx/openidx/internal/common/config"
	"github.com/openidx/openidx/internal/common/database"
	"github.com/openidx/openidx/internal/common/middleware"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/common/pwhash"
	"github.com/openidx/openidx/internal/common/secretcrypt"
	"github.com/openidx/openidx/internal/common/sessionend"
	"github.com/openidx/openidx/internal/common/ssfsignal"
	"github.com/openidx/openidx/internal/common/syssettings"
	"github.com/openidx/openidx/internal/externalid"
	"github.com/openidx/openidx/internal/revocation"
	"github.com/openidx/openidx/internal/risk"
	"github.com/openidx/openidx/internal/webhooks"

	"github.com/openidx/openidx/internal/common/logsafe"
	"github.com/openidx/openidx/internal/jitgrant"
	"github.com/openidx/openidx/internal/pamgrant"
)

// Use the min function from pushmfa.go

// ctxKey is an unexported type for context keys in this package.
type ctxKey int

const (
	// ctxKeyActorID is the context key for the actor (authenticated user) performing the operation.
	ctxKeyActorID ctxKey = iota
	// ctxKeyActorIP is the context key for the client IP the operation arrived from.
	ctxKeyActorIP
)

// ContextWithActorID returns a new context that carries the given actor ID.
func ContextWithActorID(ctx context.Context, actorID string) context.Context {
	return context.WithValue(ctx, ctxKeyActorID, actorID)
}

// ContextWithActor carries both the actor ID and the client IP.
//
// The IP is what an investigator actually pivots on — "which account was
// touched" is only half of an access trail, and audit_events.actor_ip was
// written as the empty string on every row until this existed.
func ContextWithActor(ctx context.Context, actorID, actorIP string) context.Context {
	return context.WithValue(ContextWithActorID(ctx, actorID), ctxKeyActorIP, actorIP)
}

// actorIDFromContext extracts the actor ID from context, returning "system" if not set.
func actorIDFromContext(ctx context.Context) string {
	if v, ok := ctx.Value(ctxKeyActorID).(string); ok && v != "" {
		return v
	}
	return "system"
}

// actorIPFromContext extracts the client IP, returning "" when unknown. The
// column is VARCHAR(45), so an over-long value is truncated rather than
// failing the insert and losing the event.
func actorIPFromContext(ctx context.Context) string {
	v, _ := ctx.Value(ctxKeyActorIP).(string)
	if len(v) > 45 {
		return v[:45]
	}
	return v
}

// Session represents an active user session
type Session struct {
	ID         string    `json:"id"`
	UserID     string    `json:"user_id"`
	ClientID   string    `json:"client_id"`
	IPAddress  string    `json:"ip_address"`
	UserAgent  string    `json:"user_agent"`
	StartedAt  time.Time `json:"started_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	Revoked    bool      `json:"revoked"`
}

// MFATOTP represents TOTP MFA settings for a user
type MFATOTP struct {
	ID         string     `json:"id"`
	UserID     string     `json:"user_id"`
	Secret     string     `json:"-"` // Never expose in JSON
	Enabled    bool       `json:"enabled"`
	EnrolledAt *time.Time `json:"enrolled_at,omitempty"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	UpdatedAt  time.Time  `json:"updated_at"`
}

// MFABackupCode represents a backup code for MFA
type MFABackupCode struct {
	ID        string     `json:"id"`
	UserID    string     `json:"user_id"`
	CodeHash  string     `json:"-"` // Never expose in JSON
	Used      bool       `json:"used"`
	UsedAt    *time.Time `json:"used_at,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
}

// MFAPolicy represents an MFA enforcement policy
type MFAPolicy struct {
	ID               string                 `json:"id"`
	Name             string                 `json:"name"`
	Description      string                 `json:"description"`
	Enabled          bool                   `json:"enabled"`
	Priority         int                    `json:"priority"`
	Conditions       map[string]interface{} `json:"conditions"`
	RequiredMethods  []string               `json:"required_methods"`
	GracePeriodHours int                    `json:"grace_period_hours"`
	CreatedAt        time.Time              `json:"created_at"`
	UpdatedAt        time.Time              `json:"updated_at"`
}

// TOTPEnrollment represents the enrollment process
type TOTPEnrollment struct {
	Secret    string `json:"secret"`
	QRCodeURL string `json:"qr_code_url"`
	ManualKey string `json:"manual_key"`
}

// TOTPVerification represents a TOTP verification request
type TOTPVerification struct {
	Code string `json:"code"`
}

// Membership outcomes callers need to distinguish. These carry the exact
// message text the previous fmt.Errorf calls produced, so existing responses
// are unchanged; what is new is that a caller can branch on them with
// errors.Is rather than matching on a string.
var (
	// ErrAlreadyGroupMember means the membership already exists — for an
	// idempotent client (SCIM, provisioning retries) this is success, not
	// failure.
	ErrAlreadyGroupMember = errors.New("user is already a member of this group")
	// ErrNotGroupMember means there was no membership to remove.
	ErrNotGroupMember = errors.New("user is not a member of this group")
	// ErrGroupMemberLimit means the group's max_members cap was reached.
	ErrGroupMemberLimit = errors.New("group has reached maximum member limit")
)

// GroupMember represents a user's membership in a group
type GroupMember struct {
	UserID    string    `json:"user_id"`
	Username  string    `json:"username"`
	Email     string    `json:"email"`
	FirstName string    `json:"first_name"`
	LastName  string    `json:"last_name"`
	JoinedAt  time.Time `json:"joined_at"`
}

// Role represents a role in the system
type Role struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	IsComposite bool      `json:"is_composite"`
	CreatedAt   time.Time `json:"created_at"`
}

// UserRoleAssignment represents a role assignment with time-bound metadata
type UserRoleAssignment struct {
	Role       Role       `json:"role"`
	AssignedBy string     `json:"assigned_by"`
	AssignedAt time.Time  `json:"assigned_at"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
}

// DirectoryAuthenticator is an interface for LDAP/AD auth and password operations
type DirectoryAuthenticator interface {
	AuthenticateUser(ctx context.Context, directoryID, username, password string) error
	ChangePassword(ctx context.Context, directoryID, username, oldPassword, newPassword string) error
	ResetPassword(ctx context.Context, directoryID, username, newPassword string) error
}

// Service provides identity management operations
type Service struct {
	db                *database.PostgresDB
	redis             *database.RedisClient
	cfg               *config.Config
	logger            *zap.Logger
	webauthnSessions  sync.Map // fallback store for WebAuthn ceremonies; Redis (with TTL) is primary — see webauthn.go
	directoryService  DirectoryAuthenticator
	emailService      EmailSender
	webhookService    WebhookPublisher
	anomalyDetector   AnomalyDetector
	smsProvider       SMSProvider       // SMS OTP provider
	smsProviderMu     sync.RWMutex      // Protects smsProvider for runtime hot-swap
	phoneCallProvider PhoneCallProvider // Phone call MFA provider
	risk              RiskService       // Risk evaluation service

	// otpSettings is the installation's OTP code length, lifetime and attempt
	// ceiling, as stored in system_settings and edited in the admin console.
	// Nil until an administrator has stored something, which is the majority
	// case; otpConfig() then answers with the defaults.
	otpSettings *OTPConfig
	otpConfigMu sync.RWMutex

	// JWKS public key cache
	jwksCacheMu     sync.RWMutex
	jwksCachedKey   *rsa.PublicKey
	jwksCacheExpiry time.Time

	// idpCipher encrypts identity_providers.client_secret at rest. Best-effort:
	// a passthrough (noop) when no usable ENCRYPTION_KEY is configured.
	idpCipher *secretcrypt.Cipher

	// users is the user data-access port (Repository pattern — see
	// user_repository.go). New/refactored user reads route through this so SQL
	// lives in one place and read-mostly queries use the read replica. The
	// legacy inline db.Pool user queries are being migrated here incrementally.
	users UserRepository

	// groups is the group data-access port (see group_repository.go), the second
	// aggregate migrated to the Repository pattern.
	groups GroupRepository

	// sessions is the session data-access port (see session_repository.go), the
	// third aggregate. Reads that tolerate lag use the replica; IsValid reads the
	// primary (security-critical read-after-write).
	sessions SessionRepository
}

// NewService creates a new identity service
func NewService(db *database.PostgresDB, redis *database.RedisClient, cfg *config.Config, logger *zap.Logger) *Service {
	log := logger.With(zap.String("service", "identity"))
	encKey := ""
	if cfg != nil {
		encKey = cfg.EncryptionKey
	}
	idpCipher, err := secretcrypt.New(encKey)
	if err != nil {
		log.Warn("IdP client secrets will NOT be encrypted at rest; set a 32-byte ENCRYPTION_KEY to enable", zap.Error(err))
		idpCipher = secretcrypt.NewNoop()
	}
	return &Service{
		db:        db,
		redis:     redis,
		cfg:       cfg,
		logger:    log,
		idpCipher: idpCipher,
		users:     NewPostgresUserRepository(db),
		groups:    NewPostgresGroupRepository(db),
		sessions:  NewPostgresSessionRepository(db),
	}
}

// SetDirectoryService sets the directory service for LDAP auth pass-through
func (s *Service) SetDirectoryService(ds DirectoryAuthenticator) {
	s.directoryService = ds
}

// EmailSender defines the interface for sending emails
type EmailSender interface {
	SendVerificationEmail(ctx context.Context, to, userName, token, baseURL string) error
	SendInvitationEmail(ctx context.Context, to, inviterName, token, baseURL string) error
	SendPasswordResetEmail(ctx context.Context, to, userName, token, baseURL string, validFor time.Duration) error
	SendWelcomeEmail(ctx context.Context, to, userName, baseURL string) error
	SendAsync(ctx context.Context, to, subject, templateName string, data map[string]interface{}) error
}

// WebhookPublisher defines the interface for publishing webhook events
type WebhookPublisher interface {
	Publish(ctx context.Context, eventType string, payload interface{}) error
}

// AnomalyDetector defines the interface for anomaly detection during login
type AnomalyDetector interface {
	RunAnomalyCheck(ctx context.Context, userID, ip, userAgent string, lat, lon float64) interface{}
	CheckIPThreatList(ctx context.Context, ip string) (bool, string)
}

// SMSProvider defines the interface for sending SMS messages
type SMSProvider interface {
	SendOTP(ctx context.Context, phoneNumber, code string) error
	SendMessage(ctx context.Context, phoneNumber, message string) error
}

// SetEmailService sets the email service
func (s *Service) SetEmailService(es EmailSender) {
	s.emailService = es
}

// SetWebhookService sets the webhook service
func (s *Service) SetWebhookService(ws WebhookPublisher) {
	s.webhookService = ws
}

// SetAnomalyDetector sets the anomaly detection service
func (s *Service) SetAnomalyDetector(ad AnomalyDetector) {
	s.anomalyDetector = ad
}

// SetSMSProvider sets the SMS provider for OTP delivery (thread-safe for runtime hot-swap)
func (s *Service) SetSMSProvider(sp SMSProvider) {
	s.smsProviderMu.Lock()
	defer s.smsProviderMu.Unlock()
	s.smsProvider = sp
}

// getSMSProvider returns the current SMS provider (thread-safe)
func (s *Service) getSMSProvider() SMSProvider {
	s.smsProviderMu.RLock()
	defer s.smsProviderMu.RUnlock()
	return s.smsProvider
}

// SetPhoneCallProvider sets the phone call provider for voice MFA
func (s *Service) SetPhoneCallProvider(pcp PhoneCallProvider) {
	s.phoneCallProvider = pcp
}

// RiskService defines the interface for risk evaluation
type RiskService interface {
	ListRiskPolicies(ctx context.Context, enabledOnly bool) ([]risk.RiskPolicy, error)
	GetRiskPolicy(ctx context.Context, policyID string) (*risk.RiskPolicy, error)
	CreateRiskPolicy(ctx context.Context, req risk.CreateRiskPolicyRequest) (*risk.RiskPolicy, error)
	UpdateRiskPolicy(ctx context.Context, policyID string, req risk.CreateRiskPolicyRequest) (*risk.RiskPolicy, error)
	DeleteRiskPolicy(ctx context.Context, policyID string) error
	ToggleRiskPolicy(ctx context.Context, policyID string, enabled bool) error
	GeoIPLookup(ctx context.Context, ip string) (*risk.GeoResult, error)
	ComputeDeviceFingerprint(ipAddress, userAgent string) string
	RegisterDevice(ctx context.Context, userID, fingerprint, ipAddress, userAgent, location string) (string, bool, error)
	IsDeviceTrusted(ctx context.Context, userID, fingerprint string) bool
	GetRecentFailedAttempts(ctx context.Context, userID string) int
	EvaluateRiskPolicies(ctx context.Context, loginCtx risk.EvaluateLoginContext) (*risk.PolicyEvaluationResult, error)
	GetRiskStats(ctx context.Context) (map[string]interface{}, error)
	GetLoginHistory(ctx context.Context, userID string, limit int) ([]risk.LoginRecord, error)
}

// SetRiskService sets the risk service
func (s *Service) SetRiskService(rs RiskService) {
	s.risk = rs
}

// openIDXAuthMiddleware validates OpenIDX OAuth JWT tokens
func (s *Service) openIDXAuthMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		authHeader := c.GetHeader("Authorization")
		if authHeader == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"error": "missing authorization header",
			})
			return
		}

		parts := strings.Split(authHeader, " ")
		if len(parts) != 2 || strings.ToLower(parts[0]) != "bearer" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"error": "invalid authorization header format",
			})
			return
		}

		tokenString := parts[1]

		// Parse JWT token with signature validation
		token, err := jwt.Parse(tokenString, func(token *jwt.Token) (interface{}, error) {
			// Validate signing method
			if _, ok := token.Method.(*jwt.SigningMethodRSA); !ok {
				s.logger.Warn("Unexpected signing method", zap.Any("method", token.Header["alg"]))
				return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
			}

			// Fetch the public key from OAuth service (cached with 5-min TTL)
			key, err := s.getOAuthPublicKey()
			if err != nil {
				s.logger.Error("Failed to get OAuth public key", zap.Error(err))
				return nil, err
			}
			return key, nil
		})

		if err != nil {
			s.logger.Warn("JWT parsing failed", zap.Error(err), zap.String("token_prefix", tokenString[:min(50, len(tokenString))]))
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"error": "invalid token",
			})
			return
		}

		// Validate token
		if token == nil || !token.Valid {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"error": "invalid token",
			})
			return
		}

		// Extract claims
		claims, ok := token.Claims.(jwt.MapClaims)
		if !ok {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"error": "invalid token claims",
			})
			return
		}

		// Validate expiration
		if exp, ok := claims["exp"].(float64); ok {
			if time.Now().Unix() > int64(exp) {
				c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
					"error": "token expired",
				})
				return
			}
		}

		// Only an access token may call this API. The issuer signs its ID
		// tokens with the same key; see middleware.IsAccessToken.
		if !middleware.IsAccessToken(token.Header, claims) {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"error": "invalid token: " + middleware.ErrNotAccessToken.Error(),
			})
			return
		}

		// And only one issued to an application allowed to call OpenIDX's
		// own APIs; see middleware.HasAPIAccess.
		if !middleware.HasAPIAccess(claims) {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"error": "invalid token: " + middleware.ErrNoAPIAccess.Error(),
			})
			return
		}

		// And only in the organization it was minted in, whose roles it
		// carries; see middleware.CheckTokenOrg.
		tokenOrg, err := middleware.CheckTokenOrg(c, claims)
		if err != nil {
			middleware.AbortForTokenOrg(c, err)
			return
		}
		if middleware.RefuseIfRevoked(c, tokenString, claims) {
			return
		}

		// Validate issuer
		if iss, ok := claims["iss"].(string); ok {
			expectedIssuer := s.cfg.OAuthIssuer
			if expectedIssuer == "" {
				expectedIssuer = "http://localhost:8006"
			}
			if iss != expectedIssuer {
				c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
					"error": "invalid token issuer",
				})
				return
			}
		}

		// Set user context from token claims
		if sub, ok := claims["sub"].(string); ok {
			c.Set("user_id", sub)
		}
		if email, ok := claims["email"].(string); ok {
			c.Set("email", email)
		}
		if name, ok := claims["name"].(string); ok {
			c.Set("name", name)
		}
		// The session the token was minted on. A password change reads it to
		// keep that session and end the caller's others.
		if sid, ok := claims["sid"].(string); ok && sid != "" {
			c.Set("session_id", sid)
		}
		// The organization the token was minted in, bound as the shared
		// validators bind it: the roles below hold there, and the
		// install-settings gate (middleware.RequirePlatformAdmin) reads it.
		c.Set("org_id", tokenOrg)

		// Roles, groups AND THE MINTING CELL, through the one binder every other
		// service goes through.
		//
		// This used to extract "roles" by hand, and internal/common/middleware's
		// subject census carried an entry saying that was deliberate:
		// identity-service mounts neither OPAAuthz nor RequireRole -- it
		// authorises with requireAdminUnlessSelfService, which reads the roles
		// bound right here -- so calling the shared binder would have been a
		// no-op wearing the shape of a fix.
		//
		// That reason was true OF ROLES AND GROUPS and is no longer true of the
		// whole function. BindSubjectClaims also binds the cell claim, and
		// cell.Guard reads exactly that key: with the hand-rolled block, a guard
		// mounted on this group would have found the key unset on every request
		// and served every misdirected one -- a control reporting success while
		// the thing it exists to make true is not true. So the binder is called,
		// the census entry is gone, and the guard has something to read.
		middleware.BindSubjectClaims(c, claims)

		c.Next()
	}
}

// isIdentitySelfService reports whether an /api/v1/identity ROUTE TEMPLATE is a
// caller-scoped self-service operation (operating on the authenticated user's
// own account), as opposed to an administrative one that acts on other users
// or system-wide resources. Matching is precise to avoid e.g. "/users/me"
// accidentally matching "/users/members".
//
// THE ARGUMENT IS THE REGISTERED TEMPLATE ("/api/v1/identity/users/:id/roles"),
// NOT THE REQUESTED PATH. It used to be the requested path, and the two are not
// the same string: gin backtracks from a static segment to a parameter when no
// static route matches, so POST /users/me/roles -- for which nothing is
// registered -- is served by /users/:id/roles, the administrative role-grant
// handler, while the path the caller wrote starts with "/users/me/" and this
// predicate answered "self-service". Eleven routes collided that way, every one
// of them in the escalating direction. Deciding on the template makes the
// classification a property of the route the router actually chose, so no string
// a caller can write in a parameter slot can move a route between tiers.
// internal/identity/authz_surface_test.go derives that census from the route
// table and fails on any disagreement.
func isIdentitySelfService(routeTemplate string) bool {
	rest := strings.TrimPrefix(routeTemplate, "/api/v1/identity")
	switch {
	case rest == "/users/me" || strings.HasPrefix(rest, "/users/me/"):
		return true // profile, password, PATs, consents, privacy, identity-links
	// Terminating a session by id is self-service: the handler enforces that a
	// non-admin can only end their OWN session (ownership check), so a user can
	// sign out their own devices from the Sessions page without an admin role.
	case strings.HasPrefix(rest, "/sessions/"):
		return true
	// MFA bypass codes are break-glass overrides minted FOR ANOTHER USER
	// (GenerateBypassCodeRequest carries a target user_id), so generating,
	// listing, revoking and auditing them are ADMINISTRATIVE actions — they
	// only sit under /mfa/ for URL tidiness. These two cases must precede the
	// general /mfa/ rule below, which would otherwise exempt them from the
	// admin gate and let any authenticated user mint a bypass code for any
	// account in the org (including an admin's).
	case rest == "/mfa/bypass-codes/verify":
		return true // redemption only: the caller verifies a code against their OWN account
	case rest == "/mfa/bypass-codes" || strings.HasPrefix(rest, "/mfa/bypass-codes/"):
		return false // generate / list / revoke / audit — admin only
	case strings.HasPrefix(rest, "/mfa/"):
		return true // the caller's own MFA enrollment/verification
	case rest == "/trusted-browsers" || strings.HasPrefix(rest, "/trusted-browsers/"):
		return true
	case rest == "/risk-assessment", rest == "/resend-verification":
		return true
	}
	return false
}

// requireAdminUnlessSelfService enforces authorization on the identity API.
// Self-service routes are allowed for any authenticated user; everything else
// (user/role/group/provider management, etc.) requires an admin role. This is
// deny-by-default: any route not explicitly recognized as self-service needs
// admin, so new administrative routes are protected automatically.
//
// The decision is made on the ROUTE gin matched (c.FullPath()), never on the
// path the caller wrote -- see isIdentitySelfService for what that distinction
// cost. An empty FullPath means no route matched, which cannot happen for
// middleware registered on a route group, so it fails closed.
//
// Must run after openIDXAuthMiddleware (which sets "roles" from the token).
func (s *Service) requireAdminUnlessSelfService() gin.HandlerFunc {
	return func(c *gin.Context) {
		if route := c.FullPath(); route != "" && isIdentitySelfService(route) {
			c.Next()
			return
		}
		rolesRaw, _ := c.Get("roles")
		roles, _ := rolesRaw.([]string)
		for _, r := range roles {
			if r == "admin" || r == "super_admin" {
				c.Next()
				return
			}
		}
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
			"error": "admin role required for this operation",
		})
	}
}

// getOAuthPublicKey returns the OAuth service's RSA public key, using a cache with 5-minute TTL
func (s *Service) getOAuthPublicKey() (*rsa.PublicKey, error) {
	// Check cache first (read lock)
	s.jwksCacheMu.RLock()
	if s.jwksCachedKey != nil && time.Now().Before(s.jwksCacheExpiry) {
		key := s.jwksCachedKey
		s.jwksCacheMu.RUnlock()
		return key, nil
	}
	s.jwksCacheMu.RUnlock()

	// Cache miss or expired - fetch and update (write lock)
	s.jwksCacheMu.Lock()
	defer s.jwksCacheMu.Unlock()

	// Double-check after acquiring write lock
	if s.jwksCachedKey != nil && time.Now().Before(s.jwksCacheExpiry) {
		return s.jwksCachedKey, nil
	}

	jwksURL := s.cfg.OAuthJWKSURL
	if jwksURL == "" {
		jwksURL = "http://localhost:8006/.well-known/jwks.json"
	}

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(jwksURL)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch JWKS: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("JWKS endpoint returned status %d", resp.StatusCode)
	}

	var jwks struct {
		Keys []struct {
			Kty string `json:"kty"`
			Use string `json:"use"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&jwks); err != nil {
		return nil, fmt.Errorf("failed to decode JWKS: %w", err)
	}

	// Find the first RSA signing key
	for _, key := range jwks.Keys {
		if key.Kty == "RSA" && key.Use == "sig" {
			pubKey, err := parseRSAPublicKey(key.N, key.E)
			if err != nil {
				return nil, err
			}
			s.jwksCachedKey = pubKey
			s.jwksCacheExpiry = time.Now().Add(5 * time.Minute)
			s.logger.Info("JWKS public key cached", zap.String("jwks_url", jwksURL))
			return pubKey, nil
		}
	}

	return nil, fmt.Errorf("no valid RSA signing key found")
}

// parseRSAPublicKey parses RSA public key from base64url encoded n and e
func parseRSAPublicKey(nStr, eStr string) (*rsa.PublicKey, error) {
	// Remove padding for base64url encoding
	nClean := strings.TrimRight(nStr, "=")
	eClean := strings.TrimRight(eStr, "=")

	// Decode n (modulus)
	nBytes, err := base64.RawURLEncoding.DecodeString(nClean)
	if err != nil {
		return nil, fmt.Errorf("failed to decode n: %w", err)
	}
	n := new(big.Int).SetBytes(nBytes)

	// Decode e (exponent)
	eBytes, err := base64.RawURLEncoding.DecodeString(eClean)
	if err != nil {
		return nil, fmt.Errorf("failed to decode e: %w", err)
	}
	e := 0
	for _, b := range eBytes {
		e = e<<8 + int(b)
	}

	return &rsa.PublicKey{N: n, E: e}, nil
}

// GetUser retrieves a user by ID
func (s *Service) GetUser(ctx context.Context, userID string) (*User, error) {
	s.logger.Debug("Getting user", zap.String("user_id", userID))

	// Delegates to the user repository (Repository pattern — see
	// user_repository.go). The repo owns the SQL, scopes to the caller's tenant
	// (a cross-tenant id reads as not-found, not 403), and serves the read from
	// the replica pool when one is configured. The repo returns the sentinel
	// ErrUserNotFound on a miss; existing callers already treat any error here as
	// "user not found", so the contract is preserved.
	return s.users.GetByID(ctx, userID)
}

// ListUsers retrieves users with pagination
func (s *Service) ListUsers(ctx context.Context, offset, limit int, search ...string) ([]User, int, error) {
	s.logger.Debug("Listing users", zap.Int("offset", offset), zap.Int("limit", limit))

	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, 0, err
	}

	searchQuery := ""
	if len(search) > 0 {
		searchQuery = search[0]
	}

	var total int
	if searchQuery != "" {
		escaped := strings.NewReplacer("%", "\\%", "_", "\\_").Replace(searchQuery)
		searchPattern := "%" + escaped + "%"
		err = s.db.Pool.QueryRow(ctx, `
			SELECT COUNT(*) FROM users
			WHERE (username ILIKE $1 ESCAPE '\' OR email ILIKE $1 ESCAPE '\' OR first_name ILIKE $1 ESCAPE '\' OR last_name ILIKE $1 ESCAPE '\')
			  AND org_id = $2
		`, searchPattern, org.ID).Scan(&total)
		if err != nil {
			return nil, 0, err
		}
	} else {
		err = s.db.Pool.QueryRow(ctx, "SELECT COUNT(*) FROM users WHERE org_id = $1", org.ID).Scan(&total)
		if err != nil {
			return nil, 0, err
		}
	}

	var rows interface {
		Next() bool
		Scan(...interface{}) error
		Close()
	}
	if searchQuery != "" {
		escaped := strings.NewReplacer("%", "\\%", "_", "\\_").Replace(searchQuery)
		searchPattern := "%" + escaped + "%"
		rows, err = s.db.Pool.Query(ctx, `
			SELECT id, username, email, COALESCE(first_name, ''), COALESCE(last_name, ''), enabled, email_verified,
			       created_at, updated_at, last_login_at, password_changed_at,
			       password_must_change, failed_login_count, last_failed_login_at, locked_until,
			       user_type, account_status, vendor_org_id::text, sponsor_user_id::text, account_expires_at
			FROM users
			WHERE (username ILIKE $1 ESCAPE '\' OR email ILIKE $1 ESCAPE '\' OR first_name ILIKE $1 ESCAPE '\' OR last_name ILIKE $1 ESCAPE '\')
			  AND org_id = $2
			ORDER BY created_at DESC
			OFFSET $3 LIMIT $4
		`, searchPattern, org.ID, offset, limit)
	} else {
		rows, err = s.db.Pool.Query(ctx, `
			SELECT id, username, email, COALESCE(first_name, ''), COALESCE(last_name, ''), enabled, email_verified,
			       created_at, updated_at, last_login_at, password_changed_at,
			       password_must_change, failed_login_count, last_failed_login_at, locked_until,
			       user_type, account_status, vendor_org_id::text, sponsor_user_id::text, account_expires_at
			FROM users
			WHERE org_id = $1
			ORDER BY created_at DESC
			OFFSET $2 LIMIT $3
		`, org.ID, offset, limit)
	}
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var users []User
	for rows.Next() {
		var dbUser UserDB
		if err := rows.Scan(
			&dbUser.ID, &dbUser.Username, &dbUser.Email, &dbUser.FirstName, &dbUser.LastName,
			&dbUser.Enabled, &dbUser.EmailVerified, &dbUser.CreatedAt, &dbUser.UpdatedAt, &dbUser.LastLoginAt,
			&dbUser.PasswordChangedAt, &dbUser.PasswordMustChange, &dbUser.FailedLoginCount,
			&dbUser.LastFailedLoginAt, &dbUser.LockedUntil,
			&dbUser.UserType, &dbUser.AccountStatus, &dbUser.VendorOrgID, &dbUser.SponsorUserID, &dbUser.AccountExpiresAt,
		); err != nil {
			return nil, 0, err
		}
		// Convert to SCIM User model
		user := dbUser.ToUser()
		users = append(users, user)
	}

	return users, total, nil
}

// CreateUser creates a new user
func (s *Service) CreateUser(ctx context.Context, user *User) error {
	s.logger.Info("Creating user", zap.String("username", user.UserName))

	// Persistence lives in the repository (primary pool). The service keeps the
	// domain side effects: audit logging on success. Repo writes the generated
	// id + timestamps back onto `user`.
	if err := s.users.Create(ctx, user); err != nil {
		return err
	}

	actorID := actorIDFromContext(ctx)
	s.logAuditEvent(ctx, "identity", "user_management", "user.created", "success",
		actorID, user.ID, "user", map[string]interface{}{
			"username": user.UserName,
			"email":    GetEmail(*user),
		})
	return nil
}

// UpdateUser updates an existing user
func (s *Service) UpdateUser(ctx context.Context, user *User) error {
	s.logger.Info("Updating user", zap.String("user_id", user.ID))

	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}

	// Persistence in the repository (primary pool); domain side effects stay
	// here. A missing row returns ErrUserNotFound (repo), which we translate to
	// the legacy "user not found" contract existing callers expect.
	if err := s.users.Update(ctx, user); err != nil {
		if errors.Is(err, ErrUserNotFound) {
			return fmt.Errorf("user not found")
		}
		return err
	}

	s.logAuditEvent(ctx, "identity", "user_management", "user.updated", "success",
		actorIDFromContext(ctx), user.ID, "user", map[string]interface{}{
			"username": user.UserName,
			"enabled":  user.Enabled,
		})

	// A user set to disabled must lose live access, not just be blocked from new
	// password logins. deprovisionUser is idempotent, so running it whenever the
	// resulting state is disabled (without needing the prior value) is safe.
	if !user.Enabled {
		s.deprovisionUser(ctx, user.ID, org.ID, false)
		if _, err := s.suspendSponsoredExternals(ctx, org.ID, user.ID, "sponsor disabled"); err != nil {
			s.logger.Warn("could not suspend the external users of a disabled sponsor; the external-account sweep retries",
				zap.String("user_id", logsafe.Clean(user.ID)), zap.Error(err))
		}
	}
	return nil
}

// revokedSessionTTL is how long a revoked-session marker lives in Redis. It
// must outlast the longest refresh-token lifetime so a disabled user's
// in-flight refresh tokens keep failing the oauth-service's revoked-session
// check until they expire on their own.
const revokedSessionTTL = 30 * 24 * time.Hour

// scrubLogValue strips CR/LF from a value before it is placed in a log field,
// so a caller-supplied identifier can't forge extra log lines (defense in depth
// on top of the JSON encoder, and it clears CodeQL's log-injection sink).
//
// Uses chained strings.ReplaceAll rather than strings.NewReplacer deliberately:
// ReplaceAll on "\n"/"\r" is the sanitizer shape CodeQL's go/log-injection
// query recognizes, so flows through this helper are provably cut. Behavior is
// identical; only the shape matters. Mirrors the helper of the same name in
// internal/access and internal/provisioning.

// deprovisionUser revokes everything that keeps a user's access alive after
// they are disabled or deleted: active sessions (marked revoked + a Redis
// `revoked_session:<id>` marker the oauth-service honors on every refresh
// grant), active API keys, and live PAM state (active vault checkouts, direct
// user vault grants, JIT role elevations). hardDelete removes the child rows
// outright (user is gone); otherwise they are marked revoked and kept for
// audit. Best-effort and idempotent — a failure to revoke one class is logged,
// not fatal, so the caller's primary mutation still completes. OAuth
// access/refresh tokens are additionally neutralized by the oauth-service's
// user-active check on the refresh grant. Ziti network identities and live
// Guacamole transports are torn down by the access-service's deprovision and
// lifecycle sweeps (only it holds those clients), within one 30s tick.
func (s *Service) deprovisionUser(ctx context.Context, userID, orgID string, hardDelete bool) {
	// One scoped logger with the (scrubbed) user id, so the per-step warnings
	// below never re-embed caller-supplied input directly.
	log := s.logger.With(zap.String("user_id", logsafe.Clean(userID)))

	// No database configured (unit tests, or a service without a pool): there is
	// nothing to revoke. deprovision is best-effort, so skip rather than
	// nil-panic. Redis-side revocation below is likewise guarded.
	if s.db == nil || s.db.Pool == nil {
		return
	}

	// Collect the user's live session IDs so we can publish revocation markers
	// that the oauth-service checks (it has its own Redis view; the marker is
	// the cross-service signal).
	rows, err := s.db.Pool.Query(ctx,
		`SELECT id FROM sessions WHERE user_id = $1 AND org_id = $2`, userID, orgID)
	if err != nil {
		log.Warn("deprovision: list sessions failed", zap.Error(err))
	} else {
		var sessionIDs []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err == nil {
				sessionIDs = append(sessionIDs, id)
			}
		}
		rows.Close()
		if s.redis != nil {
			for _, id := range sessionIDs {
				if err := s.redis.RevocationDB().Set(ctx, "revoked_session:"+id, "1", revokedSessionTTL).Err(); err != nil {
					log.Warn("deprovision: publish revoked-session marker failed", zap.Error(err))
				}
			}
		}
	}

	// The session markers above are honoured by the REFRESH grant. They are not
	// read by /oauth/userinfo or /oauth/introspect, which consult the per-user
	// cutoff and the per-token blacklist and nothing else -- so without this
	// line the access token already in a leaver's browser keeps answering for
	// the rest of its hour after the account is disabled.
	if s.redis != nil {
		if err := revocation.RevokeUserTokens(ctx, s.redis.RevocationDB(), userID); err != nil {
			log.Warn("deprovision: revoke outstanding access tokens failed", zap.Error(err))
		}
	}

	// PAM: live privileged access must die with the account, in both the soft
	// and hard paths. Checkouts and direct user grants have no FK to users
	// (principal_id is a bare UUID), so they would otherwise survive even a
	// hard delete. Role-mediated vault grants are left intact — they belong to
	// the role, and the user's role assignments are what get removed. The live
	// Guacamole transport is severed by the access-service lifecycle sweep
	// (only it holds the Guacamole client); these row updates are what stop
	// any further reveal/checkout immediately.
	if _, err := s.db.Pool.Exec(ctx,
		`UPDATE vault_checkouts SET status = 'revoked', returned_at = NOW()
		 WHERE principal_id = $1 AND org_id = $2 AND status = 'active'`,
		userID, orgID); err != nil {
		log.Warn("deprovision: revoke vault checkouts failed", zap.Error(err))
	}
	if _, err := s.db.Pool.Exec(ctx,
		`UPDATE vault_access_grants SET expires_at = NOW()
		 WHERE principal_type = 'user' AND principal_id = $1 AND org_id = $2
		   AND (expires_at IS NULL OR expires_at > NOW())`,
		userID, orgID); err != nil {
		log.Warn("deprovision: expire vault grants failed", zap.Error(err))
	}
	// Time-bound elevations. This used to update jit_grants, which nothing in
	// the product writes, so a leaver kept every elevated role the approval
	// workflow had granted them until it expired on its own.
	if _, err := jitgrant.EndAllForUser(ctx, s.db.Pool, userID, orgID); err != nil {
		log.Warn("deprovision: ending time-bound elevations failed", zap.Error(err))
	}
	// The PAM entry surface: the leaver's own connection grants, launch
	// approvals, exclusive leases, brokered session ledger rows and
	// moderations. pamEntryAllowed reads pam_entry_grants at the moment
	// of a connect, so without this a disabled user kept every PAM connection
	// they had until its own expiry. The live entry sessions on the broker are
	// ended by the access-service lifecycle sweep, as the Guacamole ones are.
	if _, errs := pamgrant.EndForUser(ctx, s.db.Pool, userID, orgID); len(errs) > 0 {
		for _, err := range errs {
			log.Warn("deprovision: ending the PAM entry surface failed", zap.Error(err))
		}
	}

	// Whichever branch below ends the sessions, the relying parties they
	// reached are told through backchannel_logout_pending
	// (internal/common/sessionend); the capture reads the rows, so it comes
	// first.
	if err := sessionend.ForUser(ctx, s.db.Pool, orgID, userID); err != nil {
		log.Warn("deprovision: the sessions' relying parties will not be told", zap.Error(err))
	}
	// Every refresh token the user holds, bound to a session or not.
	if _, err := sessionend.RevokeUserRefreshTokens(ctx, s.db.Pool, orgID, userID, ""); err != nil {
		log.Warn("deprovision: revoke refresh tokens failed", zap.Error(err))
	}
	if hardDelete {
		if _, err := s.db.Pool.Exec(ctx, `DELETE FROM sessions WHERE user_id = $1 AND org_id = $2`, userID, orgID); err != nil {
			log.Warn("deprovision: delete sessions failed", zap.Error(err))
		}
		//orgscope:ignore user_sessions is keyed by globally-unique user_id (no org_id column); deleting a deprovisioned user's rows
		if _, err := s.db.Pool.Exec(ctx, `DELETE FROM user_sessions WHERE user_id = $1`, userID); err != nil {
			log.Warn("deprovision: delete user_sessions failed", zap.Error(err))
		}
		if _, err := s.db.Pool.Exec(ctx, `DELETE FROM api_keys WHERE user_id = $1 AND org_id = $2`, userID, orgID); err != nil {
			log.Warn("deprovision: delete api_keys failed", zap.Error(err))
		}
		return
	}

	if _, err := s.db.Pool.Exec(ctx,
		`UPDATE sessions SET revoked = true, revoked_at = NOW()
		 WHERE user_id = $1 AND org_id = $2 AND (revoked IS NULL OR revoked = false)`,
		userID, orgID); err != nil {
		log.Warn("deprovision: revoke sessions failed", zap.Error(err))
	}
	if _, err := s.db.Pool.Exec(ctx,
		`UPDATE api_keys SET status = 'revoked' WHERE user_id = $1 AND org_id = $2 AND status = 'active'`,
		userID, orgID); err != nil {
		log.Warn("deprovision: revoke api_keys failed", zap.Error(err))
	}
}

// DeleteUser deletes a user
func (s *Service) DeleteUser(ctx context.Context, userID string) error {
	s.logger.Info("Deleting user", zap.String("user_id", userID))

	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}

	// Disabled first: the organization's last administrator is refused here,
	// before anything is recorded or cut, also when two are deleted at once.
	if err := s.users.PrepareDelete(ctx, userID); err != nil {
		return fmt.Errorf("disable the account before deleting it: %w", err)
	}

	// Log audit event before deletion so the record exists even if delete succeeds
	actorID := actorIDFromContext(ctx)
	s.logAuditEvent(ctx, "identity", "user_management", "user.deleted", "success",
		actorID, userID, "user", nil)

	// Revoke sessions + API keys and publish session-revocation markers BEFORE
	// removing the user row, so a concurrent refresh grant can't slip through
	// against a still-present user.
	s.deprovisionUser(ctx, userID, org.ID, true)

	// The external users this one sponsors lose their sponsor; they are
	// suspended first, because the row delete below sets sponsor_user_id NULL
	// and the database refuses that for a live external account.
	if _, err := s.suspendSponsoredExternals(ctx, org.ID, userID, "sponsor deleted"); err != nil {
		return fmt.Errorf("suspend the external users this user sponsors: %w", err)
	}

	// Row removal lives in the repository (primary pool). Ordering + side
	// effects (audit above, deprovision above) stay here. Missing row maps to
	// the legacy "user not found" contract.
	if err := s.users.Delete(ctx, userID); err != nil {
		if errors.Is(err, ErrUserNotFound) {
			return fmt.Errorf("user not found")
		}
		return err
	}
	return nil
}

// identityProviderProfileColumns are the federation profile columns
// (migration 246) every provider read returns, in the order the scans below
// expect. discovery_url is NULL when the provider uses the standard location.
const identityProviderProfileColumns = `COALESCE(discovery_url, ''), use_pkce, trust_upstream_mfa, claims_mapping, group_mapping, jit_policy, pass_through_params, external_id_claim`

// CreateIdentityProvider creates a new identity provider
func (s *Service) CreateIdentityProvider(ctx context.Context, idp *IdentityProvider) error {
	s.logger.Info("Creating identity provider", zap.String("name", idp.Name))

	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}

	idp.ID = uuid.New()
	now := time.Now()
	idp.CreatedAt = now
	idp.UpdatedAt = now
	idp.NormalizeFederationProfile()

	encSecret, err := s.idpCipher.Encrypt(idp.ClientSecret)
	if err != nil {
		return fmt.Errorf("encrypt idp client_secret: %w", err)
	}

	_, err = s.db.Pool.Exec(ctx, `
		INSERT INTO identity_providers (id, name, provider_type, issuer_url, client_id, client_secret, scopes, enabled, created_at, updated_at, org_id,
			discovery_url, use_pkce, trust_upstream_mfa, claims_mapping, group_mapping, jit_policy, pass_through_params, external_id_claim)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, NULLIF($12, ''), $13, $14, $15, $16, $17, $18, $19)
	`, idp.ID, idp.Name, idp.ProviderType, idp.IssuerURL, idp.ClientID, encSecret, idp.Scopes, idp.Enabled, idp.CreatedAt, idp.UpdatedAt, org.ID,
		idp.DiscoveryURL, idp.UsePKCE, idp.TrustUpstreamMFA, idp.ClaimsMapping, idp.GroupMapping, idp.JITPolicy, idp.PassThroughParams, idp.ExternalIDClaim)
	if err != nil {
		return err
	}

	// An identity provider is a delegation of authentication: whoever controls
	// it can assert any subject in this tenant. Never records the client secret.
	s.logAuditEvent(ctx, "identity", "federation", "identity_provider.created", "success",
		actorIDFromContext(ctx), idp.ID.String(), "identity_provider", map[string]interface{}{
			"name":          idp.Name,
			"provider_type": idp.ProviderType,
			"issuer_url":    idp.IssuerURL,
			"enabled":       idp.Enabled,
		})
	return nil
}

// GetIdentityProvider retrieves an identity provider by ID
func (s *Service) GetIdentityProvider(ctx context.Context, idpID string) (*IdentityProvider, error) {
	s.logger.Debug("Getting identity provider", zap.String("idp_id", idpID))

	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, err
	}

	var idp IdentityProvider
	err = s.db.Pool.QueryRow(ctx, `
		SELECT id, name, provider_type, issuer_url, client_id, client_secret, scopes, enabled, created_at, updated_at,
			`+identityProviderProfileColumns+`
		FROM identity_providers WHERE id = $1 AND org_id = $2
	`, idpID, org.ID).Scan(
		&idp.ID, &idp.Name, &idp.ProviderType, &idp.IssuerURL, &idp.ClientID, &idp.ClientSecret, &idp.Scopes, &idp.Enabled, &idp.CreatedAt, &idp.UpdatedAt,
		&idp.DiscoveryURL, &idp.UsePKCE, &idp.TrustUpstreamMFA, &idp.ClaimsMapping, &idp.GroupMapping, &idp.JITPolicy, &idp.PassThroughParams, &idp.ExternalIDClaim,
	)
	if err != nil {
		return nil, err
	}
	if idp.ClientSecret, err = s.idpCipher.Decrypt(idp.ClientSecret); err != nil {
		return nil, fmt.Errorf("decrypt idp client_secret: %w", err)
	}

	return &idp, nil
}

// ListIdentityProviders retrieves identity providers with pagination
func (s *Service) ListIdentityProviders(ctx context.Context, offset, limit int) ([]IdentityProvider, int, error) {
	s.logger.Debug("Listing identity providers", zap.Int("offset", offset), zap.Int("limit", limit))

	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, 0, err
	}

	var total int
	err = s.db.Pool.QueryRow(ctx, "SELECT COUNT(*) FROM identity_providers WHERE org_id = $1", org.ID).Scan(&total)
	if err != nil {
		return nil, 0, err
	}

	rows, err := s.db.Pool.Query(ctx, `
		SELECT id, name, provider_type, issuer_url, client_id, client_secret, scopes, enabled, created_at, updated_at,
			`+identityProviderProfileColumns+`
		FROM identity_providers
		WHERE org_id = $1
		ORDER BY name
		OFFSET $2 LIMIT $3
	`, org.ID, offset, limit)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	idps := make([]IdentityProvider, 0)
	for rows.Next() {
		var idp IdentityProvider
		if err := rows.Scan(
			&idp.ID, &idp.Name, &idp.ProviderType, &idp.IssuerURL, &idp.ClientID, &idp.ClientSecret, &idp.Scopes, &idp.Enabled, &idp.CreatedAt, &idp.UpdatedAt,
			&idp.DiscoveryURL, &idp.UsePKCE, &idp.TrustUpstreamMFA, &idp.ClaimsMapping, &idp.GroupMapping, &idp.JITPolicy, &idp.PassThroughParams, &idp.ExternalIDClaim,
		); err != nil {
			return nil, 0, err
		}
		if idp.ClientSecret, err = s.idpCipher.Decrypt(idp.ClientSecret); err != nil {
			return nil, 0, fmt.Errorf("decrypt idp client_secret: %w", err)
		}
		idps = append(idps, idp)
	}

	return idps, total, nil
}

// UpdateIdentityProvider updates an existing identity provider
func (s *Service) UpdateIdentityProvider(ctx context.Context, idp *IdentityProvider) error {
	s.logger.Info("Updating identity provider", zap.String("idp_id", idp.ID.String()))

	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}

	idp.UpdatedAt = time.Now()
	idp.NormalizeFederationProfile()

	// NULL keeps the stored secret.
	var newSecret *string
	if !idp.keepClientSecret {
		encSecret, err := s.idpCipher.Encrypt(idp.ClientSecret)
		if err != nil {
			return fmt.Errorf("encrypt idp client_secret: %w", err)
		}
		newSecret = &encSecret
	}

	tag, err := s.db.Pool.Exec(ctx, `
		UPDATE identity_providers
		SET name = $2, provider_type = $3, issuer_url = $4, client_id = $5, client_secret = COALESCE($6::text, client_secret), scopes = $7, enabled = $8, updated_at = $9,
			discovery_url = NULLIF($11, ''), use_pkce = $12, trust_upstream_mfa = $13, claims_mapping = $14, group_mapping = $15,
			jit_policy = $16, pass_through_params = $17, external_id_claim = $18
		WHERE id = $1 AND org_id = $10
			AND ($6::text IS NOT NULL OR client_secret = '' OR (issuer_url = $4 AND COALESCE(discovery_url, '') = $11))
	`, idp.ID, idp.Name, idp.ProviderType, idp.IssuerURL, idp.ClientID, newSecret, idp.Scopes, idp.Enabled, idp.UpdatedAt, org.ID,
		idp.DiscoveryURL, idp.UsePKCE, idp.TrustUpstreamMFA, idp.ClaimsMapping, idp.GroupMapping, idp.JITPolicy, idp.PassThroughParams, idp.ExternalIDClaim)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 && idp.keepClientSecret {
		var exists bool
		if err := s.db.Pool.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM identity_providers WHERE id = $1 AND org_id = $2)",
			idp.ID, org.ID).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return ErrClientSecretRequired
		}
	}

	s.logAuditEvent(ctx, "identity", "federation", "identity_provider.updated", "success",
		actorIDFromContext(ctx), idp.ID.String(), "identity_provider", map[string]interface{}{
			"name":          idp.Name,
			"provider_type": idp.ProviderType,
			"issuer_url":    idp.IssuerURL,
			"enabled":       idp.Enabled,
		})
	return nil
}

// DeleteIdentityProvider deletes an identity provider
func (s *Service) DeleteIdentityProvider(ctx context.Context, idpID string) error {
	s.logger.Info("Deleting identity provider", zap.String("idp_id", idpID))

	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}

	if _, err := s.db.Pool.Exec(ctx, "DELETE FROM identity_providers WHERE id = $1 AND org_id = $2", idpID, org.ID); err != nil {
		return err
	}

	s.logAuditEvent(ctx, "identity", "federation", "identity_provider.deleted", "success",
		actorIDFromContext(ctx), idpID, "identity_provider", nil)
	return nil
}

// GetUserSessions retrieves active sessions for a user
func (s *Service) GetUserSessions(ctx context.Context, userID string) ([]Session, error) {
	s.logger.Debug("Getting sessions for user", zap.String("user_id", userID))
	// Delegates to the session repository (replica read, lag-tolerant).
	return s.sessions.ListByUser(ctx, userID)
}

// TerminateSession terminates a specific session.
//
// The refresh grant used to decide on the refresh token's own row and on the
// revoked_session:<id> marker only, so deleting the session alone left every
// device it was issued to refreshing, with a fresh rotated token each time
// (#992). The grant now also refuses a token whose session row is gone; the
// tokens are still revoked here, because the row is what every other reader
// of oauth_refresh_tokens sees. What the session can still mint is ended
// first; if that cannot be written the session is not deleted, because a
// session reported ended while its refresh tokens work is the defect itself.
func (s *Service) TerminateSession(ctx context.Context, sessionID string) error {
	s.logger.Info("Terminating session", zap.String("session_id", sessionID))
	if err := s.revokeSessionRefreshTokens(ctx, sessionID); err != nil {
		return err
	}
	return s.sessions.Terminate(ctx, sessionID)
}

// revokeSessionRefreshTokens revokes the refresh tokens bound to one session and
// publishes its revoked_session marker. The revocation in the database is the
// guarantee: it holds with Redis down or restarted. The marker is what every
// other path that ends a session publishes, and the refresh grant checks it
// before it reads the token.
func (s *Service) revokeSessionRefreshTokens(ctx context.Context, sessionID string) error {
	// No database (unit tests over a fake session repository): there are no
	// refresh tokens to revoke. Same guard as deprovisionUser.
	if s.db == nil || s.db.Pool == nil {
		return nil
	}
	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}
	if _, err := sessionend.RevokeRefreshTokens(ctx, s.db.Pool, org.ID, []string{sessionID}); err != nil {
		return fmt.Errorf("revoke the session's refresh tokens: %w", err)
	}
	s.publishSessionEnded(ctx, sessionID)
	return nil
}

// publishSessionEnded writes the revoked_session:<id> marker for a session
// whose refresh tokens are already revoked in the database. Best-effort: the
// rows are the guarantee, and a Redis that is down must not undo a session end
// that has happened.
func (s *Service) publishSessionEnded(ctx context.Context, sessionID string) {
	if rdb := s.redis.RevocationDB(); rdb != nil {
		if err := rdb.Set(ctx, "revoked_session:"+sessionID, "1", revokedSessionTTL).Err(); err != nil {
			s.logger.Warn("session ended; its revoked-session marker was not published, "+
				"its refresh tokens are revoked in the database", logsafe.String("session_id", sessionID), zap.Error(err))
			return
		}
		revocation.SignalSessionEnded(ctx, rdb, sessionID)
	}
}

// sessionIDsOfUser lists every session row a user has in orgID, live or not.
func (s *Service) sessionIDsOfUser(ctx context.Context, orgID, userID string) ([]string, error) {
	rows, err := s.db.Pool.Query(ctx,
		`SELECT id::text FROM sessions WHERE user_id = $1 AND org_id = $2`, userID, orgID)
	if err != nil {
		return nil, fmt.Errorf("list the user's sessions: %w", err)
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("list the user's sessions: %w", err)
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// ListGroups retrieves groups with pagination
func (s *Service) ListGroups(ctx context.Context, offset, limit int, search ...string) ([]Group, int, error) {
	s.logger.Debug("Listing groups", zap.Int("offset", offset), zap.Int("limit", limit))

	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, 0, err
	}

	searchQuery := ""
	if len(search) > 0 {
		searchQuery = search[0]
	}

	var total int
	if searchQuery != "" {
		searchPattern := "%" + searchQuery + "%"
		err = s.db.Pool.QueryRow(ctx, "SELECT COUNT(*) FROM groups WHERE (name ILIKE $1 OR description ILIKE $1) AND org_id = $2", searchPattern, org.ID).Scan(&total)
		if err != nil {
			return nil, 0, err
		}
	} else {
		err = s.db.Pool.QueryRow(ctx, "SELECT COUNT(*) FROM groups WHERE org_id = $1", org.ID).Scan(&total)
		if err != nil {
			return nil, 0, err
		}
	}

	var rows interface {
		Next() bool
		Scan(...interface{}) error
		Close()
	}
	if searchQuery != "" {
		searchPattern := "%" + searchQuery + "%"
		rows, err = s.db.Pool.Query(ctx, `
			SELECT g.id, g.name, g.description, g.parent_id, g.allow_self_join, g.require_approval, g.max_members, g.created_at, g.updated_at,
			       COALESCE((SELECT COUNT(*) FROM group_memberships gm WHERE gm.group_id = g.id AND gm.org_id = $1), 0) as member_count,
			       g.external_allowed
			FROM groups g
			WHERE (g.name ILIKE $2 OR g.description ILIKE $2) AND g.org_id = $1
			ORDER BY g.name
			OFFSET $3 LIMIT $4
		`, org.ID, searchPattern, offset, limit)
	} else {
		rows, err = s.db.Pool.Query(ctx, `
			SELECT g.id, g.name, g.description, g.parent_id, g.allow_self_join, g.require_approval, g.max_members, g.created_at, g.updated_at,
			       COALESCE((SELECT COUNT(*) FROM group_memberships gm WHERE gm.group_id = g.id AND gm.org_id = $1), 0) as member_count,
			       g.external_allowed
			FROM groups g
			WHERE g.org_id = $1
			ORDER BY g.name
			OFFSET $2 LIMIT $3
		`, org.ID, offset, limit)
	}
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var groups []Group
	for rows.Next() {
		var dbGroup GroupDB
		if err := rows.Scan(
			&dbGroup.ID, &dbGroup.DisplayName, &dbGroup.Description, &dbGroup.ParentID, &dbGroup.AllowSelfJoin, &dbGroup.RequireApproval, &dbGroup.MaxMembers, &dbGroup.CreatedAt, &dbGroup.UpdatedAt, &dbGroup.MemberCount,
			&dbGroup.ExternalAllowed,
		); err != nil {
			return nil, 0, err
		}
		groups = append(groups, dbGroup.ToGroup())
	}

	return groups, total, nil
}

// GetGroup retrieves a group by ID
func (s *Service) GetGroup(ctx context.Context, groupID string) (*Group, error) {
	s.logger.Debug("Getting group", zap.String("group_id", groupID))
	// Delegates to the group repository (see group_repository.go): tenant-scoped
	// read on the replica, returns ErrGroupNotFound on a miss.
	return s.groups.GetByID(ctx, groupID)
}

// GetGroupMembers retrieves members of a group
func (s *Service) GetGroupMembers(ctx context.Context, groupID string) ([]GroupMember, error) {
	s.logger.Debug("Getting group members", zap.String("group_id", groupID))

	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, err
	}

	rows, err := s.db.Pool.Query(ctx, `
		SELECT u.id, u.username, u.email, u.first_name, u.last_name, gm.joined_at
		FROM users u
		JOIN group_memberships gm ON u.id = gm.user_id
		WHERE gm.group_id = $1 AND gm.org_id = $2
		ORDER BY gm.joined_at
	`, groupID, org.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var members []GroupMember
	for rows.Next() {
		var m GroupMember
		if err := rows.Scan(&m.UserID, &m.Username, &m.Email, &m.FirstName, &m.LastName, &m.JoinedAt); err != nil {
			return nil, err
		}
		members = append(members, m)
	}

	return members, nil
}

// CreateGroup creates a new group
func (s *Service) CreateGroup(ctx context.Context, group *Group) error {
	s.logger.Info("Creating group", zap.String("name", group.GetName()))
	// Persistence in the repository (primary pool); it writes the generated id +
	// timestamps back onto `group`.
	if err := s.groups.Create(ctx, group); err != nil {
		return err
	}
	s.logAuditEvent(ctx, "identity", "group_management", "group.created", "success",
		actorIDFromContext(ctx), group.ID, "group", map[string]interface{}{
			"group_name": group.GetName(),
		})
	return nil
}

// UpdateGroup updates an existing group
func (s *Service) UpdateGroup(ctx context.Context, group *Group) error {
	s.logger.Info("Updating group", zap.String("group_id", group.ID))
	return s.groups.Update(ctx, group)
}

// DeleteGroup deletes a group
func (s *Service) DeleteGroup(ctx context.Context, groupID string) error {
	s.logger.Info("Deleting group", zap.String("group_id", groupID))
	// Repo removes memberships then the group row (primary pool), and returns
	// who lost a membership -- deleting a group is a mass removal, and a path
	// that cuts by PREDICATE has no identity to revoke unless it says which
	// rows it took. Same fix as DeleteRole.
	members, err := s.groups.Delete(ctx, groupID)
	if err != nil {
		return err
	}
	// After the delete, never inside it: the repository has no Redis and the
	// marker must not be written for access a failure would have left in place.
	s.revokeAfterRoleLoss(ctx, "identity.DeleteGroup", members...)
	s.logAuditEvent(ctx, "identity", "group_management", "group.deleted", "success",
		actorIDFromContext(ctx), groupID, "group", nil)
	return nil
}

// AddGroupMember adds a user to a group
func (s *Service) AddGroupMember(ctx context.Context, groupID, userID string) error {
	s.logger.Info("Adding member to group", zap.String("group_id", groupID), zap.String("user_id", userID))

	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}

	// Check if group exists (GetGroup scopes to the caller's org, so a
	// group in another org reads as not-found here).
	_, err = s.GetGroup(ctx, groupID)
	if err != nil {
		return fmt.Errorf("group not found: %w", err)
	}

	// Check if user exists
	_, err = s.GetUser(ctx, userID)
	if err != nil {
		return fmt.Errorf("user not found: %w", err)
	}

	// Use a single atomic query that checks the member limit and inserts in one step,
	// avoiding the TOCTOU race between counting members and inserting.
	//
	// A membership whose window has ended (v224) is not one: the expiry sweep
	// deletes the row within a minute, and until then adding the user again
	// takes the row over as a standing membership, rather than answering that
	// they are already a member. Nor does it count against the cap.
	result, err := s.db.Pool.Exec(ctx, `
		INSERT INTO group_memberships (group_id, user_id, joined_at, org_id)
		SELECT $1, $2, NOW(), $3
		WHERE (
			SELECT COUNT(*) FROM group_memberships WHERE group_id = $1 AND org_id = $3
			   AND (expires_at IS NULL OR expires_at > NOW())
		) < COALESCE(
			(SELECT max_members FROM groups WHERE id = $1 AND org_id = $3),
			2147483647
		)
		ON CONFLICT (user_id, group_id) DO UPDATE SET joined_at = NOW(), expires_at = NULL
		 WHERE group_memberships.org_id = $3
		   AND group_memberships.expires_at IS NOT NULL AND group_memberships.expires_at <= NOW()
	`, groupID, userID, org.ID)
	if err != nil {
		return fmt.Errorf("failed to add member: %w", err)
	}

	if result.RowsAffected() == 0 {
		// Check why the insert didn't happen: either already a member or limit reached
		var exists bool
		err = s.db.Pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM group_memberships WHERE group_id = $1 AND user_id = $2 AND org_id = $3
			AND (expires_at IS NULL OR expires_at > NOW()))`, groupID, userID, org.ID).Scan(&exists)
		if err != nil {
			return err
		}
		if exists {
			return ErrAlreadyGroupMember
		}
		return ErrGroupMemberLimit
	}

	// Group membership is how most privilege is granted in practice — roles
	// attach to groups, so this is a privilege change even though no role id
	// appears in it.
	s.logAuditEvent(ctx, "identity", "group_management", "group.member_added", "success",
		actorIDFromContext(ctx), userID, "user", map[string]interface{}{
			"group_id": groupID,
		})
	s.claimsChanged(ctx, "identity.AddGroupMember", userID)
	return nil
}

// RemoveGroupMember removes a user from a group
func (s *Service) RemoveGroupMember(ctx context.Context, groupID, userID string) error {
	s.logger.Info("Removing member from group", zap.String("group_id", groupID), zap.String("user_id", userID))

	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}

	result, err := s.db.Pool.Exec(ctx, `
		DELETE FROM group_memberships WHERE group_id = $1 AND user_id = $2 AND org_id = $3
	`, groupID, userID, org.ID)

	if err != nil {
		return err
	}

	if result.RowsAffected() == 0 {
		return ErrNotGroupMember
	}

	// "groups" is a claim on the token, built from group_memberships at
	// issuance, so the membership row going away stops only the NEXT login: a
	// token issued a minute ago still asserts the group. Only on an actual
	// removal -- RowsAffected is 0 above, and the early return means we never
	// cut somebody who was not a member.
	s.revokeAfterRoleLoss(ctx, "identity.RemoveGroupMember", userID)

	s.logAuditEvent(ctx, "identity", "group_management", "group.member_removed", "success",
		actorIDFromContext(ctx), userID, "user", map[string]interface{}{
			"group_id": groupID,
		})
	return nil
}

// SearchUsers searches for users by username or email
func (s *Service) SearchUsers(ctx context.Context, query string, limit int) ([]User, error) {
	s.logger.Debug("Searching users", zap.String("query", query))

	if limit <= 0 || limit > 50 {
		limit = 20
	}

	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, err
	}

	searchPattern := "%" + query + "%"
	rows, err := s.db.Pool.Query(ctx, `
		SELECT id, username, email, COALESCE(first_name, ''), COALESCE(last_name, ''), enabled, email_verified,
		       created_at, updated_at, last_login_at, password_changed_at,
		       password_must_change, failed_login_count, last_failed_login_at, locked_until
		FROM users
		WHERE (username ILIKE $1 OR email ILIKE $1 OR first_name ILIKE $1 OR last_name ILIKE $1)
		  AND org_id = $2
		ORDER BY username
		LIMIT $3
	`, searchPattern, org.ID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var users []User
	for rows.Next() {
		var dbUser UserDB
		if err := rows.Scan(
			&dbUser.ID, &dbUser.Username, &dbUser.Email, &dbUser.FirstName, &dbUser.LastName,
			&dbUser.Enabled, &dbUser.EmailVerified, &dbUser.CreatedAt, &dbUser.UpdatedAt, &dbUser.LastLoginAt,
			&dbUser.PasswordChangedAt, &dbUser.PasswordMustChange, &dbUser.FailedLoginCount,
			&dbUser.LastFailedLoginAt, &dbUser.LockedUntil,
		); err != nil {
			return nil, err
		}
		users = append(users, dbUser.ToUser())
	}

	return users, nil
}

// GetGroupMembersPaginated retrieves members of a group with pagination and search
func (s *Service) GetGroupMembersPaginated(ctx context.Context, groupID string, search string, offset, limit int) ([]GroupMember, int, error) {
	s.logger.Debug("Getting group members paginated", zap.String("group_id", groupID))

	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, 0, err
	}

	// Get total count. Membership rows are scoped by gm.org_id so the
	// count only reflects members within the caller's org.
	var total int
	countQuery := `
		SELECT COUNT(*) FROM users u
		JOIN group_memberships gm ON u.id = gm.user_id
		WHERE gm.group_id = $1 AND gm.org_id = $2
	`
	countArgs := []interface{}{groupID, org.ID}

	if search != "" {
		countQuery += ` AND (u.username ILIKE $3 OR u.email ILIKE $3 OR u.first_name ILIKE $3 OR u.last_name ILIKE $3)`
		countArgs = append(countArgs, "%"+search+"%")
	}

	err = s.db.Pool.QueryRow(ctx, countQuery, countArgs...).Scan(&total)
	if err != nil {
		return nil, 0, err
	}

	// Get members
	query := `
		SELECT u.id, u.username, u.email, u.first_name, u.last_name, gm.joined_at
		FROM users u
		JOIN group_memberships gm ON u.id = gm.user_id
		WHERE gm.group_id = $1 AND gm.org_id = $2
	`
	args := []interface{}{groupID, org.ID}

	if search != "" {
		query += ` AND (u.username ILIKE $3 OR u.email ILIKE $3 OR u.first_name ILIKE $3 OR u.last_name ILIKE $3)`
		args = append(args, "%"+search+"%")
		query += ` ORDER BY gm.joined_at DESC OFFSET $4 LIMIT $5`
		args = append(args, offset, limit)
	} else {
		query += ` ORDER BY gm.joined_at DESC OFFSET $3 LIMIT $4`
		args = append(args, offset, limit)
	}

	rows, err := s.db.Pool.Query(ctx, query, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var members []GroupMember
	for rows.Next() {
		var m GroupMember
		if err := rows.Scan(&m.UserID, &m.Username, &m.Email, &m.FirstName, &m.LastName, &m.JoinedAt); err != nil {
			return nil, 0, err
		}
		members = append(members, m)
	}

	return members, total, nil
}

// GetSubgroups retrieves subgroups of a parent group
func (s *Service) GetSubgroups(ctx context.Context, parentID string) ([]Group, error) {
	s.logger.Debug("Getting subgroups", zap.String("parent_id", parentID))

	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, err
	}

	rows, err := s.db.Pool.Query(ctx, `
		SELECT g.id, g.name, g.description, g.parent_id, g.allow_self_join, g.require_approval, g.max_members, g.created_at, g.updated_at,
		       COALESCE((SELECT COUNT(*) FROM group_memberships gm WHERE gm.group_id = g.id AND gm.org_id = $2), 0) as member_count,
		       g.external_allowed
		FROM groups g
		WHERE g.parent_id = $1 AND g.org_id = $2
		ORDER BY g.name
	`, parentID, org.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var groups []Group
	for rows.Next() {
		var dbGroup GroupDB
		if err := rows.Scan(
			&dbGroup.ID, &dbGroup.DisplayName, &dbGroup.Description, &dbGroup.ParentID, &dbGroup.AllowSelfJoin, &dbGroup.RequireApproval, &dbGroup.MaxMembers, &dbGroup.CreatedAt, &dbGroup.UpdatedAt, &dbGroup.MemberCount,
			&dbGroup.ExternalAllowed,
		); err != nil {
			return nil, err
		}
		groups = append(groups, dbGroup.ToGroup())
	}

	return groups, nil
}

// CreateSession creates a new user session
func (s *Service) CreateSession(ctx context.Context, userID, clientID, ipAddress, userAgent string, sessionDuration time.Duration) (*Session, error) {
	s.logger.Info("Creating session", zap.String("user_id", userID), zap.String("client_id", clientID))

	now := time.Now()
	session := &Session{
		UserID:     userID,
		ClientID:   clientID,
		IPAddress:  ipAddress,
		UserAgent:  userAgent,
		StartedAt:  now,
		LastSeenAt: now,
		ExpiresAt:  now.Add(sessionDuration),
	}
	// Persistence in the repository (primary); it fills in the generated id.
	if err := s.sessions.Create(ctx, session); err != nil {
		return nil, err
	}
	return session, nil
}

// UpdateSessionActivity updates the last seen time for a session
func (s *Service) UpdateSessionActivity(ctx context.Context, sessionID string) error {
	s.logger.Debug("Updating session activity", zap.String("session_id", sessionID))
	// Repo write (primary). Legacy contract: missing/revoked/expired -> error.
	if err := s.sessions.UpdateActivity(ctx, sessionID); err != nil {
		if errors.Is(err, ErrSessionNotFound) {
			return fmt.Errorf("session not found or is revoked/expired")
		}
		return err
	}
	return nil
}

// UpdateSessionActivityWithin is UpdateSessionActivity for a session that
// follows a native client's own lifetime: expires_at slides forward by window
// (the client's refresh-token lifetime) instead of the browser's 24 hours. A
// window <= 0 is the default sliding window.
func (s *Service) UpdateSessionActivityWithin(ctx context.Context, sessionID string, window time.Duration) error {
	if err := s.sessions.UpdateActivityWithin(ctx, sessionID, window); err != nil {
		if errors.Is(err, ErrSessionNotFound) {
			return fmt.Errorf("session not found or is revoked/expired")
		}
		return err
	}
	return nil
}

// IsSessionValid checks if a session is not revoked and not expired
func (s *Service) IsSessionValid(ctx context.Context, sessionID string) (bool, error) {
	// Repo reads the PRIMARY here (security-critical read-after-write): a
	// just-revoked session must not read as valid off a lagging replica.
	valid, err := s.sessions.IsValid(ctx, sessionID)
	if errors.Is(err, ErrSessionNotFound) {
		// Preserve the legacy contract: a missing session returned the raw
		// pgx.ErrNoRows-derived error to the caller. Surface a non-nil error so
		// callers still treat it as "not valid".
		return false, err
	}
	return valid, err
}

// CountActiveSessions returns the number of active (non-revoked, non-expired) sessions for a user
func (s *Service) CountActiveSessions(ctx context.Context, userID string) (int, error) {
	return s.sessions.CountActive(ctx, userID)
}

// passwordChangeRevokeReason is what a session a password change ended says in
// sessions.revoke_reason, which the console's session list shows.
const passwordChangeRevokeReason = "password_changed"

// RevokeUserSessionsOnPasswordChange ends a user's sessions after their
// password changed somewhere this service does not write it: in the directory,
// for an LDAP or Active Directory account. Every session ends, or every one
// but keepSessionID when it is not empty. The paths that write the password
// here end the sessions in the transaction that writes it (writePassword,
// handleResetPassword); this runs the same statements in a transaction of its
// own.
//
// It used to have no caller, and it ended the session making the change along
// with the rest.
func (s *Service) RevokeUserSessionsOnPasswordChange(ctx context.Context, userID, keepSessionID string) error {
	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}
	tx, err := s.db.Pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// The user must be this tenant's. The statements below are scoped to it
	// and would match nothing for another tenant's user, but the access-token
	// cutoff that follows the commit is keyed by user id alone.
	var one int
	if err := tx.QueryRow(ctx,
		`SELECT 1 FROM users WHERE id = $1 AND org_id = $2`, userID, org.ID).Scan(&one); err != nil {
		return fmt.Errorf("user is not in this organization: %w", err)
	}
	ended, err := endSessionsOnPasswordChange(ctx, tx, org.ID, userID, keepSessionID)
	if err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	s.afterPasswordChangeEndedSessions(ctx, userID, ended)
	return nil
}

// endSessionsOnPasswordChange ends a user's sessions inside tx, the transaction
// that records the new password: every one of them, or every one but
// keepSessionID. It returns the sessions it ended, whose markers the caller
// publishes once tx has committed.
//
// The refresh tokens are revoked and the rows marked. The refresh grant would
// refuse a token of a revoked session on its own, but only a token bound to a
// session: the revocation covers every refresh token of the user but the kept
// session's, including the ones bound to no session, which the device
// authorization grant issues. A credential minted under the old password is
// not the user's to keep once it has changed. The rows are marked so the
// Sessions pages and single sign-on stop offering them.
func endSessionsOnPasswordChange(ctx context.Context, tx pgx.Tx, orgID, userID, keepSessionID string) ([]string, error) {
	rows, err := tx.Query(ctx, `
		SELECT id::text FROM sessions
		 WHERE user_id = $1 AND org_id = $2 AND (revoked IS NULL OR revoked = false)
		   AND id::text <> $3`, userID, orgID, keepSessionID)
	if err != nil {
		return nil, fmt.Errorf("list the sessions to end: %w", err)
	}
	var ended []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, fmt.Errorf("list the sessions to end: %w", err)
		}
		ended = append(ended, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list the sessions to end: %w", err)
	}

	// The relying parties these sessions reached are told through
	// backchannel_logout_pending (internal/common/sessionend), captured
	// before the rows are revoked.
	if err := sessionend.ForSessions(ctx, tx, orgID, ended); err != nil {
		return nil, err
	}
	if _, err := sessionend.RevokeUserRefreshTokens(ctx, tx, orgID, userID, keepSessionID); err != nil {
		return nil, err
	}
	if len(ended) > 0 {
		if _, err := tx.Exec(ctx, `
			UPDATE sessions SET revoked = true, revoked_at = NOW(), revoke_reason = $3
			 WHERE org_id = $1 AND id::text = ANY($2)`, orgID, ended, passwordChangeRevokeReason); err != nil {
			return nil, fmt.Errorf("mark the sessions revoked: %w", err)
		}
	}
	return ended, nil
}

// afterPasswordChangeEndedSessions runs once the password change has
// committed: it publishes the marker of every session the change ended and
// cuts the user's outstanding access tokens.
//
// The cutoff is per user. /oauth/userinfo and /oauth/introspect honour the
// per-user cutoff and the per-token blacklist and nothing per session, so
// there is no way to cut the other sessions' access tokens and leave the kept
// session's standing. The kept session's client gets a new one on its next
// refresh, which its refresh token still allows; the identity and admin APIs
// the console calls do not read the cutoff at all. Leaving the other devices'
// access tokens answering for the rest of their lifetime would be the larger
// harm.
//
// Best-effort, like every sever path's Redis writes: the password has changed
// and the refresh tokens are revoked in the database, and a Redis that is down
// must not turn that into a failure.
func (s *Service) afterPasswordChangeEndedSessions(ctx context.Context, userID string, ended []string) {
	for _, id := range ended {
		s.publishSessionEnded(ctx, id)
	}
	if rdb := s.redis.RevocationDB(); rdb != nil {
		if err := revocation.RevokeUserTokens(ctx, rdb, userID); err != nil {
			s.logger.Error("password changed, but the user's outstanding access tokens were not revoked",
				logsafe.String("user_id", userID), zap.Error(err))
		}
	}
	s.logger.Info("password change ended sessions",
		logsafe.String("user_id", userID), zap.Int("sessions_ended", len(ended)))
}

// RecordFailedLogin records a failed login attempt for account lockout.
//
// The counter is incremented in the database, not in Go. This used to SELECT
// failed_login_count, add one in memory, and UPDATE it back. Two failed
// attempts arriving together both read the same value and both wrote the same
// value, so the pair counted as one — and an attacker running attempts in
// parallel got materially more than the threshold before the account locked.
// Lockout is the control that makes password guessing expensive; a counter that
// undercounts under exactly the conditions an attacker creates is not a control.
//
// The single UPDATE below increments and decides the lockout in one statement,
// so concurrent attempts serialize on the row and every one of them counts.
func (s *Service) RecordFailedLogin(ctx context.Context, username string) error {
	return s.recordFailedLogin(ctx, failedLoginIncrementByUsername, username)
}

// recordFailedLoginForUser applies the same control keyed by user id.
//
// AuthenticateUser resolves the account with `username = $1 OR email = $1`, so
// it cannot re-key the increment on username: a user who logs in with their
// email address would update zero rows and never accumulate failures. It has
// the id already, so it increments by id.
func (s *Service) recordFailedLoginForUser(ctx context.Context, userID string) error {
	return s.recordFailedLogin(ctx, failedLoginIncrementByID, userID)
}

// The two statements differ only in which column identifies the row. Both are
// written out in full rather than assembled, so the org_id predicate stays
// visible to tools/orgscope in a literal it can read.
const (
	// failed_login_count + 1 is evaluated by Postgres against the current row
	// under the UPDATE's row lock, so no increment can be lost. locked_until is
	// set in the same statement from that same post-increment value.
	failedLoginIncrementByUsername = `
		UPDATE users
		SET failed_login_count   = failed_login_count + 1,
		    last_failed_login_at = NOW(),
		    locked_until = CASE
		        WHEN failed_login_count + 1 >= $3 THEN NOW() + $4::interval
		        ELSE locked_until
		    END
		WHERE username = $1 AND org_id = $2
		RETURNING id, failed_login_count, locked_until`

	failedLoginIncrementByID = `
		UPDATE users
		SET failed_login_count   = failed_login_count + 1,
		    last_failed_login_at = NOW(),
		    locked_until = CASE
		        WHEN failed_login_count + 1 >= $3 THEN NOW() + $4::interval
		        ELSE locked_until
		    END
		WHERE id = $1 AND org_id = $2
		RETURNING id, failed_login_count, locked_until`
)

func (s *Service) recordFailedLogin(ctx context.Context, query, subject string) error {
	s.logger.Info("Recording failed login", zap.String("subject", logsafe.Clean(subject)))

	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}

	maxFailures, lockoutDuration := s.lockoutPolicy(ctx)

	var userID string
	var failures int
	var lockedUntil *time.Time
	if err := s.db.Pool.QueryRow(ctx, query,
		subject, org.ID, maxFailures, lockoutDuration.String()).Scan(&userID, &failures, &lockedUntil); err != nil {
		return err
	}

	if lockedUntil != nil && failures >= maxFailures {
		s.logger.Warn("Account locked due to failed login attempts",
			zap.String("subject", logsafe.Clean(subject)), zap.Int("failures", failures))
	}
	// user.locked, on the attempt that crosses the threshold and not on the
	// ones after it: while an account stays locked every further attempt still
	// increments the counter, so `>= maxFailures` would send the same event on
	// every retry and an operator's integration would see a lockout storm where
	// there was one lockout. This event type was declared and never published by
	// anything, so there is no existing subscriber whose expectations this
	// changes.
	if failures == maxFailures && lockedUntil != nil {
		s.emitAccountLocked(ctx, userID, failures)
	}
	return nil
}

// lockoutPolicy reads the lockout threshold and duration the operator set on
// the console's Security tab, falling back to defaults when unset.
//
// Until v1.34.0 this read two system_settings rows keyed
// 'failed_login_lockout_threshold' and 'failed_login_lockout_duration'.
// Nothing has ever written a row under either key: the console stores
// "Max failed logins" and "Lockout duration" as security.max_failed_logins and
// security.lockout_duration inside the single 'system' document. Both queries
// therefore returned no rows on every install, and the lockout ran on the
// hardcoded 5 attempts / 15 minutes regardless of what the operator saved --
// a setting that displayed without taking effect.
func (s *Service) lockoutPolicy(ctx context.Context) (maxFailures int, lockout time.Duration) {
	maxFailures = 5
	lockoutMinutes := 15

	if settings, err := syssettings.Load(ctx, s.db.Pool); err == nil {
		if v := settings.Security.MaxFailedLogins; v > 0 {
			maxFailures = v
		}
		if v := settings.Security.LockoutDuration; v > 0 {
			lockoutMinutes = v
		}
	}
	return maxFailures, time.Duration(lockoutMinutes) * time.Minute
}

// ClearFailedLogins clears failed login attempts (on successful login)
func (s *Service) ClearFailedLogins(ctx context.Context, username string) error {
	s.logger.Debug("Clearing failed logins", zap.String("username", username))

	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}

	_, err = s.db.Pool.Exec(ctx, `
		UPDATE users
		SET failed_login_count = 0, last_failed_login_at = NULL, locked_until = NULL
		WHERE username = $1 AND org_id = $2
	`, username, org.ID)

	return err
}

// IsAccountLocked checks if a user account is currently locked
func (s *Service) IsAccountLocked(ctx context.Context, username string) (bool, error) {
	org, err := orgctx.From(ctx)
	if err != nil {
		return false, err
	}

	var lockedUntil *time.Time
	err = s.db.Pool.QueryRow(ctx, `
		SELECT locked_until FROM users WHERE username = $1 AND org_id = $2
	`, username, org.ID).Scan(&lockedUntil)

	if err != nil {
		return false, err
	}

	if lockedUntil != nil && time.Now().Before(*lockedUntil) {
		return true, nil
	}

	return false, nil
}

// publicBaseURL returns the externally reachable origin of the end-user web
// app, for links mailed to users (password reset, verification, invitation).
//
// These links used to be built as "http://localhost:3000" or
// "http://localhost:<this service's port>". Both are wrong outside a developer
// laptop, and the second is wrong even there: it points at the API listener
// rather than the browser app, so the recipient lands on a JSON 404. Password
// reset, email verification and invitations were therefore non-functional in
// any real deployment.
//
// The trailing slash is trimmed so callers can concatenate a rooted path
// without producing a double slash.
func (s *Service) publicBaseURL() string {
	if s.cfg != nil && s.cfg.PublicBaseURL != "" {
		return strings.TrimRight(s.cfg.PublicBaseURL, "/")
	}
	// Only reachable when a Service is built with a zero config (tests); the
	// real default comes from config.Load.
	return "http://localhost:3000"
}

// UpdatePassword is a user changing their own password. It enforces the
// policy, and it ends every other session the user holds: keepSessionID, the
// session the change was made from, is the one that survives. An empty
// keepSessionID keeps none.
func (s *Service) UpdatePassword(ctx context.Context, userID, newPassword, keepSessionID string) error {
	s.logger.Info("Updating password", zap.String("user_id", userID))

	ended, changed, err := s.writePassword(ctx, userID, newPassword, keepSessionID, false)
	if err != nil || !changed {
		return err
	}
	s.logAuditEvent(ctx, "identity", "security", "user.password_changed", "success",
		actorIDFromContext(ctx), userID, "user", map[string]interface{}{"sessions_ended": len(ended)})
	return nil
}

// writePassword enforces the policy, stores the new hash and, in the same
// transaction, ends the sessions the change ends (endSessionsOnPasswordChange):
// either both happen or neither does. It reports changed=false, and ends
// nothing, when no user with that id exists in the caller's organization. A
// temporary password is good for one sign-in, which asks for another.
func (s *Service) writePassword(ctx context.Context, userID, password, keepSessionID string, temporary bool) (ended []string, changed bool, err error) {
	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, false, err
	}
	var username, address string
	if err := s.db.Pool.QueryRow(ctx,
		"SELECT COALESCE(username, ''), COALESCE(email, '') FROM users WHERE id = $1 AND org_id = $2", userID, org.ID,
	).Scan(&username, &address); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, false, fmt.Errorf("read the account: %w", err)
	}
	if err := s.CheckNewPassword(ctx, password, username, address); err != nil {
		return nil, false, err
	}
	hash, err := pwhash.Hash(password)
	if err != nil {
		return nil, false, fmt.Errorf("failed to hash password: %w", err)
	}

	tx, err := s.db.Pool.Begin(ctx)
	if err != nil {
		return nil, false, fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	tag, err := tx.Exec(ctx, `
		UPDATE users
		SET password_hash = $2, password_changed_at = $3, password_must_change = $5
		WHERE id = $1 AND org_id = $4
	`, userID, hash, time.Now(), org.ID, temporary)
	if err != nil {
		return nil, false, err
	}
	if tag.RowsAffected() == 0 {
		return nil, false, nil
	}
	if ended, err = endSessionsOnPasswordChange(ctx, tx, org.ID, userID, keepSessionID); err != nil {
		return nil, false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, false, fmt.Errorf("commit: %w", err)
	}
	s.afterPasswordChangeEndedSessions(ctx, userID, ended)
	return ended, true, nil
}

// CheckPasswordExpiry checks if a user's password has expired
func (s *Service) CheckPasswordExpiry(ctx context.Context, userID string) (bool, error) {
	var passwordChangedAt *time.Time
	var mustChange bool

	org, err := orgctx.From(ctx)
	if err != nil {
		return false, err
	}

	err = s.db.Pool.QueryRow(ctx, `
		SELECT password_changed_at, password_must_change FROM users WHERE id = $1 AND org_id = $2
	`, userID, org.ID).Scan(&passwordChangedAt, &mustChange)

	if err != nil {
		return false, err
	}

	// If must_change is set, password has expired
	if mustChange {
		return true, nil
	}

	// Check if password is older than 90 days
	if passwordChangedAt != nil {
		expiryDuration := 90 * 24 * time.Hour // 90 days
		if time.Since(*passwordChangedAt) > expiryDuration {
			return true, nil
		}
	}

	return false, nil
}

// ErrInvalidCredentials is returned when username or password is incorrect
var ErrInvalidCredentials = errors.New("invalid username or password")

// ErrAccountLocked is returned when the user account is locked
var ErrAccountLocked = errors.New("account is locked")

// ErrAccountDisabled is returned when the user account is disabled
var ErrAccountDisabled = errors.New("account is disabled")

// AuthenticateUser verifies username and password credentials
func (s *Service) AuthenticateUser(ctx context.Context, username, password string) (*User, error) {
	s.logger.Info("Authenticating user", zap.String("username", username))

	// The org is resolved (from subdomain/JWT/default) before the
	// request reaches here, so authentication is scoped to the
	// caller's tenant: the same username/email may exist in other
	// orgs, and they must not satisfy a login against this one.
	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, err
	}

	var userID, passwordHash, storedUsername string
	var enabled bool
	var lockedUntil *time.Time
	var source *string
	var directoryID *string
	var userType, accountStatus string
	var accountExpiresAt *time.Time

	// failed_login_count is deliberately not read here. It used to be, so the
	// count could be incremented in Go and written back — the lost-update shape
	// that let parallel guesses share a single increment. The count now only
	// ever changes inside the UPDATE that reads it.
	//
	// Find the account the typed identifier names (username, email or the
	// directory's mail address; case-insensitive, trimmed; see
	// resolveLoginUser), then read it by id.
	resolvedID, _, rerr := s.resolveLoginUser(ctx, org.ID, username)
	if rerr != nil {
		if errors.Is(rerr, errAmbiguousLoginIdentifier) {
			s.logAuditEvent(ctx, "identity", "authentication", "user.login_denied", "failure",
				"", "", "user", map[string]interface{}{
					"username": logsafe.Clean(username),
					"reason":   "ambiguous_identifier",
				})
			return nil, ErrInvalidCredentials
		}
		if errors.Is(rerr, ErrInvalidCredentials) {
			s.logger.Debug("User not found", zap.String("username", logsafe.Clean(username)))
			return nil, ErrInvalidCredentials
		}
		return nil, rerr
	}
	err = s.db.Pool.QueryRow(ctx, `
		SELECT id, username, password_hash, enabled, locked_until, source, directory_id,
		       user_type, account_status, account_expires_at
		FROM users
		WHERE id = $1 AND org_id = $2
	`, resolvedID, org.ID).Scan(&userID, &storedUsername, &passwordHash, &enabled, &lockedUntil, &source, &directoryID,
		&userType, &accountStatus, &accountExpiresAt)
	if err != nil {
		s.logger.Debug("User not found", zap.String("username", logsafe.Clean(username)))
		return nil, ErrInvalidCredentials
	}

	// Check if account is disabled
	if !enabled {
		s.logger.Warn("Login attempt on disabled account", zap.String("username", username))
		// Not counted against the lockout — the account is already closed, and
		// counting would let anyone keep a disabled account's counter pinned.
		// It is still audited: repeated attempts on a disabled account are a
		// signal worth seeing.
		s.logAuditEvent(ctx, "identity", "authentication", "user.login_denied", "failure",
			userID, userID, "user", map[string]interface{}{
				"username": logsafe.Clean(username),
				"reason":   "account_disabled",
			})
		return nil, ErrAccountDisabled
	}

	// An external (vendor) account signs in only while it is active and before
	// its expiry. users.enabled already refuses the suspended, expired and
	// disabled ones and an invitation still waiting for its second factor; the
	// expiry is checked here as well so an account does not outlive its date
	// by the length of a sweep interval.
	if userType == "external" {
		reason := ""
		switch {
		case accountStatus != "active":
			reason = "external_" + accountStatus
		case accountExpiresAt != nil && !time.Now().Before(*accountExpiresAt):
			reason = "external_expired"
		}
		if reason != "" {
			s.logAuditEvent(ctx, "identity", "authentication", "user.login_denied", "failure",
				userID, userID, "user", map[string]interface{}{
					"username": logsafe.Clean(username),
					"reason":   reason,
				})
			return nil, ErrAccountDisabled
		}
	}

	// Check if account is locked
	if lockedUntil != nil && time.Now().Before(*lockedUntil) {
		s.logger.Warn("Login attempt on locked account", zap.String("username", username))
		s.logAuditEvent(ctx, "identity", "authentication", "user.login_denied", "failure",
			userID, userID, "user", map[string]interface{}{
				"username":     logsafe.Clean(username),
				"reason":       "account_locked",
				"locked_until": lockedUntil.UTC().Format(time.RFC3339),
			})
		return nil, ErrAccountLocked
	}

	// Check if user is from a directory — authenticate against directory
	if source != nil && (*source == "ldap" || *source == "active_directory") && directoryID != nil && s.directoryService != nil {
		s.logger.Debug("Authenticating directory user", zap.String("username", username), zap.String("source", *source), zap.String("directory_id", *directoryID))

		// The directory knows the account by its own name, which is what the
		// sync stored as users.username (sAMAccountName / uid), not by whatever
		// address the person typed to find it.
		if err := s.directoryService.AuthenticateUser(ctx, *directoryID, storedUsername, password); err != nil {
			s.onFailedLogin(ctx, userID, username, "directory_rejected")
			s.logger.Debug("Directory authentication failed", zap.String("username", username), zap.Error(err))
			return nil, ErrInvalidCredentials
		}
	} else if source != nil && *source == "azure_ad" {
		// Azure AD users must use SSO — cannot authenticate with username/password
		s.logger.Debug("Azure AD user attempted password login", zap.String("username", username))
		return nil, fmt.Errorf("this account uses Azure AD single sign-on")
	} else {
		// Local user — verify the stored password. Argon2id for anything written
		// since the switch, bcrypt for credentials not yet upgraded.
		if passwordHash == "" {
			s.logger.Debug("User has no password set", zap.String("username", username))
			return nil, ErrInvalidCredentials
		}

		s.logger.Debug("Comparing password", zap.String("username", username))

		ok, needsRehash, verr := pwhash.Verify(passwordHash, password)
		if verr != nil {
			// An unreadable stored hash is an operational fault, not a wrong
			// password. Logging it as a failed login would bury it in noise, so
			// it is recorded distinctly — the login still fails closed.
			s.logger.Error("Stored password hash is unreadable",
				zap.String("user_id", logsafe.Clean(userID)), zap.Error(verr))
			s.onFailedLogin(ctx, userID, username, "unreadable_hash")
			return nil, ErrInvalidCredentials
		}
		if !ok {
			s.onFailedLogin(ctx, userID, username, "bad_password")
			s.logger.Debug("Invalid password", zap.String("username", logsafe.Clean(username)))
			return nil, ErrInvalidCredentials
		}
		if needsRehash {
			// Login is the only moment the plaintext is available, so it is the
			// only place an existing credential can be upgraded. Best-effort: a
			// failure here must never turn a valid login into a rejected one, so
			// it is logged and the login proceeds on the old hash.
			s.upgradePasswordHash(ctx, userID, org.ID, password, passwordHash)
		}
	}

	// Reset failed login count and update last login. The pre-reset values
	// are returned in the same statement (B7.4) so the adaptive risk engine
	// scores this login against the failures that preceded it and the
	// previous sign-in time, instead of the zeros this UPDATE just wrote.
	now := time.Now()
	var priorFailed int
	var priorLastLogin *time.Time
	err = s.db.Pool.QueryRow(ctx, `
		UPDATE users u
		SET failed_login_count = 0, last_login_at = $2, locked_until = NULL
		FROM (SELECT failed_login_count, last_login_at FROM users WHERE id = $1 AND org_id = $3) prev
		WHERE u.id = $1 AND u.org_id = $3
		RETURNING prev.failed_login_count, prev.last_login_at
	`, userID, now, org.ID).Scan(&priorFailed, &priorLastLogin)
	if err != nil {
		s.logger.Error("Failed to update login stats", zap.Error(err))
	}

	s.logAuditEvent(ctx, "identity", "authentication", "user.login_succeeded", "success",
		userID, userID, "user", map[string]interface{}{
			"username": logsafe.Clean(username),
		})

	// Return full user object
	u, gerr := s.GetUser(ctx, userID)
	if gerr == nil && u != nil && err == nil {
		u.PriorFailedLoginCount = priorFailed
		u.PriorLastLoginAt = priorLastLogin
		u.HasPriorLoginStats = true
	}
	return u, gerr
}

// upgradePasswordHash re-hashes a verified password under the current scheme
// and stores it, so a credential moves off bcrypt the first time its owner logs
// in rather than only when they next change it.
//
// Deliberately best-effort and non-fatal: the user has already authenticated,
// and failing their login because a background upgrade could not be written
// would turn a hardening step into an outage. The write is guarded on the hash
// we just verified, so two concurrent logins cannot clobber a password that was
// changed in between.
func (s *Service) upgradePasswordHash(ctx context.Context, userID, orgID, password, verifiedHash string) {
	next, err := pwhash.Hash(password)
	if err != nil {
		s.logger.Warn("Could not re-hash password for upgrade",
			zap.String("user_id", logsafe.Clean(userID)), zap.Error(err))
		return
	}
	// Compare-and-swap on the exact hash we just verified. If the password was
	// changed between that check and this write — by the user elsewhere, or by an
	// admin reset — the WHERE misses and the new credential survives. Re-reading
	// the row here instead would reintroduce the race it is meant to close.
	//
	// password_changed_at is left alone: the credential has not changed, only its
	// storage, and moving the timestamp would silently extend the account's
	// password-expiry clock.
	if _, err := s.db.Pool.Exec(ctx, `
		UPDATE users SET password_hash = $2
		WHERE id = $1 AND org_id = $3 AND password_hash = $4
	`, userID, next, orgID, verifiedHash); err != nil {
		s.logger.Warn("Could not store upgraded password hash",
			zap.String("user_id", logsafe.Clean(userID)), zap.Error(err))
	}
}

// onFailedLogin applies the lockout counter and leaves an audit trail for a
// rejected login.
//
// The counter used to be maintained by a second, private implementation that
// read failed_login_count in AuthenticateUser, added one in Go, and wrote it
// back. That is the lost-update race the exported RecordFailedLogin was written
// to remove — but nothing on the live login path ever called the fixed version,
// so the fix sat unreachable while every real login kept using the racy copy.
// There is one implementation now.
func (s *Service) onFailedLogin(ctx context.Context, userID, username, reason string) {
	if err := s.recordFailedLoginForUser(ctx, userID); err != nil {
		s.logger.Error("Failed to record failed login",
			zap.String("user_id", logsafe.Clean(userID)), zap.Error(err))
	}
	s.logAuditEvent(ctx, "identity", "authentication", "user.login_failed", "failure",
		userID, userID, "user", map[string]interface{}{
			"username": logsafe.Clean(username),
			"reason":   reason,
		})
}

// SetPassword sets a user's password on an administrator's authority, the
// set-password route. It enforces the policy, and it ends every session the
// user holds: a password is set for someone because theirs is lost or no
// longer trusted, and a session opened under it is not trusted either. A user
// changing their own password goes through UpdatePassword, which keeps the
// session the change was made from. temporary makes the next sign-in with it
// ask for a new one (MustChangePassword).
func (s *Service) SetPassword(ctx context.Context, userID string, password string, temporary bool) error {
	s.logger.Info("Setting password", zap.String("user_id", userID))

	ended, changed, err := s.writePassword(ctx, userID, password, "", temporary)
	if err != nil || !changed {
		return err
	}

	// SetPassword is the administrative path, as opposed to a user changing
	// their own password, which audits itself as user.password_changed. The
	// distinction matters: a password set by someone other than the account
	// holder is the classic takeover step.
	actor := actorIDFromContext(ctx)
	outcomeAction := "user.password_set_by_admin"
	if actor == userID {
		outcomeAction = "user.password_changed"
	}
	s.logAuditEvent(ctx, "identity", "security", outcomeAction, "success",
		actor, userID, "user", map[string]interface{}{"sessions_ended": len(ended), "temporary": temporary})
	return nil
}

// GenerateTOTPSecret generates a new TOTP secret and QR code for enrollment
func (s *Service) GenerateTOTPSecret(ctx context.Context, userID string) (*TOTPEnrollment, error) {
	s.logger.Info("Generating TOTP secret", zap.String("user_id", userID))

	// Get user information for QR code
	user, err := s.GetUser(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("failed to get user: %w", err)
	}

	// Generate TOTP key
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      s.totpIssuer(ctx),
		AccountName: user.GetEmail(),
		SecretSize:  32,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to generate TOTP key: %w", err)
	}

	// Generate QR code URL
	qrURL := key.URL()
	s.logger.Info("Generated TOTP secret for user")

	return &TOTPEnrollment{
		Secret:    key.Secret(),
		QRCodeURL: qrURL,
		ManualKey: key.Secret(),
	}, nil
}

// defaultTOTPIssuer labels an authenticator entry when the organization has
// no usable name.
const defaultTOTPIssuer = "OpenIDX"

// totpIssuer is the issuer an authenticator app shows above the code: the
// organization's name, so a user with accounts at two organizations on the
// same install can tell the entries apart, else defaultTOTPIssuer. A lookup
// failure falls back rather than failing the enrollment.
func (s *Service) totpIssuer(ctx context.Context) string {
	org, err := orgctx.From(ctx)
	if err != nil || org.ID == "" || s.db == nil || s.db.Pool == nil {
		return defaultTOTPIssuer
	}
	var name string
	if err := s.db.Pool.QueryRow(ctx,
		`SELECT name FROM organizations WHERE id = $1`, org.ID).Scan(&name); err != nil {
		s.logger.Debug("TOTP issuer falls back: organization name not read", zap.Error(err))
		return defaultTOTPIssuer
	}
	return sanitizeTOTPIssuer(name)
}

// sanitizeTOTPIssuer makes an organization name safe as an otpauth issuer.
// The key URI's label is "issuer:account", and authenticators split it on the
// first colon, so a colon in the issuer would move part of the name into the
// account; it becomes a hyphen. Control characters go, surrounding space is
// trimmed, and an empty result is defaultTOTPIssuer.
func sanitizeTOTPIssuer(name string) string {
	name = strings.Map(func(r rune) rune {
		switch {
		case r == ':':
			return '-'
		case unicode.IsControl(r):
			return -1
		}
		return r
	}, name)
	name = strings.TrimSpace(name)
	if name == "" {
		return defaultTOTPIssuer
	}
	return name
}

// totpPeriod is the length of one TOTP time step, in seconds, for every
// credential this service enrolls.
const totpPeriod = 30

// totpCodeOpts are the parameters every enrolled authenticator was given.
var totpCodeOpts = totp.ValidateOpts{
	Period:    totpPeriod,
	Digits:    otp.DigitsSix,
	Algorithm: otp.AlgorithmSHA1,
}

// totpStepOf reports which time step a TOTP code belongs to, within a +/- 1
// period (30s) clock-skew window, matching what Google/Microsoft Authenticator
// and most verifiers accept. A window of the current step alone gives a user
// whose phone clock drifts by a few seconds across a boundary a spurious
// "invalid code"; one step either side fixes that without meaningfully
// weakening the OTP.
//
// The step, and not only a yes, is what the verifiers need: a code is accepted
// once, for a step later than the last one its credential accepted (RFC 6238
// section 5.2). The latest matching step is returned, so a code that happens to
// be valid for two steps counts as the later.
func totpStepOf(code, secret string, now time.Time) (int64, bool) {
	code = strings.TrimSpace(code)
	if len(code) != totpCodeOpts.Digits.Length() {
		return 0, false
	}
	current := now.Unix() / totpPeriod
	for step := current + 1; step >= current-1; step-- {
		want, err := totp.GenerateCodeCustom(secret, time.Unix(step*totpPeriod, 0).UTC(), totpCodeOpts)
		if err != nil {
			return 0, false
		}
		if subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 {
			return step, true
		}
	}
	return 0, false
}

// EnrollTOTP enrolls a user with TOTP MFA after verification
func (s *Service) EnrollTOTP(ctx context.Context, userID, secret, verificationCode string) error {
	s.logger.Info("Enrolling TOTP for user", zap.String("user_id", userID))

	// Verify the code first. Its step is stored with the credential, so the
	// code that confirmed the enrollment cannot then sign in.
	step, valid := totpStepOf(verificationCode, secret, time.Now())
	if !valid {
		return fmt.Errorf("invalid TOTP verification code")
	}

	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}

	now := time.Now()
	totpID := uuid.New().String()
	sealed, err := s.idpCipher.Encrypt(secret)
	if err != nil {
		return fmt.Errorf("failed to seal the TOTP secret: %w", err)
	}

	// The delete and the insert are one transaction.
	//
	// Re-enrolling replaces the user's existing factor, and these ran as two
	// separate statements: if the insert failed after the delete succeeded, the
	// user was left with no TOTP at all — silently downgraded to single-factor
	// by a transient database error, with nothing to tell them.
	tx, err := s.db.Pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("failed to enroll TOTP: %w", err)
	}
	defer tx.Rollback(ctx)

	// Remove any existing TOTP records for this user before inserting
	if _, err := tx.Exec(ctx, `DELETE FROM mfa_totp WHERE user_id = $1 AND org_id = $2`, userID, org.ID); err != nil {
		return fmt.Errorf("failed to remove existing TOTP records: %w", err)
	}

	// Insert TOTP record
	if _, err := tx.Exec(ctx, `
		INSERT INTO mfa_totp (id, user_id, secret, enabled, enrolled_at, created_at, updated_at, org_id, last_step)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
	`, totpID, userID, sealed, true, now, now, now, org.ID, step); err != nil {
		return fmt.Errorf("failed to enroll TOTP: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("failed to enroll TOTP: %w", err)
	}

	// Enrollment replaces any previous secret, so this is also how an attacker
	// re-points a victim's second factor at their own device.
	s.logAuditEvent(ctx, "identity", "mfa", "mfa.totp_enrolled", "success",
		actorIDFromContext(ctx), userID, "user", nil)
	return nil
}

// VerifyTOTP verifies a TOTP code for a user
func (s *Service) VerifyTOTP(ctx context.Context, userID, code string) (bool, error) {
	s.logger.Debug("Verifying TOTP code", zap.String("user_id", logsafe.Clean(userID)))

	org, err := orgctx.From(ctx)
	if err != nil {
		return false, err
	}

	// Get the user's TOTP secret along with its throttling state.
	var secret string
	var enabled bool
	var failedAttempts int
	var lockedUntil *time.Time
	err = s.db.Pool.QueryRow(ctx, `
		SELECT secret, enabled, failed_attempts, locked_until
		FROM mfa_totp WHERE user_id = $1 AND org_id = $2
	`, userID, org.ID).Scan(&secret, &enabled, &failedAttempts, &lockedUntil)

	if err != nil {
		return false, fmt.Errorf("failed to get TOTP settings: %w", err)
	}

	if !enabled {
		return false, fmt.Errorf("TOTP not enabled for user")
	}

	// Refuse while locked out, before the code is examined at all. Returning
	// early here is what makes the lockout worth anything: a verifier that
	// checks the code first and only then notices the lock still leaks whether
	// the guess was right.
	if lockedUntil != nil && time.Now().Before(*lockedUntil) {
		s.logger.Warn("TOTP verification refused: locked out",
			zap.String("user_id", logsafe.Clean(userID)),
			zap.Time("locked_until", *lockedUntil))
		return false, ErrTOTPLockedOut
	}

	// A secret from before secrets were sealed passes through as it is.
	if secret, err = s.idpCipher.Decrypt(secret); err != nil {
		return false, fmt.Errorf("failed to open the TOTP secret: %w", err)
	}
	step, ok := totpStepOf(code, secret, time.Now())
	if !ok {
		s.recordFailedTOTP(ctx, userID, org.ID)
		return false, nil
	}

	// Accept the code by recording its step, and only for a step later than the
	// last one this credential accepted.
	//
	// A code is valid for about 90 seconds (its step and one either side), and
	// this used to accept it for all of them: last_used_at was written and never
	// read, so the code a user had just signed in with -- seen over a shoulder,
	// in a proxy log, or relayed by a phishing page -- signed in again. The
	// comparison is in the statement that records the step, so two requests
	// carrying one code cannot both pass: the row lock serialises them and the
	// second finds last_step already at the step. The lock is re-checked here
	// for the same reason, so a code arriving while a concurrent failure locks
	// the factor is refused. Success clears the failure counter and the lock.
	var accepted int64
	err = s.db.Pool.QueryRow(ctx, `
		UPDATE mfa_totp
		SET last_step = $3, last_used_at = NOW(), updated_at = NOW(),
		    failed_attempts = 0, last_failed_at = NULL, locked_until = NULL
		WHERE user_id = $1 AND org_id = $2 AND enabled AND last_step < $3
		  AND (locked_until IS NULL OR locked_until <= NOW())
		RETURNING last_step
	`, userID, org.ID, step).Scan(&accepted)
	if err == nil {
		return true, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		// The write is the acceptance: a code whose use cannot be recorded
		// could be presented again, so it is not accepted.
		return false, fmt.Errorf("failed to record TOTP use: %w", err)
	}

	// No row: locked by a concurrent failure, or the step was already used. A
	// replay is refused without counting as a guess -- the code is known, so
	// counting it bounds nothing, and it would lock out a user whose browser
	// submitted the form twice.
	var nowLocked *time.Time
	if rerr := s.db.Pool.QueryRow(ctx,
		`SELECT locked_until FROM mfa_totp WHERE user_id = $1 AND org_id = $2`,
		userID, org.ID).Scan(&nowLocked); rerr == nil && nowLocked != nil && time.Now().Before(*nowLocked) {
		return false, ErrTOTPLockedOut
	}
	s.logger.Warn("TOTP code refused: its time step was already used",
		zap.String("user_id", logsafe.Clean(userID)), zap.Int64("step", step))
	return false, nil
}

// TOTP verification throttling.
//
// A TOTP code is six digits and totpStepOf accepts a ±1 step window,
// so roughly 3 of 10^6 values are valid at any instant. Unthrottled, an
// attacker expects a hit in the low hundreds of thousands of requests — minutes
// of sustained traffic against an endpoint that otherwise looks healthy. The
// second factor is only a factor if guessing it is expensive.
const (
	// totpMaxAttempts is the number of consecutive failures tolerated before
	// the factor locks. internal/mfa used 3; 5 matches the account-lockout
	// threshold on users, and one number for "how many tries do I get" is
	// easier to reason about (and to tune) than two.
	totpMaxAttempts = 5
	// totpLockoutDuration bounds a wrong-but-honest user's pain while making
	// sustained guessing pointless: at 5 tries per 15 minutes, exhausting a
	// million-value keyspace takes centuries.
	totpLockoutDuration = 15 * time.Minute
)

// ErrTOTPLockedOut is returned when the factor is locked after repeated
// failures. It is distinguishable from a wrong code so callers can tell the
// user to wait rather than to try again, but it deliberately carries no
// information about the submitted code.
var ErrTOTPLockedOut = errors.New("too many failed TOTP attempts; try again later")

// recordFailedTOTP counts a failed verification and locks the factor at the
// threshold.
//
// The increment happens in the database, for the same reason the failed-login
// counter does: reading the count into Go, adding one and writing it back loses
// increments under exactly the concurrency an attacker generates, so the cap
// binds later than it claims — or never. Errors here are logged and swallowed
// because the caller has already decided the code was wrong; failing the
// request instead would tell the attacker their guess was interesting.
func (s *Service) recordFailedTOTP(ctx context.Context, userID, orgID string) {
	var attempts int
	var lockedUntil *time.Time
	err := s.db.Pool.QueryRow(ctx, `
		UPDATE mfa_totp
		SET failed_attempts = failed_attempts + 1,
		    last_failed_at  = NOW(),
		    updated_at      = NOW(),
		    locked_until = CASE
		        WHEN failed_attempts + 1 >= $3 THEN NOW() + $4::interval
		        ELSE locked_until
		    END
		WHERE user_id = $1 AND org_id = $2
		RETURNING failed_attempts, locked_until
	`, userID, orgID, totpMaxAttempts, totpLockoutDuration.String()).Scan(&attempts, &lockedUntil)
	if err != nil {
		s.logger.Error("Failed to record TOTP failure; throttling may not be enforced",
			zap.String("user_id", logsafe.Clean(userID)), zap.Error(err))
		return
	}

	if lockedUntil != nil && attempts >= totpMaxAttempts {
		s.logger.Warn("TOTP locked after repeated failures",
			zap.String("user_id", logsafe.Clean(userID)),
			zap.Int("attempts", attempts))
	}
}

// DisableTOTP disables TOTP for a user
func (s *Service) DisableTOTP(ctx context.Context, userID string) error {
	s.logger.Info("Disabling TOTP for user", zap.String("user_id", userID))

	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}

	_, err = s.db.Pool.Exec(ctx, `
		UPDATE mfa_totp SET enabled = false, updated_at = $2 WHERE user_id = $1 AND org_id = $3
	`, userID, time.Now(), org.ID)
	if err != nil {
		return err
	}

	// Removing a second factor is a security downgrade, and one an attacker who
	// has already taken an account performs to keep it. It must be visible.
	s.logAuditEvent(ctx, "identity", "mfa", "mfa.totp_disabled", "success",
		actorIDFromContext(ctx), userID, "user", nil)
	return nil
}

// GetTOTPStatus returns the TOTP status for a user
func (s *Service) GetTOTPStatus(ctx context.Context, userID string) (*MFATOTP, error) {
	s.logger.Debug("Getting TOTP status", zap.String("user_id", userID))

	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, err
	}

	var totp MFATOTP
	err = s.db.Pool.QueryRow(ctx, `
		SELECT id, user_id, enabled, enrolled_at, last_used_at, created_at, updated_at
		FROM mfa_totp WHERE user_id = $1 AND org_id = $2
	`, userID, org.ID).Scan(
		&totp.ID, &totp.UserID, &totp.Enabled, &totp.EnrolledAt,
		&totp.LastUsedAt, &totp.CreatedAt, &totp.UpdatedAt,
	)

	if err != nil {
		// Return empty status if no TOTP configured
		return &MFATOTP{UserID: userID, Enabled: false}, nil
	}

	return &totp, nil
}

// GenerateBackupCodes generates a set of backup codes for MFA, replacing the
// user's unused ones.
func (s *Service) GenerateBackupCodes(ctx context.Context, userID string, count int) ([]string, error) {
	s.logger.Info("Generating backup codes", zap.String("user_id", userID), zap.Int("count", count))

	if count <= 0 || count > 20 {
		count = 10 // Default to 10 codes
	}

	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, err
	}

	var codes []string

	// All `count` inserts are one transaction.
	//
	// This function returns the plaintext codes for the caller to show the user
	// once, and they are unrecoverable afterwards. Inserting them one statement
	// at a time meant a failure on code 7 of 10 returned an error while codes 1
	// through 6 stayed in the database — so a retry stacked a second set on top
	// of a live partial one, and the user could be holding a printed list where
	// some codes work and some do not. Either every code in the set is stored or
	// none is.
	tx, err := s.db.Pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to store backup codes: %w", err)
	}
	defer tx.Rollback(ctx)

	// A new set replaces the old one. The sets used to accumulate, so a user
	// who regenerated because a printed list went astray still had every code
	// on it working. Used codes stay as the record of their use.
	if _, err := tx.Exec(ctx,
		`DELETE FROM mfa_backup_codes WHERE user_id = $1 AND org_id = $2 AND used = false`,
		userID, org.ID); err != nil {
		return nil, fmt.Errorf("failed to retire the previous backup codes: %w", err)
	}

	for i := 0; i < count; i++ {
		// Generate random 8-character alphanumeric code
		bytes := make([]byte, 8)
		if _, err := rand.Read(bytes); err != nil {
			return nil, fmt.Errorf("failed to generate random bytes: %w", err)
		}

		code := base32.StdEncoding.EncodeToString(bytes)[:8]
		codes = append(codes, code)

		// Hash for storage with bcrypt, matching recovery and bypass codes.
		//
		// These were stored as unsalted SHA-256. A backup code is a standing
		// second factor, and SHA-256 over an 8-character base32 alphabet is
		// brute-forceable at enormous rates on commodity GPUs; unsalted also
		// means one rainbow table covers every user and every tenant at once.
		// bcrypt at bcryptCost makes each guess cost real work and salts each
		// row independently.
		hashed, err := bcrypt.GenerateFromPassword([]byte(code), bcryptCost)
		if err != nil {
			return nil, fmt.Errorf("failed to hash backup code: %w", err)
		}
		codeHash := string(hashed)

		// Store in database
		codeID := uuid.New().String()
		if _, err := tx.Exec(ctx, `
			INSERT INTO mfa_backup_codes (id, user_id, code_hash, created_at, org_id)
			VALUES ($1, $2, $3, $4, $5)
		`, codeID, userID, codeHash, time.Now(), org.ID); err != nil {
			return nil, fmt.Errorf("failed to store backup code: %w", err)
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("failed to store backup codes: %w", err)
	}

	// The codes themselves never go near the audit trail — only that a fresh
	// set was minted, which is the fact an investigator needs.
	s.logAuditEvent(ctx, "identity", "mfa", "mfa.backup_codes_generated", "success",
		actorIDFromContext(ctx), userID, "user", map[string]interface{}{
			"count": len(codes),
		})
	return codes, nil
}

// ValidateBackupCode validates a backup code and marks it as used.
//
// bcrypt salts every row, so a code can no longer be found by hashing the input
// and looking it up. Instead the user's unused codes are fetched and compared
// one at a time. That is bounded work — GenerateBackupCodes caps at 20 — and it
// is what the recovery and bypass code paths already do.
//
// Codes from before the move to bcrypt were kept as an unsalted SHA-256. They are
// no longer accepted, and migration 278 removes them.
//
// Consumption is a conditional UPDATE rather than a read followed by a write.
// The previous version selected a matching unused row and then marked it used
// in a separate statement, so two requests presenting the same code could both
// find it unused and both be accepted — a single-use credential honored twice.
func (s *Service) ValidateBackupCode(ctx context.Context, userID, code string) (bool, error) {
	s.logger.Info("Validating backup code", zap.String("user_id", logsafe.Clean(userID)))

	org, err := orgctx.From(ctx)
	if err != nil {
		return false, err
	}

	// Backup codes are issued in the base32 alphabet, which is upper case.
	// Accept a lower-case paste of the same code.
	candidate := strings.ToUpper(strings.TrimSpace(code))
	if candidate == "" {
		return false, nil
	}

	rows, err := s.db.Pool.Query(ctx, `
		SELECT id, code_hash FROM mfa_backup_codes
		WHERE user_id = $1 AND used = false AND org_id = $2
	`, userID, org.ID)
	if err != nil {
		return false, err
	}

	type storedCode struct{ id, hash string }
	var stored []storedCode
	for rows.Next() {
		var c storedCode
		if err := rows.Scan(&c.id, &c.hash); err != nil {
			rows.Close()
			return false, err
		}
		stored = append(stored, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return false, err
	}

	for _, c := range stored {
		if bcrypt.CompareHashAndPassword([]byte(c.hash), []byte(candidate)) != nil {
			continue
		}

		// Claim it. RowsAffected() == 0 means another request consumed this
		// same code first; that request wins and this one is rejected.
		tag, err := s.db.Pool.Exec(ctx, `
			UPDATE mfa_backup_codes
			SET used = true, used_at = $2
			WHERE id = $1 AND org_id = $3 AND used = false
		`, c.id, time.Now(), org.ID)
		if err != nil {
			return false, err
		}
		return tag.RowsAffected() == 1, nil
	}

	return false, nil
}

// GetRemainingBackupCodes returns count of unused backup codes
func (s *Service) GetRemainingBackupCodes(ctx context.Context, userID string) (int, error) {
	org, err := orgctx.From(ctx)
	if err != nil {
		return 0, err
	}

	var count int
	err = s.db.Pool.QueryRow(ctx, `
		SELECT COUNT(*) FROM mfa_backup_codes WHERE user_id = $1 AND used = false AND org_id = $2
	`, userID, org.ID).Scan(&count)

	return count, err
}

// GetBackupCodeCount returns count of unused backup codes (alias for GetRemainingBackupCodes)
func (s *Service) GetBackupCodeCount(ctx context.Context, userID string) (int, error) {
	return s.GetRemainingBackupCodes(ctx, userID)
}

// VerifyBackupCode validates a backup code and marks it as used (alias for ValidateBackupCode)
func (s *Service) VerifyBackupCode(ctx context.Context, userID, code string) (bool, error) {
	return s.ValidateBackupCode(ctx, userID, code)
}

// GetPushDevices returns push MFA devices for a user (alias for GetPushMFADevices)
func (s *Service) GetPushDevices(ctx context.Context, userID string) ([]PushMFADevice, error) {
	return s.GetPushMFADevices(ctx, userID)
}

// IsMFARequired reports whether an enabled MFA policy applies to this login,
// and returns the policy that does. Policies are tried in the order the
// console lists them, lowest priority number first, then by name, so the
// policy an administrator sees first is the one that decides. Since a policy
// can require particular methods, which policy matched is observable, and it
// has to be the one the console puts first.
// ErrMFAPolicyUndecidable is returned when a policy's conditions could not be
// evaluated because the data they depend on could not be read (group
// memberships). The caller must neither waive the policy nor guess which
// applies.
var ErrMFAPolicyUndecidable = errors.New("MFA policy conditions could not be evaluated")

// SignInContext is what a sign-in knows beyond the user: the identity
// provider it came through (empty for a password or magic-link sign-in) and
// the application (OAuth client_id) it is for (empty when there is no
// pending authorization request). A policy scoped by idp_ids or client_ids
// never applies to a sign-in that lacks the value: missing context means the
// condition is not satisfied, never undecidable.
type SignInContext struct {
	IdPID    string
	ClientID string
}

func (s *Service) IsMFARequired(ctx context.Context, userID string, clientIP string, signIn SignInContext) (bool, *MFAPolicy, error) {
	s.logger.Debug("Checking MFA requirements", logsafe.String("user_id", userID), logsafe.String("client_ip", clientIP))

	org, err := orgctx.From(ctx)
	if err != nil {
		return false, nil, err
	}

	// Get all active MFA policies ordered by priority
	rows, err := s.db.Pool.Query(ctx, `
		SELECT id, name, description, enabled, priority, conditions, required_methods, grace_period_hours,
		       created_at, updated_at
		FROM mfa_policies
		WHERE enabled = true AND org_id = $1
		ORDER BY priority, name
	`, org.ID)
	if err != nil {
		return false, nil, fmt.Errorf("failed to query MFA policies: %w", err)
	}
	defer rows.Close()

	var policies []MFAPolicy
	for rows.Next() {
		var policy MFAPolicy
		var description sql.NullString
		err := rows.Scan(
			&policy.ID, &policy.Name, &description, &policy.Enabled, &policy.Priority,
			&policy.Conditions, &policy.RequiredMethods, &policy.GracePeriodHours,
			&policy.CreatedAt, &policy.UpdatedAt,
		)
		if err != nil {
			return false, nil, fmt.Errorf("failed to scan policy: %w", err)
		}
		policy.Description = description.String
		policies = append(policies, policy)
	}

	// Evaluate each policy in the order the console lists them
	for _, policy := range policies {
		required, err := s.evaluateMFAPolicy(ctx, userID, clientIP, signIn, &policy)
		if errors.Is(err, ErrMFAPolicyUndecidable) {
			// Falling through to the next policy would pick the wrong one
			// for a member; the caller decides what an undecided policy
			// means for this sign-in.
			return false, nil, err
		}
		if err != nil {
			s.logger.Warn("Failed to evaluate MFA policy", zap.String("policy_id", policy.ID), zap.Error(err))
			continue
		}

		if required {
			return true, &policy, nil
		}
	}

	return false, nil, nil
}

// evaluateMFAPolicy evaluates if a specific MFA policy applies to a user
func (s *Service) evaluateMFAPolicy(ctx context.Context, userID, clientIP string, signIn SignInContext, policy *MFAPolicy) (bool, error) {
	// Parse conditions - Conditions is already map[string]interface{} from JSONB
	conditions := policy.Conditions
	if conditions == nil {
		// No conditions means policy applies to all
		return true, nil
	}

	// Check group membership conditions
	if groups, exists := conditions["groups"]; exists {
		member, err := s.checkUserInGroups(ctx, userID, groups)
		if err != nil {
			return false, err
		}
		if !member {
			return false, nil
		}
	}

	// Roles held now, by name.
	if roles, exists := conditions["roles"]; exists {
		held, err := s.LiveRoleNames(ctx, userID)
		if err != nil {
			return false, fmt.Errorf("%w: %v", ErrMFAPolicyUndecidable, err)
		}
		if !slices.ContainsFunc(held, func(r string) bool { return conditionListHas(roles, r) }) {
			return false, nil
		}
	}

	// Sign-in context: a sign-in without an IdP or client never matches.
	if ids, exists := conditions["idp_ids"]; exists {
		if !conditionListHas(ids, signIn.IdPID) {
			return false, nil
		}
	}
	if ids, exists := conditions["client_ids"]; exists {
		if !conditionListHas(ids, signIn.ClientID) {
			return false, nil
		}
	}

	// User population: type and partner organization.
	types, hasTypes := conditions["user_types"]
	vendors, hasVendors := conditions["vendor_org_ids"]
	if hasTypes || hasVendors {
		org, err := orgctx.From(ctx)
		if err != nil {
			return false, err
		}
		var userType string
		var vendorOrgID sql.NullString
		if err := s.db.Pool.QueryRow(ctx,
			`SELECT COALESCE(user_type, 'internal'), vendor_org_id::text FROM users WHERE id = $1 AND org_id = $2`,
			userID, org.ID).Scan(&userType, &vendorOrgID); err != nil {
			// A user whose type cannot be read decides nothing, like groups.
			return false, fmt.Errorf("%w: %v", ErrMFAPolicyUndecidable, err)
		}
		if hasTypes && !conditionListHas(types, userType) {
			return false, nil
		}
		if hasVendors && !conditionListHas(vendors, vendorOrgID.String) {
			return false, nil
		}
	}

	// Check IP range conditions
	if ipRanges, exists := conditions["ip_ranges"]; exists {
		if !s.checkIPInRanges(clientIP, ipRanges) {
			return false, nil
		}
	}

	// Check time-based conditions
	if timeWindows, exists := conditions["time_windows"]; exists {
		if !s.checkTimeWindow(timeWindows) {
			return false, nil
		}
	}

	// Check user attributes
	if attributes, exists := conditions["attributes"]; exists {
		if !s.checkUserAttributes(ctx, userID, attributes) {
			return false, nil
		}
	}

	// If we reach here, all conditions are met
	return true, nil
}

// AdministratorRoles are the roles that open the administrative API.
var AdministratorRoles = []string{"admin", "super_admin"}

// LiveRoleNames returns the names of the roles the user holds now; an
// assignment whose window has ended is not one.
func (s *Service) LiveRoleNames(ctx context.Context, userID string) ([]string, error) {
	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.Pool.Query(ctx, `
		SELECT r.name FROM roles r
		  JOIN user_roles ur ON ur.role_id = r.id
		 WHERE ur.user_id = $1 AND ur.org_id = $2
		   AND (ur.expires_at IS NULL OR ur.expires_at > NOW())`, userID, org.ID)
	if err != nil {
		return nil, fmt.Errorf("read the user's roles: %w", err)
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// IsAdministrator reports whether the user holds an administrator role now.
func (s *Service) IsAdministrator(ctx context.Context, userID string) (bool, error) {
	held, err := s.LiveRoleNames(ctx, userID)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(held, func(r string) bool { return slices.Contains(AdministratorRoles, r) }), nil
}

// conditionListHas reports whether a JSONB list condition contains value. An
// empty value (context the sign-in does not have) never matches.
func conditionListHas(list interface{}, value string) bool {
	if value == "" {
		return false
	}
	items, ok := list.([]interface{})
	if !ok {
		return false
	}
	for _, item := range items {
		if v, ok := item.(string); ok && strings.EqualFold(v, value) && (v == value || isUUIDish(v)) {
			return true
		}
	}
	return false
}

// isUUIDish lets ids compare case-insensitively while names (user types,
// client ids) compare exactly.
func isUUIDish(v string) bool {
	return len(v) == 36 && strings.Count(v, "-") == 4
}

// checkUserInGroups checks if user belongs to any of the specified groups
func (s *Service) checkUserInGroups(ctx context.Context, userID string, groups interface{}) (bool, error) {
	groupList, ok := groups.([]interface{})
	if !ok {
		return false, nil
	}

	// Memberships that cannot be read decide nothing: not "not a member",
	// which would let a member past a policy scoped to them, and not "a
	// member", which would put everyone under that policy's methods and
	// grace bookkeeping for the length of an outage. The caller is told.
	userGroups, err := s.getUserGroups(ctx, userID)
	if err != nil {
		return false, fmt.Errorf("%w: %v", ErrMFAPolicyUndecidable, err)
	}

	// Convert to string slice for comparison
	var userGroupNames []string
	for _, group := range userGroups {
		userGroupNames = append(userGroupNames, group.GetName())
	}

	// Check if user is in any required group
	for _, requiredGroup := range groupList {
		groupName, ok := requiredGroup.(string)
		if !ok {
			continue
		}

		for _, userGroup := range userGroupNames {
			if userGroup == groupName {
				return true, nil
			}
		}
	}

	return false, nil
}

// checkIPInRanges checks if IP address falls within any specified ranges
func (s *Service) checkIPInRanges(clientIP string, ipRanges interface{}) bool {
	rangeList, ok := ipRanges.([]interface{})
	if !ok {
		return false
	}

	// Parse client IP
	ip := net.ParseIP(clientIP)
	if ip == nil {
		return false
	}

	// Check each IP range
	for _, ipRange := range rangeList {
		rangeStr, ok := ipRange.(string)
		if !ok {
			continue
		}

		// Parse CIDR notation (e.g., "192.168.1.0/24")
		_, network, err := net.ParseCIDR(rangeStr)
		if err != nil {
			s.logger.Warn("Invalid IP range in MFA policy", zap.String("range", rangeStr))
			continue
		}

		if network.Contains(ip) {
			return true
		}
	}

	return false
}

// checkTimeWindow checks if current time falls within specified windows
func (s *Service) checkTimeWindow(timeWindows interface{}) bool {
	windows, ok := timeWindows.([]interface{})
	if !ok {
		return false
	}

	now := time.Now()
	currentDay := now.Weekday()
	currentHour := now.Hour()

	for _, window := range windows {
		windowMap, ok := window.(map[string]interface{})
		if !ok {
			continue
		}

		// Check day of week
		if days, exists := windowMap["days"]; exists {
			dayList, ok := days.([]interface{})
			if ok {
				dayMatches := false
				for _, day := range dayList {
					if dayStr, ok := day.(string); ok {
						if strings.EqualFold(dayStr, currentDay.String()) {
							dayMatches = true
							break
						}
					}
				}
				if !dayMatches {
					continue
				}
			}
		}

		// Check time range
		if startHour, exists := windowMap["start_hour"]; exists {
			if endHour, exists := windowMap["end_hour"]; exists {
				start, ok1 := startHour.(float64)
				end, ok2 := endHour.(float64)
				if ok1 && ok2 {
					if currentHour >= int(start) && currentHour <= int(end) {
						return true
					}
				}
			}
		}
	}

	return false
}

// checkUserAttributes checks if user has specified attributes
func (s *Service) checkUserAttributes(ctx context.Context, userID string, attributes interface{}) bool {
	attrMap, ok := attributes.(map[string]interface{})
	if !ok {
		return false
	}

	user, err := s.GetUser(ctx, userID)
	if err != nil {
		return false
	}

	// Check user attributes (this could be extended to check custom attributes)
	for key, expectedValue := range attrMap {
		switch key {
		case "email_verified":
			if expected, ok := expectedValue.(bool); ok {
				if user.EmailVerified != expected {
					return false
				}
			}
		case "enabled":
			if expected, ok := expectedValue.(bool); ok {
				if user.Enabled != expected {
					return false
				}
			}
			// Add more attribute checks as needed
		}
	}

	return true
}

// getUserGroups retrieves all groups a user belongs to
func (s *Service) getUserGroups(ctx context.Context, userID string) ([]Group, error) {
	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, err
	}

	rows, err := s.db.Pool.Query(ctx, `
		SELECT g.id, g.name, g.description, g.parent_id, g.created_at, g.updated_at
		FROM groups g
		JOIN group_memberships gm ON g.id = gm.group_id
		WHERE gm.user_id = $1 AND gm.org_id = $2
	`, userID, org.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var groups []Group
	for rows.Next() {
		var dbGroup GroupDB
		err := rows.Scan(&dbGroup.ID, &dbGroup.DisplayName, &dbGroup.Description, &dbGroup.ParentID, &dbGroup.CreatedAt, &dbGroup.UpdatedAt)
		if err != nil {
			return nil, err
		}
		groups = append(groups, dbGroup.ToGroup())
	}
	// pgx reports a failed query here, not from Query: without this check a
	// lookup that failed read as "no groups", and every caller that narrows
	// on membership widened instead.
	if err := rows.Err(); err != nil {
		return nil, err
	}

	return groups, nil
}

// ListRoles retrieves all available roles
func (s *Service) ListRoles(ctx context.Context, offset, limit int) ([]Role, int, error) {
	s.logger.Debug("Listing roles", zap.Int("offset", offset), zap.Int("limit", limit))

	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, 0, err
	}

	var total int
	err = s.db.Pool.QueryRow(ctx, "SELECT COUNT(*) FROM roles WHERE org_id = $1", org.ID).Scan(&total)
	if err != nil {
		return nil, 0, err
	}

	rows, err := s.db.Pool.Query(ctx, `
		SELECT id, name, COALESCE(description, ''), is_composite, created_at
		FROM roles
		WHERE org_id = $1
		ORDER BY name
		OFFSET $2 LIMIT $3
	`, org.ID, offset, limit)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var roles []Role
	for rows.Next() {
		var r Role
		err := rows.Scan(&r.ID, &r.Name, &r.Description, &r.IsComposite, &r.CreatedAt)
		if err != nil {
			return nil, 0, err
		}
		roles = append(roles, r)
	}

	return roles, total, nil
}

// GetRole retrieves a role by ID
func (s *Service) GetRole(ctx context.Context, roleID string) (*Role, error) {
	s.logger.Debug("Getting role", zap.String("role_id", roleID))

	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, err
	}

	var role Role
	err = s.db.Pool.QueryRow(ctx, `
		SELECT id, name, COALESCE(description, ''), is_composite, created_at
		FROM roles WHERE id = $1 AND org_id = $2
	`, roleID, org.ID).Scan(&role.ID, &role.Name, &role.Description, &role.IsComposite, &role.CreatedAt)
	if err != nil {
		return nil, err
	}

	return &role, nil
}

// ErrReservedRoleName refuses the role name super_admin outside the install's
// default organization.
var ErrReservedRoleName = errors.New("the role name super_admin is reserved for the default organization")

// isReservedRoleName reports whether a role of orgID may not be named name.
//
// super_admin held in the default organization is what makes a platform admin
// (middleware.IsPlatformAdmin). Each organization's administrators create and
// name that organization's roles, so without this any of them could create a
// role of that name and hold it. The platform-admin rule does not rest on the
// name; this keeps the name, compared without case or surrounding space, out
// of every organization where it would not mean what it says.
func isReservedRoleName(orgID, name string) bool {
	return orgID != middleware.DefaultOrgID &&
		strings.EqualFold(strings.TrimSpace(name), middleware.PlatformAdminRole)
}

// CreateRole creates a new role
func (s *Service) CreateRole(ctx context.Context, role *Role) error {
	s.logger.Info("Creating role", zap.String("name", role.Name))

	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}
	if isReservedRoleName(org.ID, role.Name) {
		return ErrReservedRoleName
	}

	if role.ID == "" {
		role.ID = uuid.New().String()
	}

	now := time.Now()
	role.CreatedAt = now

	_, err = s.db.Pool.Exec(ctx, `
		INSERT INTO roles (id, name, description, is_composite, created_at, updated_at, org_id)
		VALUES ($1, $2, $3, $4, $5, $5, $6)
	`, role.ID, role.Name, role.Description, role.IsComposite, now, org.ID)

	if err == nil {
		actorID := actorIDFromContext(ctx)
		s.logAuditEvent(ctx, "identity", "role_management", "role.created", "success",
			actorID, role.ID, "role", map[string]interface{}{
				"role_name": role.Name,
			})
	}

	return err
}

// UpdateRole updates an existing role
func (s *Service) UpdateRole(ctx context.Context, role *Role) error {
	s.logger.Info("Updating role", zap.String("role_id", role.ID))

	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}
	if isReservedRoleName(org.ID, role.Name) {
		return ErrReservedRoleName
	}

	// Renaming the administrator role takes it from everybody who holds it.
	result, err := jitgrant.ExecKeepingAdministrator(ctx, s.db.Pool, org.ID, `
		UPDATE roles
		SET name = $2, description = $3, is_composite = $4, updated_at = $5
		WHERE id = $1 AND org_id = $6
	`, role.ID, role.Name, role.Description, role.IsComposite, time.Now(), org.ID)

	if err != nil {
		return err
	}

	if result.RowsAffected() == 0 {
		return fmt.Errorf("role not found")
	}

	actorID := actorIDFromContext(ctx)
	s.logAuditEvent(ctx, "identity", "role_management", "role.updated", "success",
		actorID, role.ID, "role", map[string]interface{}{
			"role_name": role.Name,
		})

	return nil
}

// DeleteRole deletes a role
func (s *Service) DeleteRole(ctx context.Context, roleID string) error {
	s.logger.Info("Deleting role", zap.String("role_id", roleID))

	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}

	// First remove all user-role assignments.
	//
	// RETURNING user_id, for the reason the expired-role sweep and the stale
	// account cleanup both needed it: this cuts BY PREDICATE, so without the
	// identities there is nobody to revoke. Deleting a role takes it away from
	// everybody who held it, and every one of those people is still carrying a
	// token that names it.
	//
	// One transaction, so a refused delete, the organization's last
	// administrator role among them, leaves every holder as they were.
	var holders []string
	err = jitgrant.InTxKeepingAdministrator(ctx, s.db.Pool, org.ID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			"DELETE FROM user_roles WHERE role_id = $1 AND org_id = $2 RETURNING user_id::text", roleID, org.ID)
		if err != nil {
			return fmt.Errorf("failed to remove role assignments: %w", err)
		}
		if holders, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
			return fmt.Errorf("failed to remove role assignments: %w", err)
		}
		if _, err := tx.Exec(ctx, "DELETE FROM composite_roles WHERE (parent_role_id = $1 OR child_role_id = $1) AND org_id = $2", roleID, org.ID); err != nil {
			return fmt.Errorf("failed to remove composite role relationships: %w", err)
		}
		result, err := tx.Exec(ctx, "DELETE FROM roles WHERE id = $1 AND org_id = $2", roleID, org.ID)
		if err != nil {
			return err
		}
		if result.RowsAffected() == 0 {
			return fmt.Errorf("role not found")
		}
		return nil
	})
	if err != nil {
		return err
	}

	// Deleting a role silently revokes it from every user who held it, so the
	// event is a mass revocation as much as a definition change.
	//
	// That sentence was here before the revocation was: the code knew this was
	// a mass revocation and still left every holder's token naming the role.
	// Cut them now, after the role row is actually gone, so a delete that
	// failed cuts nobody.
	s.revokeAfterRoleLoss(ctx, "identity.DeleteRole", holders...)

	s.logAuditEvent(ctx, "identity", "role_management", "role.deleted", "success",
		actorIDFromContext(ctx), roleID, "role", nil)
	return nil
}

// GetUserRoles retrieves roles assigned to a user
func (s *Service) GetUserRoles(ctx context.Context, userID string) ([]Role, error) {
	s.logger.Debug("Getting user roles", zap.String("user_id", userID))

	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, err
	}

	rows, err := s.db.Pool.Query(ctx, `
		SELECT r.id, r.name, COALESCE(r.description, ''), r.is_composite, r.created_at
		FROM roles r
		JOIN user_roles ur ON r.id = ur.role_id
		WHERE ur.user_id = $1
		AND ur.org_id = $2
		AND (ur.expires_at IS NULL OR ur.expires_at > NOW())
		ORDER BY r.name
	`, userID, org.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var roles []Role
	for rows.Next() {
		var r Role
		err := rows.Scan(&r.ID, &r.Name, &r.Description, &r.IsComposite, &r.CreatedAt)
		if err != nil {
			return nil, err
		}
		roles = append(roles, r)
	}

	return roles, nil
}

// GetUserRoleAssignments returns detailed role assignments for a user including expiry info
func (s *Service) GetUserRoleAssignments(ctx context.Context, userID string) ([]UserRoleAssignment, error) {
	s.logger.Debug("Getting user role assignments", zap.String("user_id", userID))

	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, err
	}

	rows, err := s.db.Pool.Query(ctx, `
		SELECT r.id, r.name, COALESCE(r.description, ''), r.is_composite, r.created_at,
		       COALESCE(ur.assigned_by::text, ''), ur.assigned_at, ur.expires_at
		FROM roles r
		JOIN user_roles ur ON r.id = ur.role_id
		WHERE ur.user_id = $1
		AND ur.org_id = $2
		AND (ur.expires_at IS NULL OR ur.expires_at > NOW())
		ORDER BY r.name
	`, userID, org.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var assignments []UserRoleAssignment
	for rows.Next() {
		var a UserRoleAssignment
		err := rows.Scan(
			&a.Role.ID, &a.Role.Name, &a.Role.Description, &a.Role.IsComposite, &a.Role.CreatedAt,
			&a.AssignedBy, &a.AssignedAt, &a.ExpiresAt,
		)
		if err != nil {
			return nil, err
		}
		assignments = append(assignments, a)
	}

	return assignments, nil
}

// PolicyViolation represents a governance policy violation
type PolicyViolation struct {
	PolicyName string `json:"policy_name"`
	PolicyType string `json:"policy_type"`
	Reason     string `json:"reason"`
	Effect     string `json:"effect"`
}

// PolicyViolationError wraps policy violations as an error
type PolicyViolationError struct {
	Violations []PolicyViolation
}

func (e *PolicyViolationError) Error() string {
	if len(e.Violations) == 0 {
		return "policy violation"
	}
	return fmt.Sprintf("policy violation: %s - %s", e.Violations[0].PolicyName, e.Violations[0].Reason)
}

// policyEvaluationDenied builds a fail-closed denial used when CheckPolicies
// cannot evaluate the governance policies (e.g. a DB error). A preventive
// control that cannot run must deny rather than silently allow.
func policyEvaluationDenied(reason string) *PolicyViolationError {
	return &PolicyViolationError{Violations: []PolicyViolation{{
		PolicyName: "governance",
		PolicyType: "evaluation_error",
		Reason:     reason,
		Effect:     "deny",
	}}}
}

// CheckPolicies evaluates all enabled governance policies against the given operation context.
// Returns a PolicyViolationError if any policy denies the action, nil otherwise.
func (s *Service) CheckPolicies(ctx context.Context, userID string, action string, targetRoleIDs []string, clientIP string) error {
	s.logger.Debug("Checking governance policies",
		zap.String("user_id", userID),
		zap.String("action", action),
		zap.Int("target_roles", len(targetRoleIDs)))

	org, err := orgctx.From(ctx)
	if err != nil {
		// Fail closed: without org context we cannot scope (or even run) this
		// preventive control, and the callers only block on a
		// *PolicyViolationError — any other error is ignored and the operation
		// proceeds. Returning a denial is the only value that actually blocks,
		// consistent with the DB-error and roles-lookup paths below. The org
		// guard runs before any DB access, so a nil pool never panics here.
		s.logger.Error("No organization context for governance policy check; failing closed", zap.Error(err))
		return policyEvaluationDenied("unable to evaluate governance policies: no organization context")
	}

	// Query all enabled policies (for this org) with their rules.
	//
	// The policy_rules table stores rule_type + two JSONB columns (conditions,
	// actions), NOT columns named condition/effect/priority. The governance
	// service is the writer: it persists rule.Condition into `conditions`, and
	// {effect, priority} into `actions` (falling back to rule_type for the
	// effect). Selecting the non-existent pr.condition/pr.effect/pr.priority
	// made this query error on every call, and the error path below fails open
	// — so separation-of-duty was never actually enforced. Read the real
	// columns and reshape them into the {condition, effect, priority} the
	// evaluators below expect, mirroring governance.loadPolicyRules.
	rows, err := s.db.Pool.Query(ctx, `
		SELECT p.id, p.name, p.type, p.priority,
		       COALESCE(json_agg(json_build_object(
		           'id', pr.id,
		           'condition', pr.conditions,
		           'effect', COALESCE(NULLIF(pr.actions->>'effect', ''), pr.rule_type),
		           'priority', COALESCE((pr.actions->>'priority')::int, 0)
		       )) FILTER (WHERE pr.id IS NOT NULL), '[]'::json) as rules
		FROM policies p
		LEFT JOIN policy_rules pr ON pr.policy_id = p.id AND pr.org_id = p.org_id
		WHERE p.enabled = true AND p.org_id = $1
		GROUP BY p.id, p.name, p.type, p.priority
		ORDER BY p.priority DESC
	`, org.ID)
	if err != nil {
		// Fail closed: a preventive control that cannot read its policies must not
		// wave the operation through. Blocking a role change on a transient DB
		// error is safer than silently permitting a separation-of-duty violation.
		s.logger.Error("Failed to query governance policies; failing closed", zap.Error(err))
		return policyEvaluationDenied("unable to evaluate governance policies")
	}
	defer rows.Close()

	// Get user's current roles for SoD checks
	var currentRoles []Role
	if action == "assign_role" || action == "update_roles" {
		currentRoles, err = s.GetUserRoles(ctx, userID)
		if err != nil {
			// Fail closed for the same reason: without the user's current roles we
			// cannot tell whether the target roles create a conflict.
			s.logger.Error("Failed to get user roles for policy check; failing closed", zap.Error(err))
			return policyEvaluationDenied("unable to evaluate separation-of-duty policies")
		}
	}

	// Get role names for the target role IDs
	targetRoleNames := make(map[string]string) // id -> name
	if len(targetRoleIDs) > 0 {
		roleRows, err := s.db.Pool.Query(ctx, `
			SELECT id, name FROM roles WHERE id = ANY($1) AND org_id = $2
		`, targetRoleIDs, org.ID)
		if err == nil {
			defer roleRows.Close()
			for roleRows.Next() {
				var id, name string
				if roleRows.Scan(&id, &name) == nil {
					targetRoleNames[id] = name
				}
			}
		}
	}

	var violations []PolicyViolation

	for rows.Next() {
		var policyID, policyName, policyType string
		var priority int
		var rulesJSON []byte

		if err := rows.Scan(&policyID, &policyName, &policyType, &priority, &rulesJSON); err != nil {
			s.logger.Error("Failed to scan policy", zap.Error(err))
			continue
		}

		var rules []struct {
			ID        string                 `json:"id"`
			Condition map[string]interface{} `json:"condition"`
			Effect    string                 `json:"effect"`
			Priority  int                    `json:"priority"`
		}
		if err := json.Unmarshal(rulesJSON, &rules); err != nil {
			s.logger.Error("Failed to parse policy rules", zap.Error(err), zap.String("policy_id", policyID))
			continue
		}

		switch policyType {
		case "separation_of_duty":
			if action != "assign_role" && action != "update_roles" {
				continue
			}
			// Build set of all role names (current + target)
			allRoleNames := make(map[string]bool)
			for _, r := range currentRoles {
				allRoleNames[strings.ToLower(r.Name)] = true
			}
			for _, name := range targetRoleNames {
				allRoleNames[strings.ToLower(name)] = true
			}

			for _, rule := range rules {
				effect := rule.Effect
				if effect == "" {
					effect = "deny"
				}
				// Check conflicting_roles from rule condition
				conflicting, ok := rule.Condition["conflicting_roles"]
				if !ok {
					continue
				}
				conflictList, ok := conflicting.([]interface{})
				if !ok || len(conflictList) < 2 {
					continue
				}
				// Check if all conflicting roles are present
				allPresent := true
				var conflictNames []string
				for _, cr := range conflictList {
					roleName, ok := cr.(string)
					if !ok {
						allPresent = false
						break
					}
					conflictNames = append(conflictNames, roleName)
					if !allRoleNames[strings.ToLower(roleName)] {
						allPresent = false
						break
					}
				}
				if allPresent {
					violations = append(violations, PolicyViolation{
						PolicyName: policyName,
						PolicyType: policyType,
						Reason:     fmt.Sprintf("Separation of duty conflict: roles %s cannot be assigned together", strings.Join(conflictNames, ", ")),
						Effect:     effect,
					})
				}
			}

		case "timebound":
			now := time.Now()
			for _, rule := range rules {
				effect := rule.Effect
				if effect == "" {
					effect = "deny"
				}
				// Check business hours from condition or use defaults
				startHour := 9
				endHour := 18
				if sh, ok := rule.Condition["start_hour"].(float64); ok {
					startHour = int(sh)
				}
				if eh, ok := rule.Condition["end_hour"].(float64); ok {
					endHour = int(eh)
				}
				// Check allowed days (default: Mon-Fri)
				weekday := now.Weekday()
				hour := now.Hour()
				isWeekend := weekday == time.Saturday || weekday == time.Sunday
				outsideHours := hour < startHour || hour >= endHour

				if isWeekend || outsideHours {
					violations = append(violations, PolicyViolation{
						PolicyName: policyName,
						PolicyType: policyType,
						Reason:     fmt.Sprintf("Operation not allowed outside business hours (%d:00-%d:00, Mon-Fri)", startHour, endHour),
						Effect:     effect,
					})
				}
			}

		case "location":
			if clientIP == "" {
				continue
			}
			for _, rule := range rules {
				effect := rule.Effect
				if effect == "" {
					effect = "deny"
				}
				// Get allowed prefixes from condition or use defaults
				allowedPrefixes := []string{"10.", "192.168.", "172.16.", "127.0.0.1"}
				if prefixes, ok := rule.Condition["allowed_prefixes"].([]interface{}); ok {
					allowedPrefixes = nil
					for _, p := range prefixes {
						if ps, ok := p.(string); ok {
							allowedPrefixes = append(allowedPrefixes, ps)
						}
					}
				}
				allowed := false
				for _, prefix := range allowedPrefixes {
					if strings.HasPrefix(clientIP, prefix) {
						allowed = true
						break
					}
				}
				if !allowed {
					violations = append(violations, PolicyViolation{
						PolicyName: policyName,
						PolicyType: policyType,
						Reason:     fmt.Sprintf("Operation not allowed from IP address %s", clientIP),
						Effect:     effect,
					})
				}
			}

		case "risk_based":
			// Risk-based policies evaluate contextual risk factors
			for _, rule := range rules {
				effect := rule.Effect
				if effect == "" {
					effect = "deny"
				}
				threshold := 50
				if t, ok := rule.Condition["risk_threshold"].(float64); ok {
					threshold = int(t)
				}
				// Calculate risk score based on available context
				riskScore := 0
				// External IP adds risk
				if clientIP != "" && !strings.HasPrefix(clientIP, "10.") && !strings.HasPrefix(clientIP, "192.168.") && !strings.HasPrefix(clientIP, "127.") {
					riskScore += 30
				}
				// Multiple role changes add risk
				if len(targetRoleIDs) > 3 {
					riskScore += 20
				}
				if riskScore >= threshold {
					violations = append(violations, PolicyViolation{
						PolicyName: policyName,
						PolicyType: policyType,
						Reason:     fmt.Sprintf("Risk score %d exceeds threshold %d", riskScore, threshold),
						Effect:     effect,
					})
				}
			}
		}
	}

	// Filter for deny violations (require_approval could be handled differently later)
	var denyViolations []PolicyViolation
	for _, v := range violations {
		if v.Effect == "deny" {
			denyViolations = append(denyViolations, v)
		}
	}

	if len(denyViolations) > 0 {
		return &PolicyViolationError{Violations: denyViolations}
	}

	return nil
}

// AssignUserRole assigns a role to a user with an optional expiration time
func (s *Service) AssignUserRole(ctx context.Context, userID, roleID string, assignedBy string, expiresAt *time.Time) error {
	s.logger.Info("Assigning role to user",
		zap.String("user_id", userID), zap.String("role_id", roleID), zap.String("assigned_by", assignedBy))

	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}

	// Check if role assignment already exists (only non-expired)
	var exists bool
	err = s.db.Pool.QueryRow(ctx, `
		SELECT EXISTS(SELECT 1 FROM user_roles WHERE user_id = $1 AND role_id = $2 AND org_id = $3 AND (expires_at IS NULL OR expires_at > NOW()))
	`, userID, roleID, org.ID).Scan(&exists)
	if err != nil {
		return err
	}

	if exists {
		return fmt.Errorf("user already has this role")
	}

	// Insert role assignment. An assignment whose window has ended (v223)
	// stays until the expiry sweep deletes it, and the check above does not
	// count it; the insert takes that row over rather than colliding with it
	// on the primary key. A row that is live by now -- a concurrent
	// assignment -- is left alone, and reported as held.
	tag, err := s.db.Pool.Exec(ctx, `
		INSERT INTO user_roles (user_id, role_id, assigned_by, assigned_at, expires_at, org_id)
		VALUES ($1, $2, $3, NOW(), $4, $5)
		ON CONFLICT (user_id, role_id) DO UPDATE
		   SET assigned_by = EXCLUDED.assigned_by, assigned_at = NOW(), expires_at = EXCLUDED.expires_at,
		       expiry_notified = false
		 WHERE user_roles.org_id = $5
		   AND user_roles.expires_at IS NOT NULL AND user_roles.expires_at <= NOW()
	`, userID, roleID, assignedBy, expiresAt, org.ID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("user already has this role")
	}

	// A role grant is the single most consequential thing this service does:
	// it is how privilege enters the system. Audited on the write path so SCIM,
	// the console and any future caller are all covered by construction.
	details := map[string]interface{}{"role_id": roleID}
	if expiresAt != nil {
		details["expires_at"] = expiresAt.UTC().Format(time.RFC3339)
	}
	s.logAuditEvent(ctx, "identity", "role_management", "role.assigned", "success",
		auditActor(ctx, assignedBy), userID, "user", details)
	s.claimsChanged(ctx, "identity.AssignUserRole", userID)
	return nil
}

// auditActor prefers an explicitly supplied actor over the context one. Some
// handlers carry the acting admin in the request body or a gin key rather than
// on the context; falling back keeps "system" for genuinely internal callers
// instead of attributing their writes to whoever happens to be in scope.
func auditActor(ctx context.Context, explicit string) string {
	if explicit != "" {
		return explicit
	}
	return actorIDFromContext(ctx)
}

// RemoveUserRole removes a role from a user
func (s *Service) RemoveUserRole(ctx context.Context, userID, roleID string) error {
	s.logger.Info("Removing role from user", zap.String("user_id", userID), zap.String("role_id", roleID))

	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}

	result, err := jitgrant.ExecKeepingAdministrator(ctx, s.db.Pool, org.ID, `
		DELETE FROM user_roles WHERE user_id = $1 AND role_id = $2 AND org_id = $3
	`, userID, roleID, org.ID)

	if err != nil {
		return err
	}

	rowsAffected := result.RowsAffected()
	if rowsAffected == 0 {
		return fmt.Errorf("user does not have this role")
	}

	s.logAuditEvent(ctx, "identity", "role_management", "role.removed", "success",
		actorIDFromContext(ctx), userID, "user", map[string]interface{}{
			"role_id": roleID,
		})

	// The row is gone; the token that names this role is not. Cut it, or the
	// administrator who just revoked the role watches the API say "success"
	// while the person keeps using it until their access token expires.
	s.revokeAfterRoleLoss(ctx, "identity.RemoveUserRole", userID)
	return nil
}

// UpdateUserRoles replaces all roles for a user
func (s *Service) UpdateUserRoles(ctx context.Context, userID string, roleIDs []string, assignedBy string) error {
	s.logger.Info("Updating user roles", zap.String("user_id", userID), zap.Int("role_count", len(roleIDs)))

	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}

	// Start transaction
	tx, err := s.db.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	// Read the outgoing set before replacing it. A wholesale replacement is
	// both a grant and a revocation, and an audit line that records only the
	// new set cannot answer "what did this user lose?".
	//
	// And each role's window, because a role the new set keeps keeps it. The
	// replacement used to write every role back standing, so editing a user's
	// roles made a time-bound role permanent, one an access request gave
	// (migration v223) or an administrator gave until a date, and brought
	// back one whose window had ended and that the role-expiry sweep had not
	// yet removed. A role the set adds is standing, as before.
	previous := []string{}
	windows := map[string]*time.Time{}
	rows, err := tx.Query(ctx,
		"SELECT role_id::text, expires_at FROM user_roles WHERE user_id = $1 AND org_id = $2", userID, org.ID)
	if err != nil {
		return err
	}
	for rows.Next() {
		var id string
		var window *time.Time
		if err := rows.Scan(&id, &window); err != nil {
			rows.Close()
			return err
		}
		previous = append(previous, id)
		windows[id] = window
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	err = jitgrant.KeepAdministrator(ctx, tx, org.ID, func() error {
		// Remove all existing roles
		if _, err := tx.Exec(ctx, "DELETE FROM user_roles WHERE user_id = $1 AND org_id = $2", userID, org.ID); err != nil {
			return err
		}
		// Insert new roles, each kept one with its window
		for _, roleID := range roleIDs {
			if _, err := tx.Exec(ctx, `
				INSERT INTO user_roles (user_id, role_id, assigned_at, org_id, expires_at)
				VALUES ($1, $2, NOW(), $3, $4)
			`, userID, roleID, org.ID, windows[strings.ToLower(roleID)]); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}

	if err := tx.Commit(ctx); err != nil {
		return err
	}

	s.logAuditEvent(ctx, "identity", "role_management", "role.set_replaced", "success",
		auditActor(ctx, assignedBy), userID, "user", map[string]interface{}{
			"previous_role_ids": previous,
			"role_ids":          roleIDs,
		})

	// A wholesale replacement is both a grant and a revocation, and only the
	// revocation half needs the token cut -- see revokeAfterRoleLoss. Adding a
	// role to somebody's set must not end their session.
	//
	// After the commit, not inside it: the marker lives in Redis and cannot
	// join the transaction, and writing it before the commit would cut a user
	// whose role change then rolled back.
	if lost := lostRoles(previous, roleIDs); len(lost) > 0 {
		s.revokeAfterRoleLoss(ctx, "identity.UpdateUserRoles", userID)
	} else if gained := lostRoles(roleIDs, previous); len(gained) > 0 {
		// Only gained: no cut, but the receivers are told the claims changed.
		s.claimsChanged(ctx, "identity.UpdateUserRoles", userID)
	}
	return nil
}

// RegisterRoutes registers identity service routes
// RegisterRoutes mounts every identity-service route. Equivalent to
// RegisterRoutesForProfile with ProfileAll.
func RegisterRoutes(router *gin.Engine, svc *Service) {
	RegisterRoutesForProfile(router, svc, ProfileAll)
}

// RegisterRoutesForProfile mounts the routes this process's plane serves and
// silently drops the rest (global-scale plan task 3.4). It returns the routes
// it declined, so the caller can say so in its startup log.
//
// The two groups below are *planeGroup, not *gin.RouterGroup: the filtering
// lives in the type, which is why the registration lines are unchanged.
func RegisterRoutesForProfile(router *gin.Engine, svc *Service, profile Profile, extraMiddleware ...gin.HandlerFunc) []string {
	// Public routes (no auth required)
	public := newPlaneGroup(router.Group("/api/v1/identity"), profile)
	{
		public.POST("/users/forgot-password", svc.handleForgotPassword)
		public.POST("/users/reset-password", svc.handleResetPassword)
		public.POST("/verify-email", svc.handleVerifyEmail)
		public.POST("/invitations/:token/accept", svc.handleAcceptInvitation)
		public.GET("/providers", svc.handleListIdentityProviders)
		public.GET("/branding", svc.handleGetLoginBranding)
		public.POST("/federation/discover", svc.handleFederationDiscover)
		// Push authenticator QR enrollment completion. Authorized by the
		// single-use enrollment ticket from the scanned QR (not a JWT), so a
		// fresh authenticator can bind itself without first logging in as the
		// target user. Org context comes from the tenant middleware and must
		// match the ticket's org.
		public.POST("/mfa/push/enroll/complete", svc.handleCompletePushEnrollment)
		public.POST("/invitations/:token/mfa", svc.handleCompleteInvitationMFA)
	}

	identity := newPlaneGroup(router.Group("/api/v1/identity"), profile)
	identity.Use(svc.openIDXAuthMiddleware())
	// extraMiddleware runs AFTER authentication and BEFORE anything that costs
	// a query. cell.Guard is what the caller passes: it reads a claim the
	// signature covered, so it cannot run earlier, and a request this cell
	// should not be answering at all has no business first resolving the
	// caller's permissions out of PostgreSQL and Redis.
	for _, mw := range extraMiddleware {
		identity.Use(mw)
	}
	identity.Use(middleware.PermissionResolver(svc.db.Pool, svc.redis.Client))
	// Authorization: self-service paths are open to any authenticated user;
	// all other (administrative) identity routes require an admin role. Without
	// this, the user/role/group management API — including POST /users/:id/roles
	// — was reachable by any authenticated user (privilege escalation).
	identity.Use(svc.requireAdminUnlessSelfService())
	// A write that needed the admin role also needs a recent second factor
	// (STEPUP_GATE); the self-service routes do not.
	identity.Use(svc.adminStepUp())
	{
		// User Self-Service endpoints (require authentication)
		identity.GET("/users/me", svc.handleGetCurrentUser)
		identity.PUT("/users/me", svc.handleUpdateCurrentUser)
		identity.GET("/users/me/password-info", svc.handleGetPasswordInfo)
		identity.POST("/users/me/change-password", svc.handleChangePassword)
		identity.POST("/users/me/mfa/setup", svc.handleSetupUserMFA)
		// Every route that changes the caller's second factors asks the
		// account holder for proof in its own body: see factor_proof.go.
		identity.POST("/users/me/mfa/enable", svc.requireFactorProof(enrollsTOTP), svc.handleEnableUserMFA)
		identity.POST("/users/me/mfa/disable", svc.requireFactorProof(removesTOTP), svc.handleDisableUserMFA)
		identity.GET("/users/me/mfa/status", svc.handleGetMyMFAStatus)
		identity.GET("/users/me/sessions", svc.handleGetMySessions)

		// Personal Access Tokens (User self-service)
		identity.GET("/users/me/tokens", svc.handleListUserPATs)
		identity.POST("/users/me/tokens", svc.handleCreateUserPAT)
		identity.DELETE("/users/me/tokens/:id", svc.handleRevokeUserPAT)

		// Consent management (User self-service)
		identity.GET("/users/me/consents", svc.handleListUserConsents)
		identity.DELETE("/users/me/consents/:client_id", svc.handleRevokeUserConsent)

		// Privacy / GDPR self-service (Phase 17B)
		identity.GET("/users/me/privacy/consents", svc.handleGetMyPrivacyConsents)
		identity.POST("/users/me/privacy/consents", svc.handleGrantPrivacyConsent)
		identity.DELETE("/users/me/privacy/consents/:consentType", svc.handleRevokePrivacyConsent)
		identity.POST("/users/me/privacy/dsar", svc.handleSubmitDSAR)
		identity.GET("/users/me/privacy/dsars", svc.handleGetMyDSARs)

		// Identity links self-service (Phase 17C)
		identity.GET("/users/me/identity-links", svc.handleGetMyIdentityLinks)
		identity.DELETE("/users/me/identity-links/:linkId", svc.requireFactorProof(changesSignInMethod), svc.handleUnlinkMyIdentity)

		// User management
		identity.GET("/users", svc.handleListUsers)
		identity.POST("/users", svc.handleCreateUser)
		identity.GET("/users/search", svc.handleSearchUsers) // Must be before :id route
		identity.GET("/users/export", svc.handleExportUsersCSV)
		identity.POST("/users/import", svc.handleImportUsersCSV)
		identity.GET("/users/:id", svc.handleGetUser)
		identity.PUT("/users/:id", svc.handleUpdateUser)
		identity.DELETE("/users/:id", svc.handleDeleteUser)
		identity.POST("/users/:id/reset-password", svc.handleAdminResetPassword)
		identity.POST("/users/:id/set-password", svc.handleAdminSetPassword)
		// Sign-in addresses an administrator gives an account (migration 266).
		// Admin only, on purpose: not in isIdentitySelfService.
		identity.GET("/users/:id/login-addresses", svc.handleListLoginAddresses)
		identity.POST("/users/:id/login-addresses", svc.handleAddLoginAddress)
		identity.DELETE("/users/:id/login-addresses/:addrId", svc.handleRemoveLoginAddress)

		// Identity Providers (for SSO) — GET /providers is public (login page needs it)
		identity.POST("/providers", svc.handleCreateIdentityProvider)
		identity.GET("/providers/:id", svc.handleGetIdentityProvider)
		identity.PUT("/providers/:id", svc.handleUpdateIdentityProvider)
		identity.DELETE("/providers/:id", svc.handleDeleteIdentityProvider)

		// Session management
		identity.GET("/users/:id/sessions", svc.handleGetUserSessions)
		identity.DELETE("/sessions/:id", svc.handleTerminateSession)

		// Role management (CRUD)
		identity.GET("/roles", svc.handleListRoles)
		identity.POST("/roles", svc.handleCreateRole)
		identity.GET("/roles/:id", svc.handleGetRole)
		identity.PUT("/roles/:id", svc.handleUpdateRole)
		identity.DELETE("/roles/:id", svc.handleDeleteRole)

		// Permissions
		identity.GET("/permissions", svc.handleListPermissions)
		identity.GET("/roles/:id/permissions", svc.handleGetRolePermissions)
		identity.PUT("/roles/:id/permissions", svc.handleSetRolePermissions)

		// User-Role assignments
		identity.GET("/users/:id/roles", svc.handleGetUserRoles)
		identity.POST("/users/:id/roles", svc.handleAssignUserRole)
		identity.DELETE("/users/:id/roles/:roleId", svc.handleRemoveUserRole)
		identity.PUT("/users/:id/roles", svc.handleUpdateUserRoles)
		identity.GET("/users/:id/role-assignments", svc.handleGetUserRoleAssignments)

		// Group management
		identity.GET("/groups", svc.handleListGroups)
		identity.POST("/groups", svc.handleCreateGroup)
		identity.GET("/groups/:id", svc.handleGetGroup)
		identity.PUT("/groups/:id", svc.handleUpdateGroup)
		identity.DELETE("/groups/:id", svc.handleDeleteGroup)
		identity.GET("/groups/:id/members", svc.handleGetGroupMembers)
		identity.POST("/groups/:id/members", svc.handleAddGroupMember)
		identity.DELETE("/groups/:id/members/:userId", svc.handleRemoveGroupMember)
		identity.GET("/groups/:id/subgroups", svc.handleGetSubgroups)

		// MFA management
		identity.POST("/mfa/totp/setup", svc.handleSetupTOTP)
		identity.POST("/mfa/totp/enroll", svc.requireFactorProof(enrollsTOTP), svc.handleEnrollTOTP)
		identity.POST("/mfa/totp/verify", svc.handleVerifyTOTP)
		identity.GET("/mfa/totp/status", svc.handleGetTOTPStatus)
		identity.DELETE("/mfa/totp", svc.requireFactorProof(removesTOTP), svc.handleDisableTOTP)
		identity.POST("/mfa/backup/generate", svc.requireFactorProof(addsFactor), svc.handleGenerateBackupCodes)
		identity.POST("/mfa/backup/verify", svc.handleVerifyBackupCode)
		identity.GET("/mfa/backup/count", svc.handleGetBackupCodeCount)

		// WebAuthn (Passwordless) MFA
		identity.POST("/mfa/webauthn/register/begin", svc.handleBeginWebAuthnRegistration)
		identity.POST("/mfa/webauthn/register/finish", svc.requireFactorProof(addsFactor), svc.handleFinishWebAuthnRegistration)
		identity.POST("/mfa/webauthn/authenticate/begin", svc.handleBeginWebAuthnAuthentication)
		identity.POST("/mfa/webauthn/authenticate/finish", svc.handleFinishWebAuthnAuthentication)
		identity.GET("/mfa/webauthn/credentials", svc.handleGetWebAuthnCredentials)
		identity.DELETE("/mfa/webauthn/credentials/:credential_id", svc.requireFactorProof(removesFactor), svc.handleDeleteWebAuthnCredential)

		// Push MFA
		identity.POST("/mfa/push/register", svc.requireFactorProof(addsFactor), svc.handleRegisterPushDevice)
		// Alias: the admin console posts enrollments to /mfa/push/devices (REST-style,
		// matching the GET/DELETE on the same collection). Same handler + payload as
		// /mfa/push/register, so both work and the console's "Enroll Device" stops 404ing.
		identity.POST("/mfa/push/devices", svc.requireFactorProof(addsFactor), svc.handleRegisterPushDevice)
		identity.GET("/mfa/push/devices", svc.handleGetPushDevices)
		identity.DELETE("/mfa/push/devices/:device_id", svc.requireFactorProof(removesFactor), svc.handleDeletePushDevice)
		// QR self-enrollment: the signed-in user mints a ticket (start), then an
		// authenticator scans the QR and binds itself (complete, on the public
		// group — the single-use ticket is the authorization).
		identity.POST("/mfa/push/enroll/start", svc.requireFactorProof(addsFactor), svc.handleStartPushEnrollment)
		identity.POST("/mfa/push/challenge", svc.handleCreatePushChallenge)
		identity.POST("/mfa/push/verify", svc.handleVerifyPushChallenge)
		identity.GET("/mfa/push/challenge/:challenge_id", svc.handleGetPushChallenge)

		// SMS OTP MFA
		identity.POST("/mfa/sms/enroll", svc.strongFactorsOnlyForExternal("sms"), svc.handleEnrollSMS)
		identity.POST("/mfa/sms/verify", svc.strongFactorsOnlyForExternal("sms"), svc.requireFactorProof(addsFactor), svc.handleVerifySMSEnrollment)
		identity.GET("/mfa/sms/status", svc.handleGetSMSStatus)
		identity.DELETE("/mfa/sms", svc.requireFactorProof(removesFactor), svc.handleDeleteSMS)
		identity.POST("/mfa/sms/challenge", svc.strongFactorsOnlyForExternal("sms"), svc.handleCreateSMSChallenge)

		// Email OTP MFA
		identity.POST("/mfa/email/enroll", svc.strongFactorsOnlyForExternal("email"), svc.requireFactorProof(addsFactor), svc.handleEnrollEmailOTP)
		identity.POST("/mfa/email/verify", svc.strongFactorsOnlyForExternal("email"), svc.handleVerifyEmailOTPEnrollment)
		identity.GET("/mfa/email/status", svc.handleGetEmailOTPStatus)
		identity.DELETE("/mfa/email", svc.requireFactorProof(removesFactor), svc.handleDeleteEmailOTP)
		identity.POST("/mfa/email/challenge", svc.strongFactorsOnlyForExternal("email"), svc.handleCreateEmailOTPChallenge)

		// Common OTP verification (works for both SMS and Email)
		identity.POST("/mfa/otp/verify", svc.handleVerifyOTP)

		// Get all enrolled MFA methods for current user
		identity.GET("/mfa/methods", svc.handleGetMFAMethods)

		// Trusted browsers (remember this device)
		identity.POST("/trusted-browsers", svc.requireFactorProof(addsFactor), svc.handleTrustBrowser)
		identity.GET("/trusted-browsers", svc.handleGetTrustedBrowsers)
		identity.DELETE("/trusted-browsers/:browser_id", svc.handleRevokeTrustedBrowser)
		identity.DELETE("/trusted-browsers", svc.handleRevokeAllTrustedBrowsers)
		identity.GET("/trusted-browsers/check", svc.handleCheckTrustedBrowser)

		// Risk assessment
		identity.GET("/risk-assessment", svc.handleGetRiskAssessment)

		// Email verification
		identity.POST("/resend-verification", svc.handleResendVerification)

		// Vendor organizations (external identities, migration v214)
		identity.GET("/vendor-orgs", svc.handleListVendorOrgs)
		identity.POST("/vendor-orgs", svc.handleCreateVendorOrg)
		identity.GET("/vendor-orgs/:id", svc.handleGetVendorOrg)
		identity.PUT("/vendor-orgs/:id", svc.handleUpdateVendorOrg)
		identity.POST("/vendor-orgs/:id/close", svc.handleCloseVendorOrg)
		identity.POST("/vendor-orgs/:id/suspend", svc.handleSuspendVendorOrg)
		// What a vendor on a closed list may ask for and launch (I11, migration v219)
		identity.GET("/vendor-orgs/:id/targets", svc.handleListVendorTargets)
		identity.POST("/vendor-orgs/:id/targets", svc.handleAddVendorTarget)
		identity.DELETE("/vendor-orgs/:id/targets/:targetId", svc.handleRemoveVendorTarget)
		// Engagements: a vendor's work with its window, people and targets (migration v234)
		identity.GET("/vendor-orgs/:id/engagements", svc.handleListVendorEngagements)
		identity.POST("/vendor-orgs/:id/engagements", svc.handleCreateEngagement)
		identity.GET("/engagements", svc.handleListEngagements)
		identity.GET("/engagements/:id", svc.handleGetEngagement)
		identity.PUT("/engagements/:id", svc.handleUpdateEngagement)
		identity.POST("/engagements/:id/close", svc.handleCloseEngagement)
		identity.GET("/engagements/:id/report", svc.handleEngagementReport)

		// External (vendor) accounts after they exist (external_accounts.go)
		identity.GET("/external-users", svc.handleListExternalUsers)
		identity.POST("/external-users/:id/suspend", svc.handleSuspendExternalUser)
		identity.POST("/external-users/:id/disable", svc.handleDisableExternalUser)
		identity.POST("/external-users/:id/extend", svc.handleExtendExternalUser)
		identity.POST("/external-users/:id/reactivate", svc.handleReactivateExternalUser)
		identity.POST("/external-users/:id/sponsor", svc.handleChangeExternalSponsor)

		// Invitations
		identity.GET("/invitations", svc.handleListInvitations)
		identity.POST("/invitations", svc.handleCreateInvitation)
		identity.DELETE("/invitations/:id", svc.handleDeleteInvitation)

		// User lifecycle
		identity.POST("/users/:id/offboard", svc.handleOffboardUser)

		// ========================================
		// Advanced MFA Features
		// ========================================

		// Hardware Tokens (Admin)
		identity.GET("/hardware-tokens", svc.handleListHardwareTokens)
		identity.POST("/hardware-tokens", svc.handleCreateHardwareToken)
		identity.GET("/hardware-tokens/:token_id", svc.handleGetHardwareToken)
		identity.POST("/hardware-tokens/:token_id/assign", svc.handleAssignHardwareToken)
		identity.POST("/hardware-tokens/:token_id/unassign", svc.handleUnassignHardwareToken)
		identity.POST("/hardware-tokens/:token_id/revoke", svc.handleRevokeHardwareToken)
		identity.POST("/hardware-tokens/:token_id/report-lost", svc.handleReportTokenLost)
		identity.GET("/hardware-tokens/:token_id/events", svc.handleGetTokenEvents)

		// Hardware Token (User)
		identity.GET("/mfa/hardware-token", svc.handleGetUserHardwareToken)
		identity.POST("/mfa/hardware-token/verify", svc.handleVerifyHardwareToken)

		// Phone Call MFA
		identity.POST("/mfa/phone/enroll", svc.strongFactorsOnlyForExternal("phone"), svc.requireFactorProof(changesPhoneCall), svc.handleEnrollPhoneCall)
		identity.POST("/mfa/phone/verify", svc.strongFactorsOnlyForExternal("phone"), svc.requireFactorProof(addsFactor), svc.handleVerifyPhoneCallEnrollment)
		identity.GET("/mfa/phone/status", svc.handleGetPhoneCallStatus)
		identity.DELETE("/mfa/phone", svc.requireFactorProof(removesFactor), svc.handleDeletePhoneCall)
		identity.POST("/mfa/phone/callback", svc.strongFactorsOnlyForExternal("phone"), svc.handleRequestCallback)

		// Device Trust Approval (Admin)
		identity.GET("/device-trust-requests", svc.handleListDeviceTrustRequests)
		identity.POST("/device-trust-requests/:request_id/approve", svc.handleApproveDeviceTrust)
		identity.POST("/device-trust-requests/:request_id/reject", svc.handleRejectDeviceTrust)
		identity.POST("/device-trust-requests/bulk-approve", svc.handleBulkApproveDeviceTrust)
		identity.POST("/device-trust-requests/bulk-reject", svc.handleBulkRejectDeviceTrust)
		identity.GET("/device-trust-requests/pending-count", svc.handleGetPendingTrustCount)
		identity.GET("/device-trust-settings", svc.handleGetDeviceTrustSettings)
		identity.PUT("/device-trust-settings", svc.handleUpdateDeviceTrustSettings)

		// MFA Bypass Codes (Admin)
		identity.POST("/mfa/bypass-codes", svc.handleGenerateBypassCode)
		identity.GET("/mfa/bypass-codes", svc.handleListBypassCodes)
		identity.DELETE("/mfa/bypass-codes/:code_id", svc.handleRevokeBypassCode)
		identity.DELETE("/users/:id/bypass-codes", svc.handleRevokeAllBypassCodes)

		// A user's sign-in methods (Admin): list, remove, disable a push device.
		identity.GET("/users/:id/sign-in-methods", svc.handleAdminGetSignInMethods)
		identity.DELETE("/users/:id/sign-in-methods/:method", svc.handleAdminRemoveSignInMethod)
		identity.DELETE("/users/:id/sign-in-methods/:method/:credential_id", svc.handleAdminRemoveSignInCredential)
		identity.POST("/users/:id/sign-in-methods/:method/:credential_id/disable", svc.handleAdminDisableSignInCredential)
		// Reset a user's second factors (Admin): all, or the named ones.
		identity.POST("/users/:id/mfa/reset", svc.handleAdminResetMFA)
		identity.POST("/mfa/bypass-codes/verify", svc.handleVerifyBypassCode)
		identity.GET("/mfa/bypass-codes/audit", svc.handleGetBypassAuditLog)

		// Passwordless Authentication
		identity.POST("/passwordless/magic-link", svc.handleCreateMagicLink)
		identity.POST("/passwordless/magic-link/verify", svc.handleVerifyMagicLink)
		identity.POST("/passwordless/qr-login", svc.handleCreateQRLoginSession)
		identity.POST("/passwordless/qr-login/scan", svc.handleScanQRLogin)
		identity.POST("/passwordless/qr-login/approve", svc.handleApproveQRLogin)
		identity.POST("/passwordless/qr-login/reject", svc.handleRejectQRLogin)
		identity.GET("/passwordless/qr-login/poll", svc.handlePollQRLoginSession)
		identity.GET("/passwordless/preferences", svc.handleGetPasswordlessPreferences)
		identity.PUT("/passwordless/preferences", svc.handleUpdatePasswordlessPreferences)

		// Passwordless Settings (Admin). They are one system_settings row for
		// the whole install, so changing them needs an administrator of the
		// default organization.
		identity.GET("/passwordless/settings", svc.handleGetPasswordlessSettings)
		identity.PUT("/passwordless/settings", svc.requirePlatformAdmin(), svc.handleUpdatePasswordlessSettings)
		identity.PATCH("/passwordless/settings", svc.requirePlatformAdmin(), svc.handlePatchPasswordlessSettings)
		identity.GET("/passwordless/stats", svc.handleGetPasswordlessStats)
		identity.POST("/passwordless/magic-link/test", svc.handleTestMagicLink)

		// Biometric Authentication
		identity.GET("/biometric/preferences", svc.handleGetBiometricPreferences)
		identity.PUT("/biometric/preferences", svc.handleUpdateBiometricPreferences)
		identity.POST("/biometric/enable-only", svc.handleEnableBiometricOnly)
		identity.POST("/biometric/disable-only", svc.handleDisableBiometricOnly)
		identity.GET("/biometric/authenticators", svc.handleGetPlatformAuthenticators)

		// Biometric Policies (Admin)
		identity.GET("/biometric/policies", svc.handleListBiometricPolicies)
		identity.POST("/biometric/policies", svc.handleCreateBiometricPolicy)
		identity.PUT("/biometric/policies/:policy_id", svc.handleUpdateBiometricPolicy)
		identity.DELETE("/biometric/policies/:policy_id", svc.handleDeleteBiometricPolicy)

		// Risk Policies (Admin)
		identity.GET("/risk/policies", svc.handleListRiskPolicies)
		identity.POST("/risk/policies", svc.handleCreateRiskPolicy)
		identity.GET("/risk/policies/:id", svc.handleGetRiskPolicy)
		identity.PUT("/risk/policies/:id", svc.handleUpdateRiskPolicy)
		identity.DELETE("/risk/policies/:id", svc.handleDeleteRiskPolicy)
		identity.PATCH("/risk/policies/:id/toggle", svc.handleToggleRiskPolicy)
		identity.POST("/risk/evaluate", svc.handleEvaluateRisk)
		identity.GET("/risk/stats", svc.handleGetRiskStats)
		identity.GET("/risk/login-history", svc.handleGetLoginHistory)

		// Login Analytics (Admin)
		identity.GET("/analytics/logins", svc.handleGetLoginAnalytics)

		// Lifecycle workflows
		identity.GET("/lifecycle/workflows", svc.handleListLifecycleWorkflows)
		identity.POST("/lifecycle/workflows", svc.handleCreateLifecycleWorkflow)
		identity.GET("/lifecycle/workflows/:id", svc.handleGetLifecycleWorkflow)
		identity.PUT("/lifecycle/workflows/:id", svc.handleUpdateLifecycleWorkflow)
		identity.DELETE("/lifecycle/workflows/:id", svc.handleDeleteLifecycleWorkflow)
		identity.POST("/lifecycle/workflows/:id/execute", svc.handleExecuteLifecycleWorkflow)
		identity.GET("/lifecycle/executions", svc.handleListLifecycleExecutions)
		identity.GET("/lifecycle/executions/:id", svc.handleGetLifecycleExecution)
	}

	return skippedRoutes(public, identity)
}

// HTTP Handlers

func (s *Service) handleListUsers(c *gin.Context) {
	offset := 0
	limit := 20
	if v := c.Query("offset"); v != "" {
		fmt.Sscanf(v, "%d", &offset)
	}
	if offset < 0 {
		offset = 0
	}
	if v := c.Query("limit"); v != "" {
		fmt.Sscanf(v, "%d", &limit)
	}
	if limit < 1 {
		limit = 1
	}
	if limit > 100 {
		limit = 100
	}
	search := c.Query("search")

	users, total, err := s.ListUsers(c.Request.Context(), offset, limit, search)
	if err != nil {
		s.logger.Error("failed to list users", zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	c.Header("X-Total-Count", strconv.Itoa(total))
	c.JSON(200, users)
}

func (s *Service) handleGetUser(c *gin.Context) {
	userID := c.Param("id")

	user, err := s.GetUser(c.Request.Context(), userID)
	if err != nil {
		c.JSON(404, gin.H{"error": "user not found"})
		return
	}

	c.JSON(200, user)
}

// requireName answers 400 and returns false when a record would be saved without
// the name it is listed and searched by. An update writes the whole record, so a
// body without the name would erase it.
func requireName(c *gin.Context, field, value string) bool {
	if strings.TrimSpace(value) != "" {
		return true
	}
	c.JSON(400, gin.H{"error": field + " is required", "code": "name_required"})
	return false
}

func (s *Service) handleCreateUser(c *gin.Context) {
	var user User
	if err := c.ShouldBindJSON(&user); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	if !requireName(c, "userName", user.UserName) {
		return
	}

	ctx := ContextWithActorID(c.Request.Context(), c.GetString("user_id"))
	if err := s.CreateUser(ctx, &user); err != nil {
		s.logger.Error("failed to create user", zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	// Send verification email (best-effort)
	if s.emailService != nil {
		token := rand.Text()
		org, oerr := orgctx.From(ctx)
		var err error
		if oerr != nil {
			err = oerr
		} else {
			_, err = s.db.Pool.Exec(ctx,
				"INSERT INTO email_verification_tokens (user_id, token, expires_at, org_id) VALUES ($1, $2, NOW() + INTERVAL '24 hours', $3)",
				user.ID, token, org.ID)
		}
		if err == nil {
			baseURL := s.publicBaseURL()
			s.emailService.SendVerificationEmail(c.Request.Context(), user.GetEmail(), user.GetFirstName(), token, baseURL)
		}
	}

	// Publish webhook event (best-effort)
	if s.webhookService != nil {
		s.webhookService.Publish(publishCtx(c.Request.Context()), webhooks.EventUserCreated, map[string]interface{}{
			"user_id": user.ID, "username": user.GetUsername(), "email": user.GetEmail(),
		})
	}

	c.JSON(201, user)
}

func (s *Service) handleUpdateUser(c *gin.Context) {
	userID := c.Param("id")

	var user User
	if err := c.ShouldBindJSON(&user); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	if !requireName(c, "userName", user.UserName) {
		return
	}

	user.ID = userID
	if err := s.UpdateUser(auditCtx(c), &user); err != nil {
		if writeLastAdministrator(c, err) {
			return
		}
		if writeExternalRefusal(c, err) {
			return
		}
		s.logger.Error("failed to update user", logsafe.String("user_id", userID), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	s.emitUserLifecycleEvent(c.Request.Context(), webhooks.EventUserUpdated, userID, getActorID(c))
	c.JSON(200, user)
}

func (s *Service) handleDeleteUser(c *gin.Context) {
	userID := c.Param("id")

	ctx := ContextWithActorID(c.Request.Context(), c.GetString("user_id"))
	if err := s.DeleteUser(ctx, userID); err != nil {
		if writeLastAdministrator(c, err) {
			return
		}
		if writeExternalRefusal(c, err) {
			return
		}
		s.logger.Error("failed to delete user", logsafe.String("user_id", userID), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	s.emitUserLifecycleEvent(c.Request.Context(), webhooks.EventUserDeleted, userID, getActorID(c))
	c.JSON(204, nil)
}

func (s *Service) handleListIdentityProviders(c *gin.Context) {
	offset := 0
	limit := 20
	if v := c.Query("offset"); v != "" {
		fmt.Sscanf(v, "%d", &offset)
	}
	if offset < 0 {
		offset = 0
	}
	if v := c.Query("limit"); v != "" {
		fmt.Sscanf(v, "%d", &limit)
	}
	if limit < 1 {
		limit = 1
	}
	if limit > 100 {
		limit = 100
	}

	idps, total, err := s.ListIdentityProviders(c.Request.Context(), offset, limit)
	if err != nil {
		s.logger.Error("failed to list identity providers", zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	c.Header("X-Total-Count", strconv.Itoa(total))
	c.JSON(200, idps)
}

func (s *Service) handleGetIdentityProvider(c *gin.Context) {
	idpID := c.Param("id")

	idp, err := s.GetIdentityProvider(c.Request.Context(), idpID)
	if err != nil {
		c.JSON(404, gin.H{"error": "identity provider not found"})
		return
	}

	c.JSON(200, idp)
}

func (s *Service) handleCreateIdentityProvider(c *gin.Context) {
	var req identityProviderRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	idp := req.provider()
	idp.NormalizeFederationProfile()
	if err := idp.ValidateFederationProfile(); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}

	if err := s.CreateIdentityProvider(auditCtx(c), idp); err != nil {
		s.logger.Error("failed to create identity provider", zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	c.JSON(201, idp)
}

func (s *Service) handleUpdateIdentityProvider(c *gin.Context) {
	idpID := c.Param("id")

	var req identityProviderRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	idp := req.provider()

	parsedID, err := uuid.Parse(idpID)
	if err != nil {
		c.JSON(400, gin.H{"error": "invalid identity provider ID format"})
		return
	}
	idp.ID = parsedID
	idp.NormalizeFederationProfile()
	if err := idp.ValidateFederationProfile(); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	if err := s.UpdateIdentityProvider(auditCtx(c), idp); err != nil {
		if errors.Is(err, ErrClientSecretRequired) {
			c.JSON(400, gin.H{"error": err.Error(), "code": "client_secret_required"})
			return
		}
		s.logger.Error("failed to update identity provider", logsafe.String("id", idpID), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	c.JSON(200, idp)
}

func (s *Service) handleDeleteIdentityProvider(c *gin.Context) {
	idpID := c.Param("id")

	if err := s.DeleteIdentityProvider(auditCtx(c), idpID); err != nil {
		s.logger.Error("failed to delete identity provider", logsafe.String("id", idpID), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	c.JSON(204, nil)
}

func (s *Service) handleGetUserSessions(c *gin.Context) {
	userID := c.Param("id")

	sessions, err := s.GetUserSessions(c.Request.Context(), userID)
	if err != nil {
		s.logger.Error("failed to get user sessions", logsafe.String("user_id", userID), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	c.JSON(200, sessions)
}

func (s *Service) handleTerminateSession(c *gin.Context) {
	sessionID := c.Param("id")

	callerID := c.GetString("user_id")
	if callerID == "" {
		c.JSON(401, gin.H{"error": "authentication required"})
		return
	}

	// Admins/operators may terminate any session in the org. A regular user may
	// only terminate their OWN session — without this ownership check the route
	// (which is now reachable by non-admins as a self-service action) would be an
	// IDOR: knowing another user's session id would let anyone revoke it.
	isAdmin := false
	for _, r := range c.GetStringSlice("roles") {
		if r == "admin" || r == "super_admin" || r == "operator" {
			isAdmin = true
			break
		}
	}
	if !isAdmin {
		org, err := orgctx.From(c.Request.Context())
		if err != nil {
			c.JSON(403, gin.H{"error": "organization context required"})
			return
		}
		var ownerID string
		err = s.db.Pool.QueryRow(c.Request.Context(),
			`SELECT user_id::text FROM sessions WHERE id = $1 AND org_id = $2`, sessionID, org.ID).Scan(&ownerID)
		if err != nil || ownerID != callerID {
			// Do not distinguish "not found" from "not yours" — no probing.
			c.JSON(404, gin.H{"error": "session not found"})
			return
		}
	}

	if err := s.TerminateSession(c.Request.Context(), sessionID); err != nil {
		s.logger.Error("failed to terminate session", logsafe.String("session_id", sessionID), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	c.JSON(204, nil)
}

func (s *Service) handleListRoles(c *gin.Context) {
	offset := 0
	limit := 20
	if v := c.Query("offset"); v != "" {
		fmt.Sscanf(v, "%d", &offset)
	}
	if offset < 0 {
		offset = 0
	}
	if v := c.Query("limit"); v != "" {
		fmt.Sscanf(v, "%d", &limit)
	}
	if limit < 1 {
		limit = 1
	}
	if limit > 100 {
		limit = 100
	}

	roles, total, err := s.ListRoles(c.Request.Context(), offset, limit)
	if err != nil {
		s.logger.Error("failed to list roles", zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	c.Header("X-Total-Count", strconv.Itoa(total))
	c.JSON(200, roles)
}

func (s *Service) handleGetRole(c *gin.Context) {
	roleID := c.Param("id")

	role, err := s.GetRole(c.Request.Context(), roleID)
	if err != nil {
		c.JSON(404, gin.H{"error": "role not found"})
		return
	}

	c.JSON(200, role)
}

func (s *Service) handleCreateRole(c *gin.Context) {
	var role Role
	if err := c.ShouldBindJSON(&role); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	if !requireName(c, "name", role.Name) {
		return
	}

	ctx := ContextWithActorID(c.Request.Context(), c.GetString("user_id"))
	if err := s.CreateRole(ctx, &role); err != nil {
		if errors.Is(err, ErrReservedRoleName) {
			c.JSON(400, gin.H{"error": "reserved_role_name", "error_description": err.Error()})
			return
		}
		s.logger.Error("failed to create role", zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	c.JSON(201, role)
}

func (s *Service) handleUpdateRole(c *gin.Context) {
	roleID := c.Param("id")

	var role Role
	if err := c.ShouldBindJSON(&role); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	if !requireName(c, "name", role.Name) {
		return
	}

	role.ID = roleID
	ctx := ContextWithActorID(c.Request.Context(), c.GetString("user_id"))
	if err := s.UpdateRole(ctx, &role); err != nil {
		if writeLastAdministrator(c, err) {
			return
		}
		if errors.Is(err, ErrReservedRoleName) {
			c.JSON(400, gin.H{"error": "reserved_role_name", "error_description": err.Error()})
			return
		}
		if err.Error() == "role not found" {
			c.JSON(404, gin.H{"error": "role not found"})
			return
		}
		s.logger.Error("failed to update role", logsafe.String("role_id", roleID), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	s.emitRoleLifecycleEvent(c.Request.Context(), webhooks.EventRoleUpdated, roleID, getActorID(c))
	c.JSON(200, role)
}

func (s *Service) handleDeleteRole(c *gin.Context) {
	roleID := c.Param("id")

	if err := s.DeleteRole(auditCtx(c), roleID); err != nil {
		if writeLastAdministrator(c, err) {
			return
		}
		if err.Error() == "role not found" {
			c.JSON(404, gin.H{"error": "role not found"})
			return
		}
		s.logger.Error("failed to delete role", logsafe.String("role_id", roleID), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	c.JSON(204, nil)
}

func (s *Service) handleGetUserRoles(c *gin.Context) {
	userID := c.Param("id")

	roles, err := s.GetUserRoles(c.Request.Context(), userID)
	if err != nil {
		s.logger.Error("failed to get user roles", logsafe.String("user_id", userID), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	c.JSON(200, roles)
}

func (s *Service) handleAssignUserRole(c *gin.Context) {
	userID := c.Param("id")

	var req struct {
		RoleID    string     `json:"role_id" binding:"required"`
		ExpiresAt *time.Time `json:"expires_at"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}

	// Validate expires_at is in the future if provided
	if req.ExpiresAt != nil && req.ExpiresAt.Before(time.Now()) {
		c.JSON(400, gin.H{"error": "expires_at must be in the future"})
		return
	}

	// Get current user ID from context (admin performing the action)
	assignedBy := c.GetString("user_id")
	if assignedBy == "" {
		assignedBy = "" // Allow NULL for unauthenticated requests
	}

	err := s.AssignUserRole(auditCtx(c), userID, req.RoleID, assignedBy, req.ExpiresAt)
	if err != nil {
		if writeExternalRefusal(c, err) {
			return
		}
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}

	c.JSON(200, gin.H{"status": "assigned"})
}

func (s *Service) handleGetUserRoleAssignments(c *gin.Context) {
	userID := c.Param("id")

	assignments, err := s.GetUserRoleAssignments(c.Request.Context(), userID)
	if err != nil {
		s.logger.Error("failed to get user role assignments", logsafe.String("user_id", userID), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	c.JSON(200, assignments)
}

func (s *Service) handleRemoveUserRole(c *gin.Context) {
	userID := c.Param("id")
	roleID := c.Param("roleId")

	err := s.RemoveUserRole(auditCtx(c), userID, roleID)
	if err != nil {
		if writeLastAdministrator(c, err) {
			return
		}
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}

	c.JSON(200, gin.H{"status": "removed"})
}

func (s *Service) handleUpdateUserRoles(c *gin.Context) {
	userID := c.Param("id")

	var req struct {
		RoleIDs []string `json:"role_ids"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}

	// Get current user ID from context (admin performing the action)
	assignedBy := c.GetString("user_id")
	if assignedBy == "" {
		assignedBy = "00000000-0000-0000-0000-000000000001" // Default admin user
	}

	// Check governance policies before updating roles
	if err := s.CheckPolicies(c.Request.Context(), userID, "update_roles", req.RoleIDs, c.ClientIP()); err != nil {
		if policyErr, ok := err.(*PolicyViolationError); ok {
			c.JSON(403, gin.H{
				"error":      "Policy violation",
				"violations": policyErr.Violations,
			})
			return
		}
	}

	err := s.UpdateUserRoles(auditCtx(c), userID, req.RoleIDs, assignedBy)
	if err != nil {
		if writeLastAdministrator(c, err) {
			return
		}
		if writeExternalRefusal(c, err) {
			return
		}
		s.logger.Error("failed to update user roles", logsafe.String("user_id", userID), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	c.JSON(200, gin.H{"status": "updated"})
}

func (s *Service) handleListGroups(c *gin.Context) {
	offset := 0
	limit := 20
	if v := c.Query("offset"); v != "" {
		fmt.Sscanf(v, "%d", &offset)
	}
	if offset < 0 {
		offset = 0
	}
	if v := c.Query("limit"); v != "" {
		fmt.Sscanf(v, "%d", &limit)
	}
	if limit < 1 {
		limit = 1
	}
	if limit > 100 {
		limit = 100
	}
	search := c.Query("search")

	groups, total, err := s.ListGroups(c.Request.Context(), offset, limit, search)
	if err != nil {
		s.logger.Error("failed to list groups", zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	c.Header("X-Total-Count", strconv.Itoa(total))
	c.JSON(200, groups)
}

func (s *Service) handleGetGroup(c *gin.Context) {
	groupID := c.Param("id")

	group, err := s.GetGroup(c.Request.Context(), groupID)
	if err != nil {
		c.JSON(404, gin.H{"error": "group not found"})
		return
	}

	c.JSON(200, group)
}

// handleGetGroupMembers lists a group's members.
//
// This used to call the unbounded GetGroupMembers, so the response size was
// whatever the group happened to contain — one request against a large group
// read every row and built every JSON object in memory. It now goes through
// GetGroupMembersPaginated, which the codebase already had.
//
// The response is still a bare JSON array rather than a {items, total} object,
// because the admin console types this endpoint as GroupMember[] and changing
// the shape would break it for no security benefit. Total count is returned in
// X-Total-Count, so a caller can tell when a group has more members than the
// page it received — the bound is visible rather than a silent truncation.
func (s *Service) handleGetGroupMembers(c *gin.Context) {
	groupID := c.Param("id")

	limit := parseBoundedQueryInt(c, "limit", groupMemberPageDefault, 1, groupMemberPageMax)
	offset := parseBoundedQueryInt(c, "offset", 0, 0, math.MaxInt32)

	members, total, err := s.GetGroupMembersPaginated(
		c.Request.Context(), groupID, c.Query("search"), offset, limit)
	if err != nil {
		s.logger.Error("failed to get group members", logsafe.String("group_id", groupID), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	c.Header("X-Total-Count", strconv.Itoa(total))
	c.JSON(200, members)
}

const (
	// groupMemberPageDefault is generous enough that ordinary groups come back
	// whole — the point of the bound is to stop one pathological group from
	// dominating a response, not to paginate everyday use.
	groupMemberPageDefault = 500
	groupMemberPageMax     = 1000
)

// parseBoundedQueryInt reads an integer query parameter, falling back to def
// when absent or unparseable and clamping to [min, max]. Clamping rather than
// erroring keeps a caller that asks for limit=100000 from getting the
// unbounded read back through the front door.
func parseBoundedQueryInt(c *gin.Context, name string, def, min, max int) int {
	raw := c.Query(name)
	if raw == "" {
		return def
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return def
	}
	if v < min {
		return min
	}
	if v > max {
		return max
	}
	return v
}

func (s *Service) handleCreateGroup(c *gin.Context) {
	var group Group
	if err := c.ShouldBindJSON(&group); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	if !requireName(c, "displayName", group.GetName()) {
		return
	}

	if err := s.CreateGroup(auditCtx(c), &group); err != nil {
		if errors.Is(err, ErrInvalidGroupMaxMembers) {
			c.JSON(400, gin.H{"error": err.Error(), "code": "invalid_max_members"})
			return
		}
		if errors.Is(err, ErrGroupAlreadyExists) {
			c.JSON(409, gin.H{"error": err.Error(), "code": "group_exists"})
			return
		}
		s.logger.Error("failed to create group", zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	s.emitGroupLifecycleEvent(c.Request.Context(), webhooks.EventGroupCreated, group.ID, getActorID(c))
	c.JSON(201, group)
}

func (s *Service) handleUpdateGroup(c *gin.Context) {
	groupID := c.Param("id")

	var group Group
	if err := c.ShouldBindJSON(&group); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	if !requireName(c, "displayName", group.GetName()) {
		return
	}

	group.ID = groupID
	if err := s.UpdateGroup(c.Request.Context(), &group); err != nil {
		if writeExternalRefusal(c, err) {
			return
		}
		if errors.Is(err, ErrInvalidGroupMaxMembers) {
			c.JSON(400, gin.H{"error": err.Error(), "code": "invalid_max_members"})
			return
		}
		if errors.Is(err, ErrGroupAlreadyExists) {
			c.JSON(409, gin.H{"error": err.Error(), "code": "group_exists"})
			return
		}
		if errors.Is(err, ErrGroupNotFound) {
			c.JSON(404, gin.H{"error": "group not found"})
			return
		}
		s.logger.Error("failed to update group", logsafe.String("group_id", groupID), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	s.emitGroupLifecycleEvent(c.Request.Context(), webhooks.EventGroupUpdated, groupID, getActorID(c))
	c.JSON(200, group)
}

func (s *Service) handleDeleteGroup(c *gin.Context) {
	groupID := c.Param("id")

	if err := s.DeleteGroup(auditCtx(c), groupID); err != nil {
		s.logger.Error("failed to delete group", logsafe.String("group_id", groupID), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	s.emitGroupLifecycleEvent(c.Request.Context(), webhooks.EventGroupDeleted, groupID, getActorID(c))
	c.JSON(204, nil)
}

func (s *Service) handleAddGroupMember(c *gin.Context) {
	groupID := c.Param("id")

	var req struct {
		UserID string `json:"user_id" binding:"required"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}

	// Check governance policies (timebound, location) before adding member
	if err := s.CheckPolicies(c.Request.Context(), req.UserID, "add_group_member", nil, c.ClientIP()); err != nil {
		if policyErr, ok := err.(*PolicyViolationError); ok {
			c.JSON(403, gin.H{
				"error":      "Policy violation",
				"violations": policyErr.Violations,
			})
			return
		}
	}

	if err := s.AddGroupMember(auditCtx(c), groupID, req.UserID); err != nil {
		if writeExternalRefusal(c, err) {
			return
		}
		if strings.Contains(err.Error(), "not found") {
			c.JSON(404, gin.H{"error": err.Error()})
			return
		}
		if strings.Contains(err.Error(), "already a member") || strings.Contains(err.Error(), "maximum member limit") {
			c.JSON(400, gin.H{"error": err.Error()})
			return
		}
		s.logger.Error("failed to add group member", logsafe.String("group_id", groupID), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	// The event a downstream system needs in order to GRANT the access that
	// comes with the group.
	s.emitGroupLifecycleEvent(c.Request.Context(), webhooks.EventGroupMemberAdded, groupID, getActorID(c), req.UserID)
	c.JSON(200, gin.H{"status": "member added"})
}

func (s *Service) handleRemoveGroupMember(c *gin.Context) {
	groupID := c.Param("id")
	userID := c.Param("userId")

	// Check governance policies (timebound, location) before removing member
	if err := s.CheckPolicies(c.Request.Context(), userID, "remove_group_member", nil, c.ClientIP()); err != nil {
		if policyErr, ok := err.(*PolicyViolationError); ok {
			c.JSON(403, gin.H{
				"error":      "Policy violation",
				"violations": policyErr.Violations,
			})
			return
		}
	}

	if err := s.RemoveGroupMember(auditCtx(c), groupID, userID); err != nil {
		if strings.Contains(err.Error(), "not a member") {
			c.JSON(400, gin.H{"error": err.Error()})
			return
		}
		s.logger.Error("failed to remove group member", logsafe.String("group_id", groupID), logsafe.String("user_id", userID), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	// And the event it needs in order to REVOKE it again.
	s.emitGroupLifecycleEvent(c.Request.Context(), webhooks.EventGroupMemberRemoved, groupID, getActorID(c), userID)
	c.JSON(200, gin.H{"status": "member removed"})
}

func (s *Service) handleGetSubgroups(c *gin.Context) {
	parentID := c.Param("id")

	subgroups, err := s.GetSubgroups(c.Request.Context(), parentID)
	if err != nil {
		s.logger.Error("failed to get subgroups", logsafe.String("parent_id", parentID), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	c.JSON(200, subgroups)
}

func (s *Service) handleSearchUsers(c *gin.Context) {
	query := c.Query("q")
	if query == "" {
		c.JSON(400, gin.H{"error": "search query is required"})
		return
	}

	limitStr := c.DefaultQuery("limit", "20")
	limit, _ := strconv.Atoi(limitStr)
	if limit < 1 {
		limit = 1
	}
	if limit > 100 {
		limit = 100
	}

	users, err := s.SearchUsers(c.Request.Context(), query, limit)
	if err != nil {
		s.logger.Error("failed to search users", zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	c.JSON(200, users)
}

// MFA HTTP Handlers

func (s *Service) handleSetupTOTP(c *gin.Context) {
	userID := c.GetString("user_id") // From JWT middleware
	if userID == "" {
		c.JSON(401, gin.H{"error": "unauthenticated"})
		return
	}

	enrollment, err := s.GenerateTOTPSecret(c.Request.Context(), userID)
	if err != nil {
		s.logger.Error("failed to setup TOTP", zap.String("user_id", userID), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	c.JSON(200, enrollment)
}

func (s *Service) handleEnrollTOTP(c *gin.Context) {
	userID := c.GetString("user_id") // From JWT middleware
	if userID == "" {
		c.JSON(401, gin.H{"error": "unauthenticated"})
		return
	}

	var req struct {
		Secret string `json:"secret" binding:"required"`
		Code   string `json:"code" binding:"required"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}

	err := s.EnrollTOTP(auditCtx(c), userID, req.Secret, req.Code)
	if err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}

	c.JSON(200, gin.H{"status": "enrolled"})
}

func (s *Service) handleVerifyTOTP(c *gin.Context) {
	userID := c.GetString("user_id") // From JWT middleware
	if userID == "" {
		c.JSON(401, gin.H{"error": "unauthenticated"})
		return
	}

	var req TOTPVerification
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}

	valid, err := s.VerifyTOTP(c.Request.Context(), userID, req.Code)
	if err != nil {
		s.logger.Error("failed to verify TOTP", zap.String("user_id", userID), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	c.JSON(200, gin.H{"valid": valid})
}

func (s *Service) handleGetTOTPStatus(c *gin.Context) {
	userID := c.GetString("user_id") // From JWT middleware
	if userID == "" {
		c.JSON(401, gin.H{"error": "unauthenticated"})
		return
	}

	status, err := s.GetTOTPStatus(c.Request.Context(), userID)
	if err != nil {
		s.logger.Error("failed to get TOTP status", zap.String("user_id", userID), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	c.JSON(200, status)
}

func (s *Service) handleDisableTOTP(c *gin.Context) {
	userID := c.GetString("user_id") // From JWT middleware
	if userID == "" {
		c.JSON(401, gin.H{"error": "unauthenticated"})
		return
	}

	err := s.DisableTOTP(auditCtx(c), userID)
	if err != nil {
		s.logger.Error("failed to disable TOTP", zap.String("user_id", userID), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	c.JSON(200, gin.H{"status": "disabled"})
}

func (s *Service) handleGenerateBackupCodes(c *gin.Context) {
	userID := c.GetString("user_id") // From JWT middleware
	if userID == "" {
		c.JSON(401, gin.H{"error": "unauthenticated"})
		return
	}

	var req struct {
		Count int `json:"count"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		req.Count = 10 // Default
	}

	codes, err := s.GenerateBackupCodes(auditCtx(c), userID, req.Count)
	if err != nil {
		s.logger.Error("failed to generate backup codes", zap.String("user_id", userID), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	c.JSON(200, gin.H{"backup_codes": codes})
}

func (s *Service) handleVerifyBackupCode(c *gin.Context) {
	userID := c.GetString("user_id") // From JWT middleware
	if userID == "" {
		c.JSON(401, gin.H{"error": "unauthenticated"})
		return
	}

	var req struct {
		Code string `json:"code" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}

	valid, err := s.ValidateBackupCode(c.Request.Context(), userID, req.Code)
	if err != nil {
		s.logger.Error("failed to validate backup code", zap.String("user_id", userID), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	c.JSON(200, gin.H{"valid": valid})
}

func (s *Service) handleGetBackupCodeCount(c *gin.Context) {
	userID := c.GetString("user_id") // From JWT middleware
	if userID == "" {
		c.JSON(401, gin.H{"error": "unauthenticated"})
		return
	}

	count, err := s.GetRemainingBackupCodes(c.Request.Context(), userID)
	if err != nil {
		s.logger.Error("failed to get remaining backup codes", zap.String("user_id", userID), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	c.JSON(200, gin.H{"remaining_codes": count})
}

// User Self-Service Handlers

func (s *Service) handleGetCurrentUser(c *gin.Context) {
	userID := c.GetString("user_id") // From JWT middleware
	if userID == "" {
		c.JSON(401, gin.H{"error": "unauthenticated"})
		return
	}

	user, err := s.GetUser(c.Request.Context(), userID)
	if err != nil {
		c.JSON(404, gin.H{"error": "user not found"})
		return
	}

	// Get MFA status
	totpStatus, err := s.GetTOTPStatus(c.Request.Context(), userID)
	if err != nil {
		s.logger.Warn("Failed to get MFA status", zap.Error(err))
	}

	// Build MFA methods list
	mfaMethods := []string{}
	if totpStatus.Enabled {
		mfaMethods = append(mfaMethods, "totp")
	}

	// Return user profile with camelCase fields matching frontend expectations
	c.JSON(200, gin.H{
		"id":            user.ID,
		"username":      user.GetUsername(),
		"email":         user.GetEmail(),
		"firstName":     user.GetFirstName(),
		"lastName":      user.GetLastName(),
		"enabled":       user.Enabled,
		"emailVerified": user.EmailVerified,
		"createdAt":     user.CreatedAt,
		"mfaEnabled":    totpStatus.Enabled,
		"mfaMethods":    mfaMethods,
	})
}

func (s *Service) handleUpdateCurrentUser(c *gin.Context) {
	userID := c.GetString("user_id") // From JWT middleware
	if userID == "" {
		c.JSON(401, gin.H{"error": "unauthenticated"})
		return
	}

	// A field the request leaves out keeps its value. They were plain values,
	// so a field left out was taken as its zero value. The console's "Update"
	// sends the names and the address but not `enabled`, so it handed
	// UpdateUser a disabled user, and UpdateUser deprovisions one: every
	// profile update ended the user's sessions and revoked their access
	// tokens, API keys and PAM grants (the row itself stayed enabled). Its
	// "account enabled" switch, which sends only that, blanked the names and
	// the address.
	var req struct {
		FirstName *string `json:"firstName"`
		LastName  *string `json:"lastName"`
		Email     *string `json:"email"`
		Enabled   *bool   `json:"enabled"`
		factorProof
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}

	// Get current user
	user, err := s.GetUser(c.Request.Context(), userID)
	if err != nil {
		c.JSON(404, gin.H{"error": "user not found"})
		return
	}

	// The address is where a password reset and a sign-in link are sent, so
	// changing it is a way to the password: with it, whoever holds only the
	// token could reset the password and then give it as the proof a factor
	// change asks for. It needs the password too. And the new address has not
	// been verified: email_verified goes back to false, which the ID token and
	// UserInfo report, until the link sent to it is followed.
	emailChanged := req.Email != nil && !strings.EqualFold(strings.TrimSpace(*req.Email), strings.TrimSpace(user.GetEmail()))
	if emailChanged {
		if !s.checkFactorProof(c, userID, proofNeed{required: true}, req.factorProof) {
			return
		}
		user.SetEmail(strings.TrimSpace(*req.Email))
		user.EmailVerified = false
	}
	if req.FirstName != nil {
		user.SetFirstName(*req.FirstName)
	}
	if req.LastName != nil {
		user.SetLastName(*req.LastName)
	}
	if req.Enabled != nil {
		// A person may close their own account, not reopen one that was closed.
		if *req.Enabled && !user.Enabled {
			c.JSON(403, gin.H{"error": "only an administrator can enable an account"})
			return
		}
		user.Enabled = *req.Enabled
	}

	if err := s.UpdateUser(auditCtx(c), user); err != nil {
		if writeLastAdministrator(c, err) {
			return
		}
		s.logger.Error("failed to update current user", zap.String("user_id", userID), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	if emailChanged {
		s.sendAddressVerification(c.Request.Context(), user)
	}

	c.JSON(200, gin.H{
		"id":            user.ID,
		"username":      user.GetUsername(),
		"email":         user.GetEmail(),
		"firstName":     user.GetFirstName(),
		"lastName":      user.GetLastName(),
		"enabled":       user.Enabled,
		"emailVerified": user.EmailVerified,
		"createdAt":     user.CreatedAt,
	})
}

// sendAddressVerification sends a verification link to the user's current
// address, as creating the user does. Best-effort: with no email service, or
// a token that cannot be stored, the address stays unverified until the user
// asks again (POST /resend-verification).
func (s *Service) sendAddressVerification(ctx context.Context, user *User) {
	if s.emailService == nil {
		return
	}
	org, err := orgctx.From(ctx)
	if err != nil {
		return
	}
	token := rand.Text()
	if _, err := s.db.Pool.Exec(ctx,
		"INSERT INTO email_verification_tokens (user_id, token, expires_at, org_id) VALUES ($1, $2, NOW() + INTERVAL '24 hours', $3)",
		user.ID, token, org.ID); err != nil {
		s.logger.Warn("could not store a verification token for a changed address", zap.Error(err))
		return
	}
	if err := s.emailService.SendVerificationEmail(ctx, user.GetEmail(), user.GetFirstName(), token, s.publicBaseURL()); err != nil {
		s.logger.Warn("could not send the verification email for a changed address", zap.Error(err))
	}
}

func (s *Service) handleChangePassword(c *gin.Context) {
	userID := c.GetString("user_id") // From JWT middleware
	if userID == "" {
		c.JSON(401, gin.H{"error": "unauthenticated"})
		return
	}

	var req struct {
		CurrentPassword string `json:"currentPassword" binding:"required"`
		NewPassword     string `json:"newPassword" binding:"required"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}

	// The session the request's token was minted on survives the change;
	// every other session of the user ends with the old password.
	warnings, err := s.ChangeOwnPassword(c.Request.Context(), userID, req.CurrentPassword, req.NewPassword, c.GetString("session_id"))
	var refused *PasswordChangeError
	switch {
	case errors.As(err, &refused):
		c.JSON(400, gin.H{"error": refused.Message})
	case err != nil:
		s.logger.Error("failed to change password", logsafe.String("user_id", userID), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
	case len(warnings) > 0:
		c.JSON(200, gin.H{
			"status":  "password changed",
			"warning": "Your password was changed. " + strings.Join(warnings, " "),
		})
	default:
		c.JSON(200, gin.H{"status": "password changed"})
	}
}

func (s *Service) handleGetPasswordInfo(c *gin.Context) {
	userID := c.GetString("user_id")
	if userID == "" {
		c.JSON(401, gin.H{"error": "unauthenticated"})
		return
	}

	org, err := orgctx.From(c.Request.Context())
	if err != nil {
		c.JSON(404, gin.H{"error": "user not found"})
		return
	}

	var source *string
	var passwordChangedAt *time.Time
	var passwordMustChange bool
	err = s.db.Pool.QueryRow(c.Request.Context(), `
		SELECT source, password_changed_at, password_must_change FROM users WHERE id = $1 AND org_id = $2
	`, userID, org.ID).Scan(&source, &passwordChangedAt, &passwordMustChange)
	if err != nil {
		c.JSON(404, gin.H{"error": "user not found"})
		return
	}

	isDirectory := source != nil && (*source == "ldap" || *source == "active_directory" || *source == "azure_ad")
	isLDAP := source != nil && (*source == "ldap" || *source == "active_directory")
	isAzureAD := source != nil && *source == "azure_ad"
	resp := gin.H{
		"is_ldap":              isLDAP,
		"is_directory_managed": isDirectory,
		"is_azure_ad":          isAzureAD,
		"password_must_change": passwordMustChange,
	}
	if source != nil {
		resp["source"] = *source
	} else {
		resp["source"] = "local"
	}
	if passwordChangedAt != nil {
		resp["password_changed_at"] = passwordChangedAt
	}
	c.JSON(200, resp)
}

func (s *Service) handleSetupUserMFA(c *gin.Context) {
	userID := c.GetString("user_id") // From JWT middleware
	if userID == "" {
		c.JSON(401, gin.H{"error": "unauthenticated"})
		return
	}

	enrollment, err := s.GenerateTOTPSecret(c.Request.Context(), userID)
	if err != nil {
		s.logger.Error("failed to setup user MFA", zap.String("user_id", userID), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	// Cache the secret in Redis so handleEnableUserMFA can retrieve it
	cacheKey := fmt.Sprintf("mfa_setup:%s", userID)
	if s.redis != nil {
		s.redis.Client.Set(c.Request.Context(), cacheKey, enrollment.Secret, 10*time.Minute)
	}

	c.JSON(200, gin.H{
		"secret":    enrollment.Secret,
		"qrCodeUrl": enrollment.QRCodeURL,
	})
}

func (s *Service) handleEnableUserMFA(c *gin.Context) {
	userID := c.GetString("user_id") // From JWT middleware
	if userID == "" {
		c.JSON(401, gin.H{"error": "unauthenticated"})
		return
	}

	var req struct {
		Code string `json:"code" binding:"required"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}

	// Retrieve the cached secret from the setup step
	cacheKey := fmt.Sprintf("mfa_setup:%s", userID)
	var secret string
	if s.redis != nil {
		var err error
		secret, err = s.redis.Client.Get(c.Request.Context(), cacheKey).Result()
		if err != nil || secret == "" {
			c.JSON(400, gin.H{"error": "MFA setup expired or not initiated. Please start setup again."})
			return
		}
	} else {
		c.JSON(500, gin.H{"error": "cache unavailable"})
		return
	}

	err := s.EnrollTOTP(auditCtx(c), userID, secret, req.Code)
	if err != nil {
		c.JSON(400, gin.H{"error": "invalid verification code"})
		return
	}

	// Clear the cached secret after successful enrollment
	s.redis.Client.Del(c.Request.Context(), cacheKey)

	// Generate backup codes
	backupCodes, err := s.GenerateBackupCodes(auditCtx(c), userID, 10)
	if err != nil {
		s.logger.Warn("Failed to generate backup codes", zap.Error(err))
	}

	c.JSON(200, gin.H{
		"status":      "mfa enabled",
		"backupCodes": backupCodes,
	})
}

func (s *Service) handleDisableUserMFA(c *gin.Context) {
	userID := c.GetString("user_id") // From JWT middleware
	if userID == "" {
		c.JSON(401, gin.H{"error": "unauthenticated"})
		return
	}

	err := s.DisableTOTP(auditCtx(c), userID)
	if err != nil {
		s.logger.Error("failed to disable user MFA", zap.String("user_id", userID), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	c.JSON(200, gin.H{"status": "mfa disabled"})
}

func (s *Service) handleExportUsersCSV(c *gin.Context) {
	users, _, err := s.ListUsers(c.Request.Context(), 0, 10000)
	if err != nil {
		s.logger.Error("failed to export users CSV", zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	c.Header("Content-Type", "text/csv; charset=utf-8")
	c.Header("Content-Disposition", "attachment; filename=users.csv")

	writer := csv.NewWriter(c.Writer)
	writer.Write([]string{"username", "email", "first_name", "last_name", "enabled"})

	for _, u := range users {
		enabled := "true"
		if !u.Enabled {
			enabled = "false"
		}
		writer.Write([]string{u.GetUsername(), u.GetEmail(), u.GetFirstName(), u.GetLastName(), enabled})
	}
	writer.Flush()
}

func (s *Service) handleImportUsersCSV(c *gin.Context) {
	file, _, err := c.Request.FormFile("file")
	if err != nil {
		c.JSON(400, gin.H{"error": "file is required"})
		return
	}
	defer file.Close()

	reader := csv.NewReader(file)

	// Read header
	header, err := reader.Read()
	if err != nil {
		c.JSON(400, gin.H{"error": "invalid CSV file"})
		return
	}

	// Build column index map
	colIndex := make(map[string]int)
	for i, col := range header {
		colIndex[strings.ToLower(strings.TrimSpace(col))] = i
	}

	var total, created, errCount int
	var importErrors []string

	for {
		record, err := reader.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			errCount++
			importErrors = append(importErrors, fmt.Sprintf("Row %d: invalid CSV row", total+2))
			continue
		}
		total++

		getField := func(name string) string {
			if idx, ok := colIndex[name]; ok && idx < len(record) {
				return strings.TrimSpace(record[idx])
			}
			return ""
		}

		username := getField("username")
		email := getField("email")
		if username == "" || email == "" {
			errCount++
			importErrors = append(importErrors, fmt.Sprintf("Row %d: username and email are required", total+1))
			continue
		}

		user := &User{
			UserName: username,
			Emails:   []Email{{Value: email, Primary: boolPtr(true)}},
			Name:     &Name{GivenName: stringPtr(getField("first_name")), FamilyName: stringPtr(getField("last_name"))},
			Enabled:  getField("enabled") != "false",
		}
		user.SetEmailVerified(false)

		if err := s.CreateUser(c.Request.Context(), user); err != nil {
			errCount++
			importErrors = append(importErrors, fmt.Sprintf("Row %d: %s", total+1, err.Error()))
			continue
		}
		created++
	}

	c.JSON(200, gin.H{
		"total":   total,
		"created": created,
		"errors":  errCount,
		"details": importErrors,
	})
}

func (s *Service) handleForgotPassword(c *gin.Context) {
	var req struct {
		Email string `json:"email"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": "email is required"})
		return
	}

	ctx := c.Request.Context()
	// The org is resolved (subdomain/default) before this public
	// endpoint runs, so reset is scoped to the caller's tenant: the
	// same email in another org must not yield a token here.
	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(200, gin.H{"message": "If an account with that email exists, a password reset link has been sent."})
		return
	}

	// Opportunistic cleanup of this org's expired/used tokens
	//silentwrite:ok redemption re-checks expires_at and used_at under a row lock, so a token this
	// misses is refused on its own terms; all that is lost is a row nobody can spend.
	s.db.Pool.Exec(ctx, "DELETE FROM password_reset_tokens WHERE (expires_at < NOW() OR used_at IS NOT NULL) AND org_id = $1", org.ID)

	// Always return success to prevent email enumeration
	// Look up user by email, including source
	var userID string
	var source *string
	err = s.db.Pool.QueryRow(ctx,
		"SELECT id, source FROM users WHERE email = $1 AND enabled = true AND org_id = $2", req.Email, org.ID).Scan(&userID, &source)
	if err != nil {
		// User not found - still return success
		c.JSON(200, gin.H{"message": "If an account with that email exists, a password reset link has been sent."})
		return
	}

	// Directory-managed users cannot use email-based password reset
	if source != nil && (*source == "ldap" || *source == "active_directory" || *source == "azure_ad") {
		note := "This account is managed by Active Directory. Please contact your administrator to reset your password."
		if *source == "azure_ad" {
			note = "This account is managed by Azure Active Directory. Use the Azure AD portal or your organization's self-service password reset."
		}
		c.JSON(200, gin.H{
			"message": "If an account with that email exists, a password reset link has been sent.",
			"note":    note,
		})
		return
	}

	// Generate token
	tokenBytes := make([]byte, 32)
	rand.Read(tokenBytes)
	token := hex.EncodeToString(tokenBytes)

	// Store token with 1 hour expiry
	_, err = s.db.Pool.Exec(ctx, `
		INSERT INTO password_reset_tokens (user_id, token, expires_at, org_id)
		VALUES ($1, $2, $3, $4)
	`, userID, token, time.Now().Add(1*time.Hour), org.ID)
	if err != nil {
		s.logger.Error("Failed to create password reset token", zap.Error(err))
		c.JSON(200, gin.H{"message": "If an account with that email exists, a password reset link has been sent."})
		return
	}

	// SECURITY: never log the token or the reset URL. A password-reset token is
	// a single-use account-takeover credential for its 1h lifetime, so writing
	// it to the application log hands anyone with log access (or anything that
	// ships logs onward) the ability to take over the account. Log only that a
	// reset was requested, for rate-limit/abuse investigation.
	s.logger.Info("Password reset token created", zap.String("email", logsafe.Clean(req.Email)))

	// Send password reset email
	if s.emailService != nil {
		var firstName string
		s.db.Pool.QueryRow(ctx,
			"SELECT first_name FROM users WHERE id = $1 AND org_id = $2", userID, org.ID).Scan(&firstName)
		baseURL := s.publicBaseURL()
		if err := s.emailService.SendPasswordResetEmail(ctx, req.Email, firstName, token, baseURL, time.Hour); err != nil {
			s.logger.Error("Failed to send password reset email", zap.Error(err))
		}
	}

	c.JSON(200, gin.H{"message": "If an account with that email exists, a password reset link has been sent."})
}

func (s *Service) handleResetPassword(c *gin.Context) {
	var req struct {
		Token    string `json:"token"`
		Password string `json:"password"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": "token and password are required"})
		return
	}

	ctx := c.Request.Context()
	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(400, gin.H{"error": "Invalid or expired reset token"})
		return
	}

	// Whose token it is, for the rule about names. It is claimed below; one
	// that is not good is refused before the password is judged.
	var username, address string
	if err := s.db.Pool.QueryRow(ctx, `
		SELECT COALESCE(u.username, ''), COALESCE(u.email, '')
		FROM password_reset_tokens t JOIN users u ON u.id = t.user_id AND u.org_id = t.org_id
		WHERE t.token = $1 AND t.org_id = $2 AND t.expires_at > NOW() AND t.used_at IS NULL
	`, req.Token, org.ID).Scan(&username, &address); err != nil {
		if !errors.Is(err, pgx.ErrNoRows) {
			s.logger.Error("could not read a password reset token", zap.Error(err))
			c.JSON(500, gin.H{"error": "Failed to reset password"})
			return
		}
		c.JSON(400, gin.H{"error": "Invalid or expired reset token"})
		return
	}
	if err := s.CheckNewPassword(ctx, req.Password, username, address); err != nil {
		var refused *PasswordPolicyError
		if errors.As(err, &refused) {
			c.JSON(400, gin.H{"error": "password_policy_violation", "violations": refused.Violations})
			return
		}
		c.JSON(500, gin.H{"error": "Failed to process password"})
		return
	}

	// Hash before opening the transaction: a memory-hard hash takes tens of
	// milliseconds, and holding the token's row lock for that long would
	// serialize unrelated resets behind it.
	hashedPassword, err := pwhash.Hash(req.Password)
	if err != nil {
		c.JSON(500, gin.H{"error": "Failed to process password"})
		return
	}

	// Claiming the token and setting the password are one transaction.
	//
	// This used to SELECT used_at, check it in Go, update the password, and
	// then mark the token used in a separate statement whose error was
	// discarded. Two failures came out of that: two requests carrying the same
	// token could both pass the check and both reset the password, and a failed
	// "mark used" left a token that had already reset a password still usable —
	// silently, because nothing looked at the error.
	//
	// The UPDATE below claims the token and rejects it in the same statement:
	// `used_at IS NULL` is evaluated under the row lock, so exactly one
	// concurrent caller can match. Wrapping it with the password write means a
	// failure there rolls the claim back, so the token is not burned by an
	// error the user did not cause — it is spent only when the reset actually
	// happened.
	tx, err := s.db.Pool.Begin(ctx)
	if err != nil {
		c.JSON(500, gin.H{"error": "Failed to reset password"})
		return
	}
	defer tx.Rollback(ctx)

	var userID string
	err = tx.QueryRow(ctx, `
		UPDATE password_reset_tokens
		SET used_at = NOW()
		WHERE token = $1 AND org_id = $2 AND expires_at > NOW() AND used_at IS NULL
		RETURNING user_id
	`, req.Token, org.ID).Scan(&userID)
	if err != nil {
		// No row matched: the token is unknown, expired, or already spent.
		// These are deliberately one message — distinguishing them tells an
		// attacker holding a token whether it was ever valid.
		c.JSON(400, gin.H{"error": "Invalid or expired reset token"})
		return
	}

	if _, err = tx.Exec(ctx,
		"UPDATE users SET password_hash = $1, password_changed_at = NOW(), password_must_change = false, updated_at = NOW() WHERE id = $2 AND org_id = $3",
		hashedPassword, userID, org.ID); err != nil {
		c.JSON(500, gin.H{"error": "Failed to update password"})
		return
	}

	// A reset is made because the password is lost or no longer trusted, so
	// every session it opened ends, in this same transaction: no session is
	// kept, because the person resetting is not signed in.
	ended, err := endSessionsOnPasswordChange(ctx, tx, org.ID, userID, "")
	if err != nil {
		s.logger.Error("password reset refused: the user's sessions could not be ended",
			zap.String("user_id", logsafe.Clean(userID)), zap.Error(err))
		c.JSON(500, gin.H{"error": "Failed to reset password"})
		return
	}

	if err := tx.Commit(ctx); err != nil {
		s.logger.Error("failed to commit password reset",
			zap.String("user_id", logsafe.Clean(userID)), zap.Error(err))
		c.JSON(500, gin.H{"error": "Failed to update password"})
		return
	}
	s.afterPasswordChangeEndedSessions(ctx, userID, ended)

	s.logAuditEvent(ctx, "identity", "security", "user.password_reset", "success",
		userID, userID, "user", map[string]interface{}{"sessions_ended": len(ended)})

	c.JSON(200, gin.H{"message": "Password has been reset successfully"})
}

// handleAdminResetPassword allows admins to trigger a password reset email for a user.
// For LDAP users, it resets the password directly in AD and flags password_must_change.
func (s *Service) handleAdminResetPassword(c *gin.Context) {
	userID := c.Param("id")
	ctx := c.Request.Context()

	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(404, gin.H{"error": "User not found"})
		return
	}

	// Get user info including source
	var email, firstName, username string
	var source *string
	var directoryID *string
	err = s.db.Pool.QueryRow(ctx,
		"SELECT email, first_name, username, source, directory_id FROM users WHERE id = $1 AND org_id = $2 AND enabled = true",
		userID, org.ID).Scan(&email, &firstName, &username, &source, &directoryID)
	if err != nil {
		c.JSON(404, gin.H{"error": "User not found"})
		return
	}

	adminID, _ := c.Get("user_id")

	// Directory-managed user — reset password via directory
	if source != nil && (*source == "ldap" || *source == "active_directory" || *source == "azure_ad") && directoryID != nil && s.directoryService != nil {
		var req struct {
			NewPassword string `json:"newPassword"`
		}
		c.ShouldBindJSON(&req)

		if req.NewPassword == "" {
			// Generate a temporary password if not provided
			tokenBytes := make([]byte, 16)
			rand.Read(tokenBytes)
			req.NewPassword = "Tmp!" + hex.EncodeToString(tokenBytes)[:12]
		} else if err := s.CheckNewDirectoryPassword(ctx, req.NewPassword, username, email); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}

		if err := s.directoryService.ResetPassword(ctx, *directoryID, username, req.NewPassword); err != nil {
			s.logger.Error("Failed to reset directory password",
				zap.String("admin_id", fmt.Sprintf("%v", adminID)),
				logsafe.String("target_user_id", userID),
				zap.String("source", *source),
				zap.Error(err))
			c.JSON(500, gin.H{"error": "Failed to reset directory password"})
			return
		}

		// The directory holds the new password now, and every session the old
		// one opened ends with it. Ended before the flag below is written, and
		// whether or not that write succeeds: the old password is gone either
		// way.
		sessionsErr := s.RevokeUserSessionsOnPasswordChange(ctx, userID, "")
		if sessionsErr != nil {
			s.logger.Error("directory password reset, but the user's sessions were not ended",
				zap.String("admin_id", fmt.Sprintf("%v", adminID)),
				logsafe.String("target_user_id", userID), zap.Error(sessionsErr))
		}

		// Mark password_must_change so user is prompted at next login.
		//
		// This is the whole point of an admin-issued temporary password: it is
		// meant to survive exactly one sign-in. The error was discarded and the
		// response said "User must change password at next login" regardless,
		// so a failed write left a password the admin typed -- or one generated
		// above and read out over the phone -- valid indefinitely, with nothing
		// to say the rotation was never armed.
		//
		// The directory password is already reset and cannot be put back, so
		// the answer names the half that worked and the halves that did not.
		const sessionsNotEnded = "This user's existing sessions could not be ended and are still signed in — end them from the Sessions page."
		if _, err := s.db.Pool.Exec(ctx,
			`UPDATE users SET password_must_change = true, password_changed_at = NOW() WHERE id = $1 AND org_id = $2`,
			userID, org.ID,
		); err != nil {
			s.logger.Error("directory password reset but password_must_change was not set; "+
				"the temporary password will not be forced to change",
				zap.String("admin_id", fmt.Sprintf("%v", adminID)),
				logsafe.String("target_user_id", userID), zap.Error(err))
			msg := "The directory password was reset, but this user could not be marked as needing to change it. The temporary password will NOT expire at first sign-in — reset it again, or set the requirement by hand."
			if sessionsErr != nil {
				msg += " " + sessionsNotEnded
			}
			c.JSON(500, gin.H{"error": msg, "source": *source})
			return
		}
		if sessionsErr != nil {
			c.JSON(500, gin.H{
				"error":  "The directory password was reset. " + sessionsNotEnded,
				"source": *source,
			})
			return
		}

		s.logger.Info("Admin reset directory password",
			zap.String("admin_id", fmt.Sprintf("%v", adminID)),
			logsafe.String("target_user_id", userID),
			zap.String("source", *source))

		c.JSON(200, gin.H{
			"message": "Directory password has been reset. User must change password at next login.",
			"source":  *source,
		})
		return
	}

	// Local user — existing email reset flow
	tokenBytes := make([]byte, 32)
	rand.Read(tokenBytes)
	token := hex.EncodeToString(tokenBytes)

	_, err = s.db.Pool.Exec(ctx, `
		INSERT INTO password_reset_tokens (user_id, token, expires_at, org_id)
		VALUES ($1, $2, $3, $4)
	`, userID, token, time.Now().Add(24*time.Hour), org.ID)
	if err != nil {
		s.logger.Error("Failed to create password reset token", zap.Error(err))
		c.JSON(500, gin.H{"error": "Failed to create reset token"})
		return
	}

	s.logger.Info("Admin triggered password reset",
		zap.String("admin_id", fmt.Sprintf("%v", adminID)),
		logsafe.String("target_user_id", userID),
		zap.String("target_email", email))

	if s.emailService != nil {
		baseURL := s.publicBaseURL()
		if err := s.emailService.SendPasswordResetEmail(ctx, email, firstName, token, baseURL, 24*time.Hour); err != nil {
			s.logger.Error("Failed to send password reset email", zap.Error(err))
			c.JSON(500, gin.H{"error": "Failed to send reset email"})
			return
		}
	}

	c.JSON(200, gin.H{"message": "Password reset email sent successfully"})
}

// handleAdminSetPassword directly sets a local user's password (admin-only).
// This is the "bypass email-reset" path needed for admin-driven onboarding
// of non-SSO users (and for integration tests that need a working login on a
// freshly-created user). For LDAP/AD/Azure users, callers should keep using
// reset-password — directory-managed passwords are out-of-band by definition.
func (s *Service) handleAdminSetPassword(c *gin.Context) {
	userIDRaw := c.Param("id")
	ctx := c.Request.Context()

	// Validate userID is a UUID before anything else: keeps log statements
	// (which include the userID) free of arbitrary user-controlled bytes,
	// turns malformed paths into 400 instead of 404, and avoids passing
	// adversarial input into SQL parameter binding even though pgx already
	// parameterizes safely.
	userID, uerr := uuid.Parse(userIDRaw)
	if uerr != nil {
		c.JSON(400, gin.H{"error": "user id must be a UUID"})
		return
	}
	userIDStr := userID.String()

	var req struct {
		Password string `json:"password" binding:"required"`
		// Left out, the password is temporary unless it is the caller's own:
		// someone else knows it.
		Temporary *bool `json:"temporary"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	temporary := userIDStr != c.GetString("user_id")
	if req.Temporary != nil {
		temporary = *req.Temporary
	}

	// Reject empty / clearly too-short passwords up front. SetPassword will
	// also enforce the configured policy.
	if len(req.Password) < 8 {
		c.JSON(400, gin.H{"error": "password must be at least 8 characters"})
		return
	}

	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(404, gin.H{"error": "User not found"})
		return
	}

	// Confirm the user exists and is a local account; directory-managed
	// passwords must be changed via the directory, not here.
	var source *string
	err = s.db.Pool.QueryRow(ctx,
		"SELECT source FROM users WHERE id = $1 AND org_id = $2 AND enabled = true", userIDStr, org.ID,
	).Scan(&source)
	if err != nil {
		c.JSON(404, gin.H{"error": "User not found"})
		return
	}
	if source != nil && (*source == "ldap" || *source == "active_directory" || *source == "azure_ad") {
		c.JSON(400, gin.H{
			"error": "Password for directory-managed users must be set via the directory; use reset-password instead.",
		})
		return
	}

	if err := s.SetPassword(ctx, userIDStr, req.Password, temporary); err != nil {
		var refused *PasswordPolicyError
		if errors.As(err, &refused) {
			c.JSON(400, gin.H{"error": refused.Error()})
			return
		}
		s.logger.Error("admin set-password failed",
			zap.String("target_user_id", userIDStr),
			zap.Error(err))
		c.JSON(500, gin.H{"error": "failed to set password"})
		return
	}

	if adminID, ok := c.Get("user_id"); ok {
		s.logger.Info("admin set user password directly",
			zap.String("admin_id", fmt.Sprintf("%v", adminID)),
			zap.String("target_user_id", userIDStr))
	}

	c.JSON(200, gin.H{"status": "password set", "temporary": temporary})
}

// handleGetMySessions returns the calling user's own active sessions. The
// admin-only counterpart (`/users/:id/sessions`) stays admin-only — this
// route is the self-access path that the user portal needs, sourcing the
// user ID from the authenticated JWT rather than the path.
func (s *Service) handleGetMySessions(c *gin.Context) {
	userID := c.GetString("user_id")
	if userID == "" {
		c.JSON(401, gin.H{"error": "authentication required"})
		return
	}
	sessions, err := s.GetUserSessions(c.Request.Context(), userID)
	if err != nil {
		s.logger.Error("failed to get user sessions for self",
			zap.String("user_id", userID), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}
	// Always emit an empty array (not nil) so client code can iterate
	// unconditionally; matches the shape /api/v1/identity/users/:id/sessions
	// returns for admins.
	if sessions == nil {
		sessions = []Session{}
	}
	c.JSON(200, gin.H{"sessions": sessions})
}

// handleGetMyMFAStatus reports which MFA factors the calling user has
// enrolled. The existing /mfa/methods endpoint returns a method->bool map
// (good for the admin console's enable/disable toggles); /me/mfa/status
// returns the *enabled* method names as an array, which is the shape the
// "is this user MFA-protected?" check actually wants.
func (s *Service) handleGetMyMFAStatus(c *gin.Context) {
	userID := c.GetString("user_id")
	if userID == "" {
		c.JSON(401, gin.H{"error": "authentication required"})
		return
	}
	methodsMap, err := s.GetUserMFAMethods(c.Request.Context(), userID)
	if err != nil {
		s.logger.Error("failed to get MFA methods",
			zap.String("user_id", userID), zap.Error(err))
		c.JSON(500, gin.H{"error": "failed to get MFA methods"})
		return
	}
	enabled := []string{}
	for name, on := range methodsMap {
		if !on {
			continue
		}
		// `backup` (recovery codes) is a fallback mechanism — it's never
		// a *primary* MFA factor on its own. Excluding it from the enabled
		// list matches the "are you MFA-protected?" semantic the caller
		// actually wants: enrolling and then disabling TOTP leaves backup
		// codes lingering in the DB, but that doesn't mean MFA is on.
		if name == "backup" {
			continue
		}
		enabled = append(enabled, name)
	}
	c.JSON(200, gin.H{
		"methods":     enabled,
		"mfa_enabled": len(enabled) > 0,
	})
}

// Permission represents a system permission
type Permission struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Resource    string    `json:"resource"`
	Action      string    `json:"action"`
	CreatedAt   time.Time `json:"created_at"`
}

// ListPermissions returns all available permissions
func (s *Service) ListPermissions(ctx context.Context) ([]Permission, error) {
	rows, err := s.db.Pool.Query(ctx, `
		SELECT id, name, description, resource, action, created_at
		FROM permissions ORDER BY resource, action
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var perms []Permission
	for rows.Next() {
		var p Permission
		if err := rows.Scan(&p.ID, &p.Name, &p.Description, &p.Resource, &p.Action, &p.CreatedAt); err != nil {
			return nil, err
		}
		perms = append(perms, p)
	}
	return perms, nil
}

// GetRolePermissions returns permissions assigned to a role
func (s *Service) GetRolePermissions(ctx context.Context, roleID string) ([]Permission, error) {
	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, err
	}

	rows, err := s.db.Pool.Query(ctx, `
		SELECT p.id, p.name, p.description, p.resource, p.action, p.created_at
		FROM permissions p
		JOIN role_permissions rp ON p.id = rp.permission_id
		WHERE rp.role_id = $1 AND rp.org_id = $2
		ORDER BY p.resource, p.action
	`, roleID, org.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var perms []Permission
	for rows.Next() {
		var p Permission
		if err := rows.Scan(&p.ID, &p.Name, &p.Description, &p.Resource, &p.Action, &p.CreatedAt); err != nil {
			return nil, err
		}
		perms = append(perms, p)
	}
	return perms, nil
}

// SetRolePermissions replaces all permissions for a role
func (s *Service) SetRolePermissions(ctx context.Context, roleID string, permissionIDs []string) error {
	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}

	tx, err := s.db.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	_, err = tx.Exec(ctx, "DELETE FROM role_permissions WHERE role_id = $1 AND org_id = $2", roleID, org.ID)
	if err != nil {
		return err
	}

	for _, permID := range permissionIDs {
		_, err = tx.Exec(ctx, "INSERT INTO role_permissions (role_id, permission_id, org_id) VALUES ($1, $2, $3)", roleID, permID, org.ID)
		if err != nil {
			return err
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return err
	}
	s.invalidatePermissionCache(ctx, roleID)
	return nil
}

// invalidatePermissionCache clears the cached permission sets that a change to
// this role has just made wrong.
//
// A ROLE NAME IS NOT A PATTERN, and this function used to treat it as one. It
// scanned `perms:*<roleName>*`, and role names arrive in a request body that
// nothing validates, so the name was interpolated straight into Redis MATCH
// syntax. Measured, against a real Redis:
//
//   - `ops[x]` opens a character class. `perms:*ops[x]*` looks for "ops"
//     followed by the single character `x`, so the key holding that role's
//     permissions -- which contains a literal `[` -- matched NOTHING. The
//     revoke committed, the API answered 200, and the enforcement point kept
//     granting the permission until the entry expired by itself. In an access
//     control product that is the defect; the cache is only where it lives.
//   - `ops` also matched `devops`, a different role, and the pattern carried no
//     tenant term, so it matched every OTHER organization's entry for a role of
//     that name. The same "admin" exists in every tenant, so one tenant editing
//     a role emptied the cache for every administrator on the install.
//
// Now: scan this organization's entries only, and decide membership by
// comparing decoded role names. PermissionCacheKeyNamesRole is the same code
// that built the key, so the two halves cannot drift apart again -- which is
// how they got here.
func (s *Service) invalidatePermissionCache(ctx context.Context, roleID string) {
	if s.redis == nil || s.redis.Client == nil {
		return
	}
	org, err := orgctx.From(ctx)
	if err != nil {
		return
	}
	var roleName string
	_ = s.db.Pool.QueryRow(ctx, "SELECT name FROM roles WHERE id = $1 AND org_id = $2", roleID, org.ID).Scan(&roleName)
	if roleName == "" {
		return
	}
	iter := s.redis.Client.Scan(ctx, 0, middleware.PermissionCacheOrgPattern(org.ID), 100).Iterator()
	for iter.Next(ctx) {
		key := iter.Val()
		if !middleware.PermissionCacheKeyNamesRole(key, org.ID, roleName) {
			continue
		}
		s.redis.Client.Del(ctx, key)
	}
	if err := iter.Err(); err != nil {
		// A partial scan leaves stale grants in place, which is the failure
		// this function exists to prevent -- so it is said out loud rather
		// than swallowed by a range loop that simply ended early.
		s.logger.Error("permission cache invalidation scan failed; stale grants may persist until the entries expire",
			logsafe.String("role_id", roleID), zap.Error(err))
	}
}

func (s *Service) handleListPermissions(c *gin.Context) {
	perms, err := s.ListPermissions(c.Request.Context())
	if err != nil {
		s.logger.Error("failed to list permissions", zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}
	c.JSON(200, perms)
}

func (s *Service) handleGetRolePermissions(c *gin.Context) {
	roleID := c.Param("id")
	perms, err := s.GetRolePermissions(c.Request.Context(), roleID)
	if err != nil {
		s.logger.Error("failed to get role permissions", logsafe.String("role_id", roleID), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}
	c.JSON(200, perms)
}

func (s *Service) handleSetRolePermissions(c *gin.Context) {
	roleID := c.Param("id")
	var req struct {
		PermissionIDs []string `json:"permission_ids"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	if err := s.SetRolePermissions(c.Request.Context(), roleID, req.PermissionIDs); err != nil {
		s.logger.Error("failed to set role permissions", logsafe.String("role_id", roleID), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}
	c.JSON(200, gin.H{"message": "Permissions updated"})
}

// handleVerifyEmail verifies a user's email address
func (s *Service) handleVerifyEmail(c *gin.Context) {
	var req struct {
		Token string `json:"token" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}

	ctx := c.Request.Context()
	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(400, gin.H{"error": "invalid or expired token"})
		return
	}

	var userID string
	err = s.db.Pool.QueryRow(ctx,
		"SELECT user_id FROM email_verification_tokens WHERE token = $1 AND org_id = $2 AND expires_at > NOW() AND used_at IS NULL",
		req.Token, org.ID).Scan(&userID)
	if err != nil {
		c.JSON(400, gin.H{"error": "invalid or expired token"})
		return
	}

	_, err = s.db.Pool.Exec(ctx, "UPDATE users SET email_verified = true WHERE id = $1 AND org_id = $2", userID, org.ID)
	if err != nil {
		c.JSON(500, gin.H{"error": "failed to verify email"})
		return
	}

	if _, err := s.db.Pool.Exec(ctx,
		"UPDATE email_verification_tokens SET used_at = NOW() WHERE token = $1 AND org_id = $2", req.Token, org.ID); err != nil {
		// SECURITY: log the user, never the token. This branch fires precisely
		// when the token is still unspent, so writing it here would put a live
		// single-use credential in the log — the same mistake that was fixed on
		// the password-reset path.
		s.logger.Error("failed to mark verification token as used",
			zap.String("user_id", logsafe.Clean(userID)), zap.Error(err))
	}

	c.JSON(200, gin.H{"message": "Email verified successfully"})
}

// handleResendVerification resends the verification email
func (s *Service) handleResendVerification(c *gin.Context) {
	userID, _ := c.Get("user_id")

	ctx := c.Request.Context()
	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(404, gin.H{"error": "user not found"})
		return
	}

	var email, firstName string
	err = s.db.Pool.QueryRow(ctx,
		"SELECT email, first_name FROM users WHERE id = $1 AND org_id = $2", userID, org.ID).Scan(&email, &firstName)
	if err != nil {
		c.JSON(404, gin.H{"error": "user not found"})
		return
	}

	token := rand.Text()
	_, err = s.db.Pool.Exec(ctx,
		"INSERT INTO email_verification_tokens (user_id, token, expires_at, org_id) VALUES ($1, $2, NOW() + INTERVAL '24 hours', $3)",
		userID, token, org.ID)
	if err != nil {
		c.JSON(500, gin.H{"error": "failed to create verification token"})
		return
	}

	if s.emailService != nil {
		baseURL := s.publicBaseURL()
		s.emailService.SendVerificationEmail(c.Request.Context(), email, firstName, token, baseURL)
	}

	c.JSON(200, gin.H{"message": "Verification email sent"})
}

// handleListInvitations lists pending invitations
func (s *Service) handleListInvitations(c *gin.Context) {
	org, err := orgctx.From(c.Request.Context())
	if err != nil {
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}
	rows, err := s.db.Pool.Query(c.Request.Context(),
		`SELECT id, email, invited_by, roles, groups, token, status, expires_at, accepted_at, created_at,
		        user_type, vendor_org_id::text, sponsor_user_id::text, account_expires_at
		 FROM user_invitations WHERE org_id = $1 ORDER BY created_at DESC LIMIT 50`, org.ID)
	if err != nil {
		s.logger.Error("failed to list invitations", zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}
	defer rows.Close()

	type Invitation struct {
		ID         string     `json:"id"`
		Email      string     `json:"email"`
		InvitedBy  string     `json:"invited_by"`
		Roles      []string   `json:"roles"`
		Groups     []string   `json:"groups"`
		Token      string     `json:"token"`
		Status     string     `json:"status"`
		ExpiresAt  time.Time  `json:"expires_at"`
		AcceptedAt *time.Time `json:"accepted_at,omitempty"`
		CreatedAt  time.Time  `json:"created_at"`
		// The external half (migration v214).
		UserType         string     `json:"user_type"`
		VendorOrgID      *string    `json:"vendor_org_id,omitempty"`
		SponsorUserID    *string    `json:"sponsor_user_id,omitempty"`
		AccountExpiresAt *time.Time `json:"account_expires_at,omitempty"`
	}

	var invitations []Invitation
	for rows.Next() {
		var inv Invitation
		err := rows.Scan(&inv.ID, &inv.Email, &inv.InvitedBy, &inv.Roles, &inv.Groups,
			&inv.Token, &inv.Status, &inv.ExpiresAt, &inv.AcceptedAt, &inv.CreatedAt,
			&inv.UserType, &inv.VendorOrgID, &inv.SponsorUserID, &inv.AccountExpiresAt)
		if err != nil {
			continue
		}
		invitations = append(invitations, inv)
	}
	if invitations == nil {
		invitations = []Invitation{}
	}
	c.JSON(200, gin.H{"invitations": invitations})
}

// handleCreateInvitation creates a new user invitation
func (s *Service) handleCreateInvitation(c *gin.Context) {
	var req struct {
		Email  string   `json:"email" binding:"required"`
		Roles  []string `json:"roles"`
		Groups []string `json:"groups"`
		externalInviteFields
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}

	invitedBy, _ := c.Get("user_id")
	token := rand.Text()

	org, err := orgctx.From(c.Request.Context())
	if err != nil {
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	// An external invitation carries its vendor, sponsor and account expiry,
	// checked against the invariants before anything is stored.
	var ext *externalInvitation
	switch req.UserType {
	case "", externalid.TypeInternal:
	case externalid.TypeExternal:
		inviter, _ := invitedBy.(string)
		ext, err = s.validateExternalInvitation(c.Request.Context(), org.ID, inviter, req.Email, req.Roles, req.Groups,
			req.externalInviteFields, time.Now().UTC())
		if err != nil {
			s.writeInviteError(c, err)
			return
		}
	default:
		c.JSON(400, gin.H{"error": "user_type must be internal or external"})
		return
	}

	var id string
	if ext == nil {
		err = s.db.Pool.QueryRow(c.Request.Context(),
			`INSERT INTO user_invitations (email, invited_by, roles, groups, token, expires_at, org_id)
			 VALUES ($1, $2, $3, $4, $5, NOW() + INTERVAL '7 days', $6) RETURNING id`,
			req.Email, invitedBy, req.Roles, req.Groups, token, org.ID).Scan(&id)
	} else {
		err = s.db.Pool.QueryRow(c.Request.Context(),
			`INSERT INTO user_invitations (email, invited_by, roles, groups, token, expires_at, org_id,
			                               user_type, vendor_org_id, sponsor_user_id, account_expires_at)
			 VALUES ($1, $2, $3, $4, $5, NOW() + INTERVAL '7 days', $6, 'external', $7::uuid, $8::uuid, $9) RETURNING id`,
			req.Email, invitedBy, req.Roles, req.Groups, token, org.ID,
			ext.VendorOrgID, ext.SponsorUserID, ext.AccountExpiresAt).Scan(&id)
		if err == nil {
			inviter, _ := invitedBy.(string)
			s.logAuditEvent(c.Request.Context(), "identity", "external_access", "external.invited", "success", inviter, id,
				"invitation", map[string]interface{}{
					"email": logsafe.Clean(req.Email), "vendor_org_id": ext.VendorOrgID, "sponsor_user_id": ext.SponsorUserID,
					"account_expires_at": ext.AccountExpiresAt.Format(time.RFC3339),
				})
		}
	}
	if err != nil {
		s.logger.Error("failed to create invitation", zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	// Send invitation email
	if s.emailService != nil {
		inviterName, _ := c.Get("name")
		name, _ := inviterName.(string)
		if name == "" {
			name = "An administrator"
		}
		baseURL := s.publicBaseURL()
		s.emailService.SendInvitationEmail(c.Request.Context(), req.Email, name, token, baseURL)
	}

	c.JSON(201, gin.H{"id": id, "token": token, "email": req.Email})
}

// handleDeleteInvitation revokes an invitation
func (s *Service) handleDeleteInvitation(c *gin.Context) {
	id := c.Param("id")
	org, err := orgctx.From(c.Request.Context())
	if err != nil {
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}
	_, err = s.db.Pool.Exec(c.Request.Context(),
		"DELETE FROM user_invitations WHERE id = $1 AND org_id = $2", id, org.ID)
	if err != nil {
		s.logger.Error("failed to delete invitation", logsafe.String("id", id), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}
	c.JSON(200, gin.H{"message": "Invitation revoked"})
}

// handleAcceptInvitation accepts an invitation and creates the user
func (s *Service) handleAcceptInvitation(c *gin.Context) {
	token := c.Param("token")

	var req struct {
		Username  string `json:"username" binding:"required"`
		Password  string `json:"password" binding:"required"`
		FirstName string `json:"first_name"`
		LastName  string `json:"last_name"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}

	ctx := c.Request.Context()
	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(400, gin.H{"error": "invalid or expired invitation"})
		return
	}

	if err := s.CheckNewPassword(ctx, req.Password, req.Username); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}

	// Hash before anything is claimed. A hashing failure used to be swallowed
	// by `if err == nil` around the password UPDATE, so the account was created,
	// answered 201 "Account created successfully", and had no password.
	hashedPassword, err := pwhash.Hash(req.Password)
	if err != nil {
		s.logger.Error("could not hash the password for an invitation acceptance", zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	// CLAIM the invitation, do not merely read it. This one statement replaces
	// a SELECT ... WHERE status = 'pending' followed, forty lines later, by an
	// UPDATE ... SET status = 'accepted' whose error was discarded.
	//
	// Two things were wrong with that. The UPDATE could fail and nothing looked,
	// so the invitation stayed pending and the token stayed usable -- a
	// single-use credential that was never spent, and a second POST with the
	// same token made a second account. And even had the error been checked,
	// SELECT-then-UPDATE is a check-then-act: two requests arriving together
	// both pass the SELECT before either writes.
	//
	// An UPDATE ... RETURNING with the predicate on it does both at once and
	// locks the row until commit, so exactly one caller can claim a token. No
	// rows back means already used, expired, or not this org's.
	var invID, email, userType string
	var roles, groups []string
	var ext externalInvitation
	var vendorID, sponsorID *string
	var accountExpires *time.Time
	err = s.db.Pool.QueryRow(ctx,
		`UPDATE user_invitations SET status = 'accepted', accepted_at = NOW()
		 WHERE token = $1 AND org_id = $2 AND status = 'pending' AND expires_at > NOW()
		 RETURNING id, email, roles, groups, user_type, vendor_org_id::text, sponsor_user_id::text, account_expires_at`,
		token, org.ID).Scan(&invID, &email, &roles, &groups, &userType, &vendorID, &sponsorID, &accountExpires)
	if err != nil {
		c.JSON(400, gin.H{"error": "invalid or expired invitation"})
		return
	}

	// From here the token is spent. Any failure below must put it back, or an
	// ordinary retryable problem -- the username is taken -- would cost the
	// invitee their invitation and need an administrator to issue another.
	releaseInvitation := func() {
		if _, rerr := s.db.Pool.Exec(ctx,
			`UPDATE user_invitations SET status = 'pending', accepted_at = NULL WHERE id = $1 AND org_id = $2`,
			invID, org.ID); rerr != nil {
			s.logger.Error("could not release a claimed invitation after a failed acceptance; it must be reissued",
				logsafe.String("invitation_id", invID), zap.Error(rerr))
		}
	}

	// An external invitation makes an external account, which signs in only
	// after its second factor is enrolled (external_invitations.go).
	if userType == externalid.TypeExternal {
		if vendorID == nil || sponsorID == nil || accountExpires == nil {
			c.JSON(400, gin.H{"error": "invalid or expired invitation"})
			return
		}
		ext = externalInvitation{VendorOrgID: *vendorID, SponsorUserID: *sponsorID, AccountExpiresAt: *accountExpires}
		s.acceptExternalInvitation(c, org.ID, invID, email, roles, groups, ext,
			req.Username, req.FirstName, req.LastName, hashedPassword, releaseInvitation)
		return
	}

	// Create user (CreateUser scopes to the org carried on ctx)
	user := &User{
		UserName: req.Username,
		Emails:   []Email{{Value: email, Primary: boolPtr(true), Verified: boolPtr(true)}},
		Name:     &Name{GivenName: stringPtr(req.FirstName), FamilyName: stringPtr(req.LastName)},
		Enabled:  true,
	}

	if err := s.CreateUser(ctx, user); err != nil {
		releaseInvitation()
		s.logger.Error("failed to create user from invitation", zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	// The password and the grants together, or neither. Each of these was
	// discarded: an account could be created and answered 201 with no password
	// set, or with none of the roles and groups the invitation promised -- an
	// account that exists, cannot log in, and holds no access, while the API
	// said "Account created successfully".
	//
	// The user row itself is outside this transaction (CreateUser goes through
	// the repository on the pool), so a failure here leaves an account with no
	// password. That fails closed -- no password means no login -- and the
	// response says so rather than claiming success.
	if err := s.grantInvitedAccess(ctx, user.ID, org.ID, hashedPassword, roles, groups); err != nil {
		s.logger.Error("an invitation was accepted but the account could not be finished",
			logsafe.String("invitation_id", invID), zap.String("user_id", user.ID), zap.Error(err))
		c.JSON(500, gin.H{
			"error": "the account was created but its password and access could not be set; " +
				"ask an administrator to reset the password and check the assigned roles",
			"user_id": user.ID,
		})
		return
	}

	// Send welcome email
	if s.emailService != nil {
		s.emailService.SendWelcomeEmail(c.Request.Context(), email, req.FirstName, s.publicBaseURL())
	}

	// Publish webhook
	if s.webhookService != nil {
		s.webhookService.Publish(publishCtx(c.Request.Context()), webhooks.EventUserCreated, map[string]interface{}{
			"user_id": user.ID, "username": user.GetUsername(), "email": email, "source": "invitation",
		})
	}

	c.JSON(201, gin.H{"message": "Account created successfully", "user_id": user.ID})
}

// grantInvitedAccess sets the new account's password and gives it the roles and
// groups the invitation named, in one transaction.
//
// One transaction because these three are one promise. An invitation that says
// "you will be an auditor in the Finance group" and produces an account with the
// password but neither grant is not a partial success; it is an account whose
// holder will be told to raise a ticket. Rolling the lot back leaves a passwordless
// account -- which cannot be used -- and a caller that knows to say so.
//
// A role or group named by the invitation that does not exist in the org is not
// an error: the INSERT ... SELECT simply matches nothing. That is the existing
// behaviour and it is the right one, because an administrator can delete a role
// between issuing an invitation and its acceptance, and refusing the whole
// acceptance for that would be worse than granting what remains.
func (s *Service) grantInvitedAccess(ctx context.Context, userID, orgID, hashedPassword string, roles, groups []string) error {
	tx, err := s.db.Pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	tag, err := tx.Exec(ctx,
		"UPDATE users SET password_hash = $1, password_changed_at = NOW(), password_must_change = false WHERE id = $2 AND org_id = $3",
		hashedPassword, userID, orgID)
	if err != nil {
		return fmt.Errorf("set the password: %w", err)
	}
	if tag.RowsAffected() == 0 {
		// The row was created moments ago in this org. Nought here means a
		// policy refused the write, and an account with no password that
		// reports success is the failure this whole change is about.
		return fmt.Errorf("set the password: the new account row was not updated")
	}

	for _, role := range roles {
		if _, err := tx.Exec(ctx,
			"INSERT INTO user_roles (user_id, role_id, org_id) SELECT $1, id, $3 FROM roles WHERE name = $2 AND org_id = $3 ON CONFLICT DO NOTHING",
			userID, role, orgID); err != nil {
			return fmt.Errorf("assign the role the invitation named: %w", err)
		}
	}

	for _, group := range groups {
		if _, err := tx.Exec(ctx,
			"INSERT INTO group_memberships (user_id, group_id, org_id) SELECT $1, id, $3 FROM groups WHERE name = $2 AND org_id = $3 ON CONFLICT DO NOTHING",
			userID, group, orgID); err != nil {
			return fmt.Errorf("add to the group the invitation named: %w", err)
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	return nil
}

// handleOffboardUser deactivates a user and cleans up their access
func (s *Service) handleOffboardUser(c *gin.Context) {
	userID := c.Param("id")

	ctx := c.Request.Context()
	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(500, gin.H{"error": "failed to disable user"})
		return
	}

	// OFFBOARDING IS ONE OPERATION, so it runs as one.
	//
	// Only the first of these five statements had its error checked. The other
	// four -- revoke the API keys, remove the group memberships, remove the role
	// assignments, terminate the sessions -- ran as bare Exec calls with the
	// error discarded, and the handler then answered "User offboarded
	// successfully". So a leaver could be disabled while keeping every API key,
	// every group, every role and every live session, and the operator who
	// pressed the button was told the offboarding was complete.
	//
	// This is the leaver half of joiner-mover-leaver, and a partial one
	// reported as whole is worse than a failure: nobody goes back to check.
	tx, err := s.db.Pool.Begin(ctx)
	if err != nil {
		s.logger.Error("failed to begin the offboarding", zap.Error(err))
		c.JSON(500, gin.H{"error": "failed to offboard user"})
		return
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// The relying parties the leaver's sessions reached are told through
	// backchannel_logout_pending (internal/common/sessionend). The capture
	// reads the rows the "terminate the sessions" step deletes, so it is the
	// first statement of the transaction and fails the offboarding the way a
	// step does: nothing is changed.
	if err := sessionend.ForUser(ctx, tx, org.ID, userID); err != nil {
		s.logger.Error("offboarding step failed; nothing was changed",
			zap.String("step", "capture the sessions for back-channel logout"),
			logsafe.String("user_id", userID), zap.Error(err))
		c.JSON(500, gin.H{"error": "failed to offboard user: could not capture the sessions for back-channel logout"})
		return
	}
	// Every refresh token the leaver holds, bound to a session or not.
	if _, err := sessionend.RevokeUserRefreshTokens(ctx, tx, org.ID, userID, ""); err != nil {
		s.logger.Error("offboarding step failed; nothing was changed",
			zap.String("step", "revoke the refresh tokens"),
			logsafe.String("user_id", userID), zap.Error(err))
		c.JSON(500, gin.H{"error": "failed to offboard user: could not revoke the refresh tokens"})
		return
	}

	failedStep := ""
	err = jitgrant.KeepAdministrator(ctx, tx, org.ID, func() error {
		for _, step := range []struct {
			what string
			sql  string
		}{
			{"disable the account", "UPDATE users SET enabled = false, updated_at = NOW() WHERE id = $1 AND org_id = $2"},
			{"revoke the API keys", "UPDATE api_keys SET status = 'revoked' WHERE user_id = $1 AND org_id = $2"},
			{"remove the group memberships", "DELETE FROM group_memberships WHERE user_id = $1 AND org_id = $2"},
			{"remove the role assignments", "DELETE FROM user_roles WHERE user_id = $1 AND org_id = $2"},
			{"terminate the sessions", "DELETE FROM sessions WHERE user_id = $1 AND org_id = $2"},
		} {
			if _, err := tx.Exec(ctx, step.sql, userID, org.ID); err != nil {
				failedStep = step.what
				return err
			}
		}
		failedStep = "check the remaining administrators"
		return nil
	})
	if writeLastAdministrator(c, err) {
		return
	}
	if err != nil {
		s.logger.Error("offboarding step failed; nothing was changed",
			zap.String("step", failedStep),
			logsafe.String("user_id", userID), zap.Error(err))
		c.JSON(500, gin.H{"error": "failed to offboard user: could not " + failedStep})
		return
	}

	// The signal to the SSF receivers rides the same transaction as the
	// sever: either the leaver is disabled here AND the partners will be
	// told, or neither happened. This is the one sever path that holds a
	// transaction, so it is the one where the guarantee is free.
	if err := ssfsignal.Enqueue(ctx, tx, ssfsignal.Signal{
		OrgID: org.ID, SubjectID: userID, Claims: map[string]any{"reason": "offboarded"},
	}); err != nil {
		s.logger.Error("offboarding step failed; nothing was changed",
			zap.String("step", "enqueue the account-disabled signal"),
			logsafe.String("user_id", userID), zap.Error(err))
		c.JSON(500, gin.H{"error": "failed to offboard user: could not enqueue the account-disabled signal"})
		return
	}

	if err := tx.Commit(ctx); err != nil {
		s.logger.Error("failed to commit the offboarding", zap.Error(err))
		c.JSON(500, gin.H{"error": "failed to offboard user"})
		return
	}

	// AND THE TOKENS THE LEAVER IS STILL HOLDING. The transaction above
	// disables the account, revokes the API keys, strips the roles and groups
	// and deletes the session rows -- and none of that is read by
	// /oauth/userinfo or /oauth/introspect, which consult the per-user
	// revocation marker and the per-token blacklist and nothing else.
	//
	// So offboarding a leaver left the access token in their browser answering
	// for the rest of its life. Same defect internal/revocation's doc records
	// for deprovisionUser and the kill switch, which were fixed; this path has
	// the identical shape and was not.
	//
	// After the commit, not inside it: the marker is in Redis and cannot join
	// the transaction, and writing it before the commit would cut a user whose
	// offboarding then rolled back. Best-effort for the same reason the other
	// sever paths are -- the account is already disabled -- and loud, because
	// "the tokens were not actually cut" is what an operator needs to know.
	if err := revocation.RevokeUserTokens(ctx, s.redis.RevocationDB(), userID); err != nil {
		s.logger.Error("user offboarded, but their outstanding access tokens were not revoked",
			logsafe.String("user_id", userID), zap.Error(err))
	}

	// Publish webhook
	if s.webhookService != nil {
		s.webhookService.Publish(publishCtx(c.Request.Context()), webhooks.EventUserDeleted, map[string]interface{}{
			"user_id": userID, "action": "offboard",
		})
	}

	s.logger.Info("User offboarded", logsafe.String("user_id", userID))
	c.JSON(200, gin.H{"message": "User offboarded successfully"})
}

// LifecycleWorkflow represents a JML (Joiner/Mover/Leaver) workflow template
type LifecycleWorkflow struct {
	ID               string                   `json:"id"`
	Name             string                   `json:"name"`
	Description      string                   `json:"description"`
	EventType        string                   `json:"event_type"`
	TriggerType      string                   `json:"trigger_type"`
	Actions          []map[string]interface{} `json:"actions"`
	Conditions       map[string]interface{}   `json:"conditions"`
	RequireApproval  bool                     `json:"require_approval"`
	ApprovalPolicyID *string                  `json:"approval_policy_id,omitempty"`
	Enabled          bool                     `json:"enabled"`
	CreatedBy        *string                  `json:"created_by,omitempty"`
	CreatedAt        time.Time                `json:"created_at"`
	UpdatedAt        time.Time                `json:"updated_at"`
}

// LifecycleExecution represents a single execution of a workflow
type LifecycleExecution struct {
	ID               string                   `json:"id"`
	WorkflowID       string                   `json:"workflow_id"`
	UserID           string                   `json:"user_id"`
	TriggeredBy      *string                  `json:"triggered_by,omitempty"`
	TriggerType      string                   `json:"trigger_type"`
	Status           string                   `json:"status"`
	ActionsCompleted []map[string]interface{} `json:"actions_completed"`
	ActionsFailed    []map[string]interface{} `json:"actions_failed"`
	Error            *string                  `json:"error,omitempty"`
	StartedAt        time.Time                `json:"started_at"`
	CompletedAt      *time.Time               `json:"completed_at,omitempty"`
	CreatedAt        time.Time                `json:"created_at"`
}

// CreateLifecycleWorkflow inserts a new lifecycle workflow into the database
func (s *Service) CreateLifecycleWorkflow(ctx context.Context, wf *LifecycleWorkflow) error {
	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}

	wf.ID = uuid.New().String()
	wf.CreatedAt = time.Now()
	wf.UpdatedAt = time.Now()

	actionsJSON, err := json.Marshal(wf.Actions)
	if err != nil {
		return fmt.Errorf("failed to marshal actions: %w", err)
	}

	conditionsJSON, err := json.Marshal(wf.Conditions)
	if err != nil {
		return fmt.Errorf("failed to marshal conditions: %w", err)
	}

	_, err = s.db.Pool.Exec(ctx,
		`INSERT INTO lifecycle_workflows (id, name, description, event_type, trigger_type, actions, conditions, require_approval, approval_policy_id, enabled, created_by, created_at, updated_at, org_id)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)`,
		wf.ID, wf.Name, wf.Description, wf.EventType, wf.TriggerType,
		actionsJSON, conditionsJSON, wf.RequireApproval, wf.ApprovalPolicyID,
		wf.Enabled, wf.CreatedBy, wf.CreatedAt, wf.UpdatedAt, org.ID,
	)
	if err != nil {
		return fmt.Errorf("failed to create lifecycle workflow: %w", err)
	}
	return nil
}

// ListLifecycleWorkflows returns paginated lifecycle workflows with optional event_type filter
func (s *Service) ListLifecycleWorkflows(ctx context.Context, offset, limit int, eventType string) ([]LifecycleWorkflow, int, error) {
	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, 0, err
	}

	countQuery := "SELECT COUNT(*) FROM lifecycle_workflows WHERE org_id = $1"
	listQuery := `SELECT id, name, description, event_type, trigger_type, actions, conditions,
		require_approval, approval_policy_id, enabled, created_by, created_at, updated_at
		FROM lifecycle_workflows WHERE org_id = $1`

	args := []interface{}{org.ID}
	argIdx := 2

	if eventType != "" {
		countQuery += fmt.Sprintf(" AND event_type = $%d", argIdx)
		listQuery += fmt.Sprintf(" AND event_type = $%d", argIdx)
		args = append(args, eventType)
		argIdx++
	}

	var total int
	if err := s.db.Pool.QueryRow(ctx, countQuery, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("failed to count lifecycle workflows: %w", err)
	}

	listQuery += fmt.Sprintf(" ORDER BY created_at DESC LIMIT $%d OFFSET $%d", argIdx, argIdx+1)
	args = append(args, limit, offset)

	rows, err := s.db.Pool.Query(ctx, listQuery, args...)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to list lifecycle workflows: %w", err)
	}
	defer rows.Close()

	var workflows []LifecycleWorkflow
	for rows.Next() {
		var wf LifecycleWorkflow
		var actionsBytes, conditionsBytes []byte

		err := rows.Scan(
			&wf.ID, &wf.Name, &wf.Description, &wf.EventType, &wf.TriggerType,
			&actionsBytes, &conditionsBytes, &wf.RequireApproval, &wf.ApprovalPolicyID,
			&wf.Enabled, &wf.CreatedBy, &wf.CreatedAt, &wf.UpdatedAt,
		)
		if err != nil {
			return nil, 0, fmt.Errorf("failed to scan lifecycle workflow: %w", err)
		}

		if actionsBytes != nil {
			if err := json.Unmarshal(actionsBytes, &wf.Actions); err != nil {
				return nil, 0, fmt.Errorf("failed to unmarshal actions: %w", err)
			}
		}
		if conditionsBytes != nil {
			if err := json.Unmarshal(conditionsBytes, &wf.Conditions); err != nil {
				return nil, 0, fmt.Errorf("failed to unmarshal conditions: %w", err)
			}
		}

		workflows = append(workflows, wf)
	}

	if workflows == nil {
		workflows = []LifecycleWorkflow{}
	}

	return workflows, total, nil
}

// GetLifecycleWorkflow returns a single lifecycle workflow by ID
func (s *Service) GetLifecycleWorkflow(ctx context.Context, id string) (*LifecycleWorkflow, error) {
	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, err
	}

	var wf LifecycleWorkflow
	var actionsBytes, conditionsBytes []byte

	err = s.db.Pool.QueryRow(ctx,
		`SELECT id, name, description, event_type, trigger_type, actions, conditions,
			require_approval, approval_policy_id, enabled, created_by, created_at, updated_at
		 FROM lifecycle_workflows WHERE id = $1 AND org_id = $2`, id, org.ID,
	).Scan(
		&wf.ID, &wf.Name, &wf.Description, &wf.EventType, &wf.TriggerType,
		&actionsBytes, &conditionsBytes, &wf.RequireApproval, &wf.ApprovalPolicyID,
		&wf.Enabled, &wf.CreatedBy, &wf.CreatedAt, &wf.UpdatedAt,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to get lifecycle workflow: %w", err)
	}

	if actionsBytes != nil {
		if err := json.Unmarshal(actionsBytes, &wf.Actions); err != nil {
			return nil, fmt.Errorf("failed to unmarshal actions: %w", err)
		}
	}
	if conditionsBytes != nil {
		if err := json.Unmarshal(conditionsBytes, &wf.Conditions); err != nil {
			return nil, fmt.Errorf("failed to unmarshal conditions: %w", err)
		}
	}

	return &wf, nil
}

// UpdateLifecycleWorkflow updates an existing lifecycle workflow
func (s *Service) UpdateLifecycleWorkflow(ctx context.Context, wf *LifecycleWorkflow) error {
	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}

	wf.UpdatedAt = time.Now()

	actionsJSON, err := json.Marshal(wf.Actions)
	if err != nil {
		return fmt.Errorf("failed to marshal actions: %w", err)
	}

	conditionsJSON, err := json.Marshal(wf.Conditions)
	if err != nil {
		return fmt.Errorf("failed to marshal conditions: %w", err)
	}

	// `actions` is one of the fields set here, and an action is what disables
	// or strips an account. Without the org term another tenant could re-point
	// this rule and leave its owner running it.
	result, err := s.db.Pool.Exec(ctx,
		`UPDATE lifecycle_workflows
		 SET name = $1, description = $2, event_type = $3, trigger_type = $4,
			 actions = $5, conditions = $6, require_approval = $7, approval_policy_id = $8,
			 enabled = $9, updated_at = $10
		 WHERE id = $11 AND org_id = $12`,
		wf.Name, wf.Description, wf.EventType, wf.TriggerType,
		actionsJSON, conditionsJSON, wf.RequireApproval, wf.ApprovalPolicyID,
		wf.Enabled, wf.UpdatedAt, wf.ID, org.ID,
	)
	if err != nil {
		return fmt.Errorf("failed to update lifecycle workflow: %w", err)
	}

	if result.RowsAffected() == 0 {
		return fmt.Errorf("lifecycle workflow not found")
	}

	return nil
}

// DeleteLifecycleWorkflow deletes a lifecycle workflow by ID
func (s *Service) DeleteLifecycleWorkflow(ctx context.Context, id string) error {
	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}

	result, err := s.db.Pool.Exec(ctx,
		"DELETE FROM lifecycle_workflows WHERE id = $1 AND org_id = $2", id, org.ID)
	if err != nil {
		return fmt.Errorf("failed to delete lifecycle workflow: %w", err)
	}

	if result.RowsAffected() == 0 {
		return fmt.Errorf("lifecycle workflow not found")
	}

	return nil
}

// ExecuteLifecycleWorkflow runs a workflow against a target user
func (s *Service) ExecuteLifecycleWorkflow(ctx context.Context, workflowID, userID, triggeredBy string) (*LifecycleExecution, error) {
	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, err
	}

	wf, err := s.GetLifecycleWorkflow(ctx, workflowID)
	if err != nil {
		return nil, fmt.Errorf("failed to get workflow: %w", err)
	}

	if !wf.Enabled {
		return nil, fmt.Errorf("workflow is disabled")
	}

	// Refuse a target outside the caller's tenant rather than running against
	// it. Every action below already carries `AND org_id = $N`, so a foreign
	// user id would match nothing and affect nobody -- and this function would
	// then write an execution row saying "completed", with every action listed
	// under actions_completed. A joiner/mover/leaver run that reports success
	// having touched no account is the failure mode this subsystem was fixed
	// for once already; silently is the wrong way for it to fail.
	var one int
	if err := s.db.Pool.QueryRow(ctx,
		"SELECT 1 FROM users WHERE id = $1 AND org_id = $2", userID, org.ID).Scan(&one); err != nil {
		return nil, fmt.Errorf("target user is not in this organization")
	}

	exec := &LifecycleExecution{
		ID:          uuid.New().String(),
		WorkflowID:  workflowID,
		UserID:      userID,
		TriggerType: wf.TriggerType,
		Status:      "in_progress",
		StartedAt:   time.Now(),
		CreatedAt:   time.Now(),
	}
	if triggeredBy != "" {
		exec.TriggeredBy = &triggeredBy
	}

	// Insert the initial execution record
	_, err = s.db.Pool.Exec(ctx,
		`INSERT INTO lifecycle_executions (id, workflow_id, user_id, triggered_by, trigger_type, status, actions_completed, actions_failed, error, started_at, completed_at, created_at, org_id)
		 VALUES ($1, $2, $3, $4, $5, $6, '[]'::jsonb, '[]'::jsonb, NULL, $7, NULL, $8, $9)`,
		exec.ID, exec.WorkflowID, exec.UserID, exec.TriggeredBy, exec.TriggerType,
		exec.Status, exec.StartedAt, exec.CreatedAt, org.ID,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create execution record: %w", err)
	}

	var completed []map[string]interface{}
	var failed []map[string]interface{}
	var execErr string

	for _, action := range wf.Actions {
		err := s.executeLifecycleAction(ctx, userID, action)
		if err != nil {
			action["error"] = err.Error()
			failed = append(failed, action)
			s.logger.Error("Lifecycle action failed",
				zap.String("workflow_id", workflowID),
				zap.String("user_id", userID),
				zap.Any("action", action),
				zap.Error(err),
			)
		} else {
			completed = append(completed, action)
		}
	}

	if completed == nil {
		completed = []map[string]interface{}{}
	}
	if failed == nil {
		failed = []map[string]interface{}{}
	}

	exec.ActionsCompleted = completed
	exec.ActionsFailed = failed

	if len(failed) > 0 {
		exec.Status = "failed"
		failMsg := fmt.Sprintf("%d of %d actions failed", len(failed), len(wf.Actions))
		exec.Error = &failMsg
		execErr = failMsg
	} else {
		exec.Status = "completed"
	}

	now := time.Now()
	exec.CompletedAt = &now

	completedJSON, _ := json.Marshal(completed)
	failedJSON, _ := json.Marshal(failed)

	var errPtr *string
	if execErr != "" {
		errPtr = &execErr
	}

	_, err = s.db.Pool.Exec(ctx,
		`UPDATE lifecycle_executions
		 SET status = $1, actions_completed = $2, actions_failed = $3, error = $4, completed_at = $5
		 WHERE id = $6 AND org_id = $7`,
		exec.Status, completedJSON, failedJSON, errPtr, exec.CompletedAt, exec.ID, org.ID,
	)
	if err != nil {
		s.logger.Error("Failed to update execution record", zap.String("execution_id", exec.ID), zap.Error(err))
	}

	return exec, nil
}

// executeLifecycleAction executes a single lifecycle action against a user
func (s *Service) executeLifecycleAction(ctx context.Context, userID string, action map[string]interface{}) error {
	actionType, ok := action["type"].(string)
	if !ok {
		return fmt.Errorf("action missing 'type' field")
	}

	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}

	switch actionType {
	case "assign_role":
		roleID, ok := action["role_id"].(string)
		if !ok {
			return fmt.Errorf("assign_role action missing 'role_id'")
		}
		// user_roles records the grant time as assigned_at; there is no
		// created_at, so this INSERT could never plan and no lifecycle rule has
		// ever assigned a role. The error was returned and logged by the
		// caller, which is why a joiner rule appeared to run and granted
		// nothing.
		tag, err := s.db.Pool.Exec(ctx,
			"INSERT INTO user_roles (user_id, role_id, assigned_at, org_id) VALUES ($1, $2, NOW(), $3) ON CONFLICT DO NOTHING",
			userID, roleID, org.ID)
		if err != nil {
			return err
		}
		// Only a role the user did not already hold changes their claims.
		if tag.RowsAffected() > 0 {
			s.claimsChanged(ctx, "identity.lifecycle.assign_role", userID)
		}
		return nil

	case "remove_role":
		roleID, ok := action["role_id"].(string)
		if !ok {
			return fmt.Errorf("remove_role action missing 'role_id'")
		}
		tag, err := jitgrant.ExecKeepingAdministrator(ctx, s.db.Pool, org.ID,
			"DELETE FROM user_roles WHERE user_id = $1 AND role_id = $2 AND org_id = $3",
			userID, roleID, org.ID)
		if err != nil {
			return err
		}
		// A role a lifecycle rule takes away is a role loss like the console's
		// (RemoveUserRole): the user's outstanding tokens still carry it. This
		// deleted the row and nothing else, so a mover rule left the old role
		// in every token issued before it ran.
		if tag.RowsAffected() > 0 {
			s.revokeAfterRoleLoss(ctx, "identity.lifecycle.remove_role", userID)
		}
		return nil

	case "assign_group":
		groupID, ok := action["group_id"].(string)
		if !ok {
			return fmt.Errorf("assign_group action missing 'group_id'")
		}
		tag, err := s.db.Pool.Exec(ctx,
			"INSERT INTO group_memberships (group_id, user_id, joined_at, org_id) VALUES ($1, $2, NOW(), $3) ON CONFLICT DO NOTHING",
			groupID, userID, org.ID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() > 0 {
			s.claimsChanged(ctx, "identity.lifecycle.assign_group", userID)
		}
		return nil

	case "remove_group":
		groupID, ok := action["group_id"].(string)
		if !ok {
			return fmt.Errorf("remove_group action missing 'group_id'")
		}
		tag, err := s.db.Pool.Exec(ctx,
			"DELETE FROM group_memberships WHERE group_id = $1 AND user_id = $2 AND org_id = $3",
			groupID, userID, org.ID)
		if err != nil {
			return err
		}
		// As remove_role: the token's "groups" claim is built from
		// group_memberships at issuance, so the user's outstanding tokens
		// still name the group (RemoveGroupMember).
		if tag.RowsAffected() > 0 {
			s.revokeAfterRoleLoss(ctx, "identity.lifecycle.remove_group", userID)
		}
		return nil

	case "enable_user":
		_, err := s.db.Pool.Exec(ctx,
			"UPDATE users SET enabled = true, updated_at = NOW() WHERE id = $1 AND org_id = $2",
			userID, org.ID)
		return err

	case "disable_user":
		_, err := jitgrant.ExecKeepingAdministrator(ctx, s.db.Pool, org.ID,
			"UPDATE users SET enabled = false, updated_at = NOW() WHERE id = $1 AND org_id = $2",
			userID, org.ID)
		if err != nil {
			return err
		}
		// The row stops the NEXT login. /oauth/userinfo and /oauth/introspect
		// read the per-user revocation marker and the per-token blacklist and
		// nothing else, so a leaver's access token keeps answering until it
		// expires. Best-effort and loud, like every other sever path: the
		// account is already disabled, so a Redis hiccup must not fail the
		// lifecycle action, but "the tokens were not cut" has to be in the log.
		if rerr := revocation.RevokeUserTokens(ctx, s.redis.RevocationDB(), userID); rerr != nil {
			s.logger.Error("lifecycle disabled the account, but its outstanding access tokens were not revoked",
				logsafe.String("user_id", userID), zap.Error(rerr))
		}
		if eerr := sessionend.EndUser(ctx, s.db.Pool, org.ID, userID); eerr != nil {
			s.logger.Error("lifecycle disabled the account, but its sessions were not all ended",
				logsafe.String("user_id", userID), zap.Error(eerr))
		}
		if serr := ssfsignal.Enqueue(ctx, s.db.Pool, ssfsignal.Signal{
			OrgID: org.ID, SubjectID: userID, Claims: map[string]any{"reason": "lifecycle_disable"},
		}); serr != nil {
			s.logger.Error("lifecycle disabled the account, but the account-disabled signal was not enqueued",
				logsafe.String("user_id", userID), zap.Error(serr))
		}
		return nil

	case "revoke_sessions":
		// "revoke_sessions" as an action means what an operator reads it to
		// mean: every device the user is signed in on stops. This used to
		// delete the session rows and nothing else, and say that deleting them
		// ended the refresh path. It did not: the refresh grant read the
		// refresh token's own row and the revoked_session:<id> marker, not the
		// sessions table, so every device kept refreshing.
		//
		// First every refresh token the user holds, in one statement: those
		// bound to the sessions below, and those bound to none, which the
		// device authorization grant issues. If that cannot be written nothing
		// has ended, and the action fails.
		if _, err := sessionend.RevokeUserRefreshTokens(ctx, s.db.Pool, org.ID, userID, ""); err != nil {
			return err
		}
		// Then each session the way the Sessions page ends one
		// (TerminateSession): its marker published, its relying parties
		// captured for back-channel logout, its row deleted.
		sessionIDs, err := s.sessionIDsOfUser(ctx, org.ID, userID)
		if err != nil {
			return err
		}
		for _, id := range sessionIDs {
			if err := s.TerminateSession(ctx, id); err != nil {
				return err
			}
		}
		// The access token in the browser is a separate credential and
		// survives all of that; userinfo and introspection read the per-user
		// cutoff.
		if rerr := revocation.RevokeUserTokens(ctx, s.redis.RevocationDB(), userID); rerr != nil {
			s.logger.Error("lifecycle revoked the sessions, but the outstanding access tokens were not revoked",
				logsafe.String("user_id", userID), zap.Error(rerr))
		}
		return nil

	default:
		return fmt.Errorf("unsupported action type: %s", actionType)
	}
}

// ListLifecycleExecutions returns paginated lifecycle executions with optional filters
func (s *Service) ListLifecycleExecutions(ctx context.Context, offset, limit int, workflowID, userID string) ([]LifecycleExecution, int, error) {
	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, 0, err
	}

	countQuery := "SELECT COUNT(*) FROM lifecycle_executions"
	listQuery := `SELECT id, workflow_id, user_id, triggered_by, trigger_type, status,
		actions_completed, actions_failed, error, started_at, completed_at, created_at
		FROM lifecycle_executions`

	// The org term is not optional the way the others are: an execution row
	// names a user and records what was done to their account.
	conditions := []string{"org_id = $1"}
	args := []interface{}{org.ID}
	argIdx := 2

	if workflowID != "" {
		conditions = append(conditions, fmt.Sprintf("workflow_id = $%d", argIdx))
		args = append(args, workflowID)
		argIdx++
	}
	if userID != "" {
		conditions = append(conditions, fmt.Sprintf("user_id = $%d", argIdx))
		args = append(args, userID)
		argIdx++
	}

	whereClause := " WHERE " + strings.Join(conditions, " AND ")
	countQuery += whereClause
	listQuery += whereClause

	var total int
	if err := s.db.Pool.QueryRow(ctx, countQuery, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("failed to count lifecycle executions: %w", err)
	}

	listQuery += fmt.Sprintf(" ORDER BY created_at DESC LIMIT $%d OFFSET $%d", argIdx, argIdx+1)
	args = append(args, limit, offset)

	rows, err := s.db.Pool.Query(ctx, listQuery, args...)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to list lifecycle executions: %w", err)
	}
	defer rows.Close()

	var executions []LifecycleExecution
	for rows.Next() {
		var ex LifecycleExecution
		var completedBytes, failedBytes []byte

		err := rows.Scan(
			&ex.ID, &ex.WorkflowID, &ex.UserID, &ex.TriggeredBy, &ex.TriggerType,
			&ex.Status, &completedBytes, &failedBytes, &ex.Error,
			&ex.StartedAt, &ex.CompletedAt, &ex.CreatedAt,
		)
		if err != nil {
			return nil, 0, fmt.Errorf("failed to scan lifecycle execution: %w", err)
		}

		if completedBytes != nil {
			if err := json.Unmarshal(completedBytes, &ex.ActionsCompleted); err != nil {
				return nil, 0, fmt.Errorf("failed to unmarshal actions_completed: %w", err)
			}
		}
		if failedBytes != nil {
			if err := json.Unmarshal(failedBytes, &ex.ActionsFailed); err != nil {
				return nil, 0, fmt.Errorf("failed to unmarshal actions_failed: %w", err)
			}
		}

		executions = append(executions, ex)
	}

	if executions == nil {
		executions = []LifecycleExecution{}
	}

	return executions, total, nil
}

// GetLifecycleExecution returns a single lifecycle execution by ID
func (s *Service) GetLifecycleExecution(ctx context.Context, id string) (*LifecycleExecution, error) {
	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, err
	}

	var ex LifecycleExecution
	var completedBytes, failedBytes []byte

	err = s.db.Pool.QueryRow(ctx,
		`SELECT id, workflow_id, user_id, triggered_by, trigger_type, status,
			actions_completed, actions_failed, error, started_at, completed_at, created_at
		 FROM lifecycle_executions WHERE id = $1 AND org_id = $2`, id, org.ID,
	).Scan(
		&ex.ID, &ex.WorkflowID, &ex.UserID, &ex.TriggeredBy, &ex.TriggerType,
		&ex.Status, &completedBytes, &failedBytes, &ex.Error,
		&ex.StartedAt, &ex.CompletedAt, &ex.CreatedAt,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to get lifecycle execution: %w", err)
	}

	if completedBytes != nil {
		if err := json.Unmarshal(completedBytes, &ex.ActionsCompleted); err != nil {
			return nil, fmt.Errorf("failed to unmarshal actions_completed: %w", err)
		}
	}
	if failedBytes != nil {
		if err := json.Unmarshal(failedBytes, &ex.ActionsFailed); err != nil {
			return nil, fmt.Errorf("failed to unmarshal actions_failed: %w", err)
		}
	}

	return &ex, nil
}

// HTTP Handlers for Lifecycle Workflows

func (s *Service) handleListLifecycleWorkflows(c *gin.Context) {
	offset := 0
	limit := 20
	if v := c.Query("offset"); v != "" {
		fmt.Sscanf(v, "%d", &offset)
	}
	if offset < 0 {
		offset = 0
	}
	if v := c.Query("limit"); v != "" {
		fmt.Sscanf(v, "%d", &limit)
	}
	if limit < 1 {
		limit = 1
	}
	if limit > 100 {
		limit = 100
	}
	eventType := c.Query("event_type")

	workflows, total, err := s.ListLifecycleWorkflows(c.Request.Context(), offset, limit, eventType)
	if err != nil {
		s.logger.Error("failed to list lifecycle workflows", zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	c.Header("X-Total-Count", strconv.Itoa(total))
	c.JSON(200, workflows)
}

func (s *Service) handleCreateLifecycleWorkflow(c *gin.Context) {
	var wf LifecycleWorkflow
	if err := c.ShouldBindJSON(&wf); err != nil {
		c.JSON(400, gin.H{"error": "Invalid request body: " + err.Error()})
		return
	}

	if wf.Name == "" {
		c.JSON(400, gin.H{"error": "name is required"})
		return
	}
	if wf.EventType == "" {
		c.JSON(400, gin.H{"error": "event_type is required"})
		return
	}
	if wf.TriggerType == "" {
		c.JSON(400, gin.H{"error": "trigger_type is required"})
		return
	}

	if userID, exists := c.Get("user_id"); exists {
		uid := userID.(string)
		wf.CreatedBy = &uid
	}

	if err := s.CreateLifecycleWorkflow(c.Request.Context(), &wf); err != nil {
		s.logger.Error("failed to create lifecycle workflow", zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	c.JSON(201, wf)
}

func (s *Service) handleGetLifecycleWorkflow(c *gin.Context) {
	id := c.Param("id")

	wf, err := s.GetLifecycleWorkflow(c.Request.Context(), id)
	if err != nil {
		if strings.Contains(err.Error(), "no rows") {
			c.JSON(404, gin.H{"error": "Workflow not found"})
			return
		}
		s.logger.Error("failed to get lifecycle workflow", logsafe.String("id", id), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	c.JSON(200, wf)
}

func (s *Service) handleUpdateLifecycleWorkflow(c *gin.Context) {
	id := c.Param("id")

	var wf LifecycleWorkflow
	if err := c.ShouldBindJSON(&wf); err != nil {
		c.JSON(400, gin.H{"error": "Invalid request body: " + err.Error()})
		return
	}

	wf.ID = id

	if err := s.UpdateLifecycleWorkflow(c.Request.Context(), &wf); err != nil {
		if strings.Contains(err.Error(), "not found") {
			c.JSON(404, gin.H{"error": "Workflow not found"})
			return
		}
		s.logger.Error("failed to update lifecycle workflow", logsafe.String("id", id), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	c.JSON(200, wf)
}

func (s *Service) handleDeleteLifecycleWorkflow(c *gin.Context) {
	id := c.Param("id")

	if err := s.DeleteLifecycleWorkflow(c.Request.Context(), id); err != nil {
		if strings.Contains(err.Error(), "not found") {
			c.JSON(404, gin.H{"error": "Workflow not found"})
			return
		}
		s.logger.Error("failed to delete lifecycle workflow", logsafe.String("id", id), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	c.JSON(200, gin.H{"message": "Workflow deleted successfully"})
}

func (s *Service) handleExecuteLifecycleWorkflow(c *gin.Context) {
	workflowID := c.Param("id")

	var req struct {
		UserID string `json:"user_id"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": "Invalid request body: " + err.Error()})
		return
	}

	if req.UserID == "" {
		c.JSON(400, gin.H{"error": "user_id is required"})
		return
	}

	triggeredBy := ""
	if uid, exists := c.Get("user_id"); exists {
		triggeredBy = uid.(string)
	}

	exec, err := s.ExecuteLifecycleWorkflow(c.Request.Context(), workflowID, req.UserID, triggeredBy)
	if err != nil {
		if strings.Contains(err.Error(), "not found") || strings.Contains(err.Error(), "no rows") {
			c.JSON(404, gin.H{"error": "Workflow not found"})
			return
		}
		if strings.Contains(err.Error(), "disabled") {
			c.JSON(400, gin.H{"error": err.Error()})
			return
		}
		s.logger.Error("failed to execute lifecycle workflow", logsafe.String("workflow_id", workflowID), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	c.JSON(200, exec)
}

func (s *Service) handleListLifecycleExecutions(c *gin.Context) {
	offset := 0
	limit := 20
	if v := c.Query("offset"); v != "" {
		fmt.Sscanf(v, "%d", &offset)
	}
	if offset < 0 {
		offset = 0
	}
	if v := c.Query("limit"); v != "" {
		fmt.Sscanf(v, "%d", &limit)
	}
	if limit < 1 {
		limit = 1
	}
	if limit > 100 {
		limit = 100
	}
	workflowID := c.Query("workflow_id")
	requestedUserID := c.Query("user_id")
	authUserID := c.GetString("user_id")

	// SECURITY: IDOR fix - Only allow admin to query arbitrary users' workflow executions
	if requestedUserID != "" && requestedUserID != authUserID {
		if !identityCallerIsAdmin(c) {
			c.JSON(403, gin.H{"error": "insufficient permissions to view other users' executions"})
			return
		}
	}

	executions, total, err := s.ListLifecycleExecutions(c.Request.Context(), offset, limit, workflowID, requestedUserID)
	if err != nil {
		s.logger.Error("failed to list lifecycle executions", zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	c.Header("X-Total-Count", strconv.Itoa(total))
	c.JSON(200, executions)
}

func (s *Service) handleGetLifecycleExecution(c *gin.Context) {
	id := c.Param("id")

	exec, err := s.GetLifecycleExecution(c.Request.Context(), id)
	if err != nil {
		if strings.Contains(err.Error(), "no rows") {
			c.JSON(404, gin.H{"error": "Execution not found"})
			return
		}
		s.logger.Error("failed to get lifecycle execution", logsafe.String("id", id), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	c.JSON(200, exec)
}

// logAuditEvent writes an audit event to the audit_events table (best-effort, non-blocking).
// It mirrors the pattern used in the OAuth service.
func (s *Service) logAuditEvent(ctx context.Context, eventType, category, action, outcome, actorID, targetID, targetType string, details map[string]interface{}) {
	// Capture the org synchronously from the request context: the
	// write runs on a detached background context (audit is
	// fire-and-forget), so the tenant must be read before we leave the
	// request. Falls back to the default org UUID when none is
	// resolved, matching the milestone's DefaultOrgFallback semantics.
	orgID := "00000000-0000-0000-0000-000000000010"
	if org, err := orgctx.From(ctx); err == nil && org.ID != "" {
		orgID = org.ID
	}
	// Same reason as the org: read before the request context is left behind.
	actorIP := actorIPFromContext(ctx)
	// No database configured (unit tests, or a service constructed without a
	// pool): audit is best-effort, so skip rather than nil-panic in a goroutine.
	if s.db == nil || s.db.Pool == nil {
		return
	}
	go func() {
		// The org has to travel on the CONTEXT, not just in the row.
		// audit_events is behind the FORCE-RLS belt, and the pool sets
		// app.org_id at checkout from orgctx -- so on a bare
		// context.Background the setting is empty, the policy's WITH CHECK
		// evaluates to NULL, and Postgres refuses the insert. Every one of
		// these writes was being rejected and the only trace was a WARN.
		ctx, cancel := context.WithTimeout(
			orgctx.With(context.Background(), orgctx.Org{ID: orgID}), 5*time.Second)
		defer cancel()
		detailsJSON, _ := json.Marshal(details)
		_, err := s.db.Pool.Exec(ctx, `
			INSERT INTO audit_events (id, timestamp, event_type, category, action, outcome,
			                          actor_id, actor_type, actor_ip, target_id, target_type,
			                          resource_id, details, org_id)
			VALUES (gen_random_uuid(), NOW(), $1, $2, $3, $4, $5, 'user', $10, $6, $7, $6, $8, $9)
		`, eventType, category, action, outcome, actorID, targetID, targetType, detailsJSON, orgID, actorIP)
		if err != nil {
			s.logger.Warn("failed to record audit event",
				zap.String("event_type", eventType),
				zap.String("action", action),
				zap.Error(err))
		}
	}()
}
