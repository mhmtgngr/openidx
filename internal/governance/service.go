// Package governance provides access governance and compliance functionality
package governance

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/abac"
	"github.com/openidx/openidx/internal/auth"
	"github.com/openidx/openidx/internal/common/config"
	"github.com/openidx/openidx/internal/common/database"
	"github.com/openidx/openidx/internal/common/leader"
	"github.com/openidx/openidx/internal/common/logsafe"
	"github.com/openidx/openidx/internal/common/middleware"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/jitgrant"
	"github.com/openidx/openidx/internal/revocation"
	"github.com/openidx/openidx/internal/vault"
)

// AccessReview represents an access certification review
type AccessReview struct {
	ID            string       `json:"id"`
	Name          string       `json:"name"`
	Description   string       `json:"description"`
	Type          ReviewType   `json:"type"`
	Status        ReviewStatus `json:"status"`
	ReviewerID    string       `json:"reviewer_id"`
	Scope         ReviewScope  `json:"scope"`
	StartDate     time.Time    `json:"start_date"`
	EndDate       time.Time    `json:"end_date"`
	CreatedAt     time.Time    `json:"created_at"`
	CompletedAt   *time.Time   `json:"completed_at,omitempty"`
	TotalItems    int          `json:"total_items"`
	ReviewedItems int          `json:"reviewed_items"`
}

// ReviewType defines the type of access review
type ReviewType string

const (
	ReviewTypeUserAccess        ReviewType = "user_access"
	ReviewTypeRoleAssignment    ReviewType = "role_assignment"
	ReviewTypeApplicationAccess ReviewType = "application_access"
	ReviewTypePrivilegedAccess  ReviewType = "privileged_access"
)

// ReviewStatus defines the status of an access review
type ReviewStatus string

const (
	ReviewStatusPending    ReviewStatus = "pending"
	ReviewStatusInProgress ReviewStatus = "in_progress"
	ReviewStatusCompleted  ReviewStatus = "completed"
	ReviewStatusExpired    ReviewStatus = "expired"
	ReviewStatusCanceled   ReviewStatus = "canceled"
)

// ReviewScope defines what's included in the review
type ReviewScope struct {
	Users        []string `json:"users,omitempty"`
	Groups       []string `json:"groups,omitempty"`
	Applications []string `json:"applications,omitempty"`
	Roles        []string `json:"roles,omitempty"`
}

// ReviewItem represents a single item to be reviewed
type ReviewItem struct {
	ID           string         `json:"id"`
	ReviewID     string         `json:"review_id"`
	UserID       string         `json:"user_id"`
	ResourceType string         `json:"resource_type"`
	ResourceID   string         `json:"resource_id"`
	ResourceName string         `json:"resource_name"`
	Decision     ReviewDecision `json:"decision"`
	DecidedBy    string         `json:"decided_by,omitempty"`
	DecidedAt    *time.Time     `json:"decided_at,omitempty"`
	Comments     string         `json:"comments,omitempty"`
}

// ReviewDecision represents the decision made on a review item
type ReviewDecision string

const (
	ReviewDecisionPending  ReviewDecision = "pending"
	ReviewDecisionApproved ReviewDecision = "approved"
	ReviewDecisionRevoked  ReviewDecision = "revoked"
	ReviewDecisionFlagged  ReviewDecision = "flagged"
)

// Policy represents an access policy
type Policy struct {
	ID          string       `json:"id"`
	Name        string       `json:"name"`
	Description string       `json:"description"`
	Type        PolicyType   `json:"type"`
	Rules       []PolicyRule `json:"rules"`
	Enabled     bool         `json:"enabled"`
	Priority    int          `json:"priority"`
	CreatedAt   time.Time    `json:"created_at"`
	UpdatedAt   time.Time    `json:"updated_at"`
}

// PolicyType defines the type of policy
type PolicyType string

const (
	PolicyTypeSoD               PolicyType = "separation_of_duty"
	PolicyTypeRiskBased         PolicyType = "risk_based"
	PolicyTypeTimebound         PolicyType = "timebound"
	PolicyTypeLocation          PolicyType = "location"
	PolicyTypeConditionalAccess PolicyType = "conditional_access"
)

// PolicyRule defines a rule within a policy
type PolicyRule struct {
	ID        string                 `json:"id"`
	Condition map[string]interface{} `json:"condition"`
	Effect    string                 `json:"effect"`
	Priority  int                    `json:"priority"`
}

// Service provides governance operations
type Service struct {
	db       *database.PostgresDB
	redis    *database.RedisClient
	config   *config.Config
	logger   *zap.Logger
	vaultSvc *vault.Service
	// webhooks publishes the access-request events (request_notify.go); nil
	// when the service runs without it, and then nothing is published.
	webhooks WebhookPublisher

	jwksCacheMu     sync.RWMutex
	jwksCachedKey   *rsa.PublicKey
	jwksCacheExpiry time.Time
}

// SetVaultService injects the in-process vault used for JIT credential checkout.
func (s *Service) SetVaultService(v *vault.Service) { s.vaultSvc = v }

// WebhookPublisher is what governance needs of internal/webhooks.
type WebhookPublisher interface {
	Publish(ctx context.Context, eventType string, payload interface{}) error
}

// SetWebhookPublisher wires the webhook service the access-request events go
// out through.
func (s *Service) SetWebhookPublisher(w WebhookPublisher) { s.webhooks = w }

// NewService creates a new governance service
func NewService(db *database.PostgresDB, redis *database.RedisClient, cfg *config.Config, logger *zap.Logger) *Service {
	return &Service{
		db:     db,
		redis:  redis,
		config: cfg,
		logger: logger.With(zap.String("service", "governance")),
	}
}

// IsInternalEvaluate reports whether c is another OpenIDX service's call to an
// evaluate endpoint: the matched route ends in /evaluate and the request
// carries the internal service token.
func IsInternalEvaluate(c *gin.Context, token string) bool {
	return strings.HasSuffix(c.FullPath(), "/evaluate") &&
		middleware.ValidInternalToken(c.GetHeader(middleware.InternalTokenHeader), token)
}

// openIDXAuthMiddleware validates OpenIDX OAuth JWT tokens for governance service
func (s *Service) openIDXAuthMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		// Internal service-to-service path: the access-proxy authenticates its
		// policy /evaluate call with a shared secret instead of a user JWT.
		// Scoped to the evaluate endpoints (constant-time compare) so a leaked
		// token can't drive user-facing governance operations. The org is
		// resolved by the global TenantResolver, which takes the X-Org-ID of
		// such a call (InternalCall in cmd/governance-service).
		//
		// THE SCOPE IS THE ROUTE gin MATCHED, NOT THE PATH THE CALLER WROTE.
		// This tested the suffix of c.Request.URL.Path, and gin backtracks from a
		// static segment to a parameter when nothing static matches: a request to
		// DELETE /api/v1/governance/policies/evaluate ends in "/evaluate" and is
		// served by /policies/:id -- handleDeletePolicy, with the id "evaluate".
		// Fourteen requests reached non-evaluate handlers that way, among them
		// delete and update on policies, ABAC policies, approval policies,
		// campaigns and reviews: precisely the "user-facing governance
		// operations" this bound exists to keep a leaked token away from.
		// c.FullPath() is the registered template, so no segment a caller writes
		// can widen it; an unmatched route yields "" and fails closed.
		// internal/governance/internal_token_scope_test.go derives that census
		// from the route table on every run.
		if IsInternalEvaluate(c, s.config.InternalServiceToken) {
			c.Set("user_id", "svc:internal")
			c.Next()
			return
		}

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
			// CRITICAL SECURITY: Explicitly verify RS256 algorithm to prevent algorithm confusion attacks
			// Checking for exact method prevents "none" algorithm bypass and other algorithm substitution attacks
			if token.Method != jwt.SigningMethodRS256 {
				s.logger.Warn("Invalid signing method", zap.String("expected", "RS256"), zap.Any("received", token.Header["alg"]))
				return nil, fmt.Errorf("invalid signing method: expected RS256, got %v", token.Header["alg"])
			}

			// Fetch the public key from OAuth service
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
		c.Set("org_id", tokenOrg)

		// Validate issuer
		if iss, ok := claims["iss"].(string); ok {
			expectedIssuer := s.config.OAuthIssuer
			if expectedIssuer == "" {
				expectedIssuer = "http://localhost:8006"
			}
			if iss != expectedIssuer {
				s.logger.Warn("Invalid token issuer", zap.String("expected", expectedIssuer), zap.String("actual", iss))
				c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
					"error": "invalid token issuer",
				})
				return
			}
		}

		// Set user context
		if sub, ok := claims["sub"].(string); ok {
			c.Set("user_id", sub)
		}
		if email, ok := claims["email"].(string); ok {
			c.Set("email", email)
		}
		if name, ok := claims["name"].(string); ok {
			c.Set("name", name)
		}
		// The session the token was minted on: the step-up gate reads when that
		// session last proved a second factor.
		if sid, ok := claims["sid"].(string); ok && sid != "" {
			c.Set("session_id", sid)
		}
		// Roles and groups, which this middleware never bound. OPAAuthz is
		// mounted on this service's routes and builds its authorization input
		// from these two keys, so without them every role- and group-based rule
		// in authz.rego was evaluated against an empty list -- and that policy
		// opens with `default allow := false`. See BindSubjectClaims.
		middleware.BindSubjectClaims(c, claims)

		c.Next()
	}
}

// getOAuthPublicKey fetches the OAuth service's public key for token validation
// with caching using a 5-minute TTL to avoid fetching on every request
func (s *Service) getOAuthPublicKey() (*rsa.PublicKey, error) {
	// Check cache with read lock
	s.jwksCacheMu.RLock()
	if s.jwksCachedKey != nil && time.Now().Before(s.jwksCacheExpiry) {
		key := s.jwksCachedKey
		s.jwksCacheMu.RUnlock()
		return key, nil
	}
	s.jwksCacheMu.RUnlock()

	// Cache miss: acquire write lock
	s.jwksCacheMu.Lock()
	defer s.jwksCacheMu.Unlock()

	// Double-check: another goroutine may have populated the cache
	if s.jwksCachedKey != nil && time.Now().Before(s.jwksCacheExpiry) {
		return s.jwksCachedKey, nil
	}

	jwksURL := s.config.OAuthJWKSURL
	if jwksURL == "" {
		jwksURL = "http://oauth-service:8006/.well-known/jwks.json"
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

	if len(jwks.Keys) == 0 {
		return nil, fmt.Errorf("no keys found in JWKS")
	}

	// Use the first RSA key
	for _, key := range jwks.Keys {
		if key.Kty == "RSA" && key.Use == "sig" {
			pubKey, err := parseRSAPublicKey(key.N, key.E)
			if err != nil {
				return nil, err
			}
			s.jwksCachedKey = pubKey
			s.jwksCacheExpiry = time.Now().Add(5 * time.Minute)
			return pubKey, nil
		}
	}

	return nil, fmt.Errorf("no valid RSA signing keys found in JWKS")
}

// parseRSAPublicKey parses RSA public key from base64url encoded n and e
// with strict security validation to prevent key confusion attacks
func parseRSAPublicKey(nStr, eStr string) (*rsa.PublicKey, error) {
	// Decode n (modulus)
	nBytes, err := base64.RawURLEncoding.DecodeString(nStr)
	if err != nil {
		return nil, fmt.Errorf("failed to decode n: %w", err)
	}

	// SECURITY: Validate modulus bounds
	// Minimum 2048-bit key = 256 bytes, maximum 4096-bit = 512 bytes (reasonable upper bound)
	if len(nBytes) < 256 {
		return nil, fmt.Errorf("RSA key too small: %d bytes (minimum 2048 bits required)", len(nBytes)*8)
	}
	if len(nBytes) > 512 {
		return nil, fmt.Errorf("RSA key too large: %d bytes (maximum 4096 bits allowed)", len(nBytes)*8)
	}

	// SECURITY: Ensure modulus is odd and has the high bit set (valid RSA modulus)
	// The most significant bit must be 1 for proper RSA key formatting
	if nBytes[0]&0x80 == 0 {
		return nil, fmt.Errorf("invalid RSA modulus: high bit not set")
	}

	n := new(big.Int).SetBytes(nBytes)

	// SECURITY: Validate modulus is positive and odd (fundamental RSA requirements)
	if n.Sign() <= 0 {
		return nil, fmt.Errorf("invalid RSA modulus: must be positive")
	}
	// An RSA modulus is n = p*q, the product of two large primes — so it is
	// composite (never prime) and odd. The previous code ran ProbablyPrime(n)
	// here, which rejects EVERY valid RSA key and made all governance JWT
	// verification fail (401 on every endpoint). Validate oddness instead, which
	// is the actual invariant of a well-formed RSA modulus.
	if n.Bit(0) == 0 {
		return nil, fmt.Errorf("invalid RSA modulus: must be odd")
	}

	// Decode e (exponent)
	eBytes, err := base64.RawURLEncoding.DecodeString(eStr)
	if err != nil {
		return nil, fmt.Errorf("failed to decode e: %w", err)
	}

	// SECURITY: Validate exponent bounds and prevent overflow
	// Standard RSA exponents: 65537 (0x10001) is most common, 3 is also used
	// Maximum reasonable exponent is 2^31-1 to prevent integer overflow issues
	if len(eBytes) > 8 {
		return nil, fmt.Errorf("RSA exponent too large: %d bytes (maximum 8)", len(eBytes))
	}

	e := uint64(0)
	for _, b := range eBytes {
		e = e<<8 + uint64(b)
		// Check for overflow during accumulation
		if e > 0x7FFFFFFF {
			return nil, fmt.Errorf("RSA exponent overflow: value too large")
		}
	}

	// SECURITY: Validate exponent is within reasonable bounds
	// Minimum exponent is 3 (smallest valid RSA exponent)
	// Maximum is 2^31-1 (Fermat primes like 65537 are ideal)
	if e < 3 {
		return nil, fmt.Errorf("RSA exponent too small: %d (minimum 3)", e)
	}
	if e > 0x7FFFFFFF {
		return nil, fmt.Errorf("RSA exponent too large: %d (maximum 2^31-1)", e)
	}

	// SECURITY: Warn on non-standard exponents (65537 is the cryptographic standard)
	if e != 65537 && e != 3 {
		// Log warning but allow - some systems use other exponents
		// In production, this should be logged
	}

	return &rsa.PublicKey{N: n, E: int(e)}, nil
}

// CreateAccessReview creates a new access review campaign
func (s *Service) CreateAccessReview(ctx context.Context, review *AccessReview) error {
	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}

	s.logger.Info("Creating access review", zap.String("name", review.Name))

	if review.ID == "" {
		review.ID = uuid.New().String()
	}
	now := time.Now()
	review.CreatedAt = now
	review.Status = ReviewStatusPending

	// A vendor access review may name no reviewer: each item then goes to its
	// identity's sponsor.
	var reviewer any = review.ReviewerID
	if review.Type == ReviewTypeVendorAccess && review.ReviewerID == "" {
		reviewer = nil
	}

	_, err = s.db.Pool.Exec(ctx, `
		INSERT INTO access_reviews (id, name, description, type, status, reviewer_id,
		                           start_date, end_date, created_at, org_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
	`, review.ID, review.Name, review.Description, review.Type, review.Status,
		reviewer, review.StartDate, review.EndDate, review.CreatedAt, org.ID)

	return err
}

// GetAccessReview retrieves an access review by ID
func (s *Service) GetAccessReview(ctx context.Context, reviewID string) (*AccessReview, error) {
	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, err
	}

	var review AccessReview
	err = s.db.Pool.QueryRow(ctx, `
		SELECT id, name, COALESCE(description, ''), type, COALESCE(status, ''), COALESCE(reviewer_id::text, ''),
		       start_date, end_date, created_at, completed_at
		FROM access_reviews WHERE id = $1 AND org_id = $2
	`, reviewID, org.ID).Scan(
		&review.ID, &review.Name, &review.Description, &review.Type, &review.Status,
		&review.ReviewerID, &review.StartDate, &review.EndDate, &review.CreatedAt, &review.CompletedAt,
	)
	return &review, err
}

// ListAccessReviews retrieves all access reviews, optionally filtered by status
func (s *Service) ListAccessReviews(ctx context.Context, offset, limit int, status string) ([]AccessReview, int, error) {
	return s.ListAccessReviewsFor(ctx, offset, limit, status, "")
}

// ListAccessReviewsFor lists the org's access reviews, only those whose
// reviewer is reviewerID when it is not empty.
func (s *Service) ListAccessReviewsFor(ctx context.Context, offset, limit int, status, reviewerID string) ([]AccessReview, int, error) {
	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, 0, err
	}

	var total int
	countArgs := []interface{}{org.ID}
	countQuery := "SELECT COUNT(*) FROM access_reviews WHERE org_id = $1"

	if status != "" {
		countArgs = append(countArgs, status)
		countQuery += " AND status = $" + strconv.Itoa(len(countArgs))
	}
	if reviewerID != "" {
		countArgs = append(countArgs, reviewerID)
		n := "$" + strconv.Itoa(len(countArgs))
		countQuery += " AND (reviewer_id::text = " + n + " OR EXISTS (SELECT 1 FROM review_items i" +
			" WHERE i.review_id = access_reviews.id AND i.org_id = access_reviews.org_id AND " + itemReviewedBy("i", n) + "))"
	}

	err = s.db.Pool.QueryRow(ctx, countQuery, countArgs...).Scan(&total)
	if err != nil {
		return nil, 0, err
	}

	baseQuery := `
		SELECT ar.id, ar.name, COALESCE(ar.description, ''), ar.type, COALESCE(ar.status, ''), COALESCE(ar.reviewer_id::text, ''),
		       ar.start_date, ar.end_date, ar.created_at, ar.completed_at,
		       COUNT(ri.id) as total_items,
		       COUNT(CASE WHEN ri.decision != 'pending' THEN 1 END) as reviewed_items
		FROM access_reviews ar
		LEFT JOIN review_items ri ON ar.id = ri.review_id AND ri.org_id = ar.org_id
		WHERE ar.org_id = $1
	`

	args := []interface{}{org.ID}
	paramIdx := 2

	if status != "" {
		baseQuery += " AND ar.status = $" + strconv.Itoa(paramIdx)
		args = append(args, status)
		paramIdx++
	}
	if reviewerID != "" {
		n := "$" + strconv.Itoa(paramIdx)
		baseQuery += " AND (ar.reviewer_id::text = " + n + " OR EXISTS (SELECT 1 FROM review_items i" +
			" WHERE i.review_id = ar.id AND i.org_id = ar.org_id AND " + itemReviewedBy("i", n) + "))"
		args = append(args, reviewerID)
		paramIdx++
	}

	baseQuery += `
		GROUP BY ar.id, ar.name, ar.description, ar.type, ar.status, ar.reviewer_id,
		         ar.start_date, ar.end_date, ar.created_at, ar.completed_at
		ORDER BY ar.created_at DESC
		OFFSET $` + strconv.Itoa(paramIdx) + ` LIMIT $` + strconv.Itoa(paramIdx+1)
	args = append(args, offset, limit)

	rows, err := s.db.Pool.Query(ctx, baseQuery, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var reviews []AccessReview
	for rows.Next() {
		var r AccessReview
		if err := rows.Scan(
			&r.ID, &r.Name, &r.Description, &r.Type, &r.Status,
			&r.ReviewerID, &r.StartDate, &r.EndDate, &r.CreatedAt, &r.CompletedAt,
			&r.TotalItems, &r.ReviewedItems,
		); err != nil {
			return nil, 0, err
		}
		reviews = append(reviews, r)
	}

	return reviews, total, nil
}

// SubmitReviewDecision submits a decision for a review item. reviewID scopes the
// update to the review the caller was authorized against, so a reviewer with
// rights on one review cannot decide an item belonging to a different review
// (matching the batch path, which already scopes by review_id).
func (s *Service) SubmitReviewDecision(ctx context.Context, reviewID, itemID string, decision ReviewDecision, comments string, decidedBy string) error {
	s.logger.Info("Submitting review decision",
		zap.String("item_id", itemID),
		zap.String("decision", string(decision)))

	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}

	now := time.Now()

	// Recording the decision and enforcing it must be atomic: a review item
	// marked "revoked" while the user keeps the access is exactly the silent
	// hole access reviews exist to close. Wrap both in one transaction so a
	// failed revocation rolls the decision back instead of leaving it hollow.
	tx, err := s.db.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	vendorReview, err := checkReviewDecision(ctx, tx, org.ID, reviewID, decision)
	if err != nil {
		return err
	}
	if err := refuseSelfReview(ctx, tx, org.ID, reviewID, itemID, decision, decidedBy); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `
		UPDATE review_items
		SET decision = $2, comments = $3, decided_by = $4, decided_at = $5
		WHERE id = $1 AND review_id = $7 AND org_id = $6
		  AND decision IS DISTINCT FROM 'revoked'
	`, itemID, decision, comments, decidedBy, now, org.ID, reviewID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		if vendorReview {
			return errItemRevoked
		}
		if gone, err := itemRevoked(ctx, tx, org.ID, reviewID, itemID); err != nil {
			return err
		} else if gone {
			return errItemRevoked
		}
	}

	// Only enforce when a matching item was actually updated.
	var revokedUserIDs []string
	if decision == ReviewDecisionRevoked && tag.RowsAffected() > 0 {
		revokedUserIDs, err = s.revokeItem(ctx, tx, reviewID, itemID, org.ID, decidedBy)
		if err != nil {
			return err
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return err
	}

	// Redis is not transactional with Postgres, so invalidate the revoked user's
	// sessions only after the revocation has committed.
	for _, uid := range revokedUserIDs {
		s.killUserSessions(ctx, uid, "access_review")
	}
	return nil
}

// revokeReviewItemAccess removes the underlying access a review item points at,
// running inside the caller's transaction, and records a governance audit event
// for the revocation in the same transaction so the trail commits atomically
// with the change. Shared by the single- and batch-decision paths so a
// "revoked" decision always removes access and is always audited. It returns the
// affected user's id (empty when the item has no concrete (user, resource)
// target) so the caller can invalidate that user's sessions after commit.
func (s *Service) revokeReviewItemAccess(ctx context.Context, tx pgx.Tx, itemID, orgID, decidedBy string) (string, error) {
	var resourceType string
	var userID, resourceID *string
	if err := tx.QueryRow(ctx, `
		SELECT resource_type, user_id, resource_id FROM review_items WHERE id = $1 AND org_id = $2
	`, itemID, orgID).Scan(&resourceType, &userID, &resourceID); err != nil {
		return "", fmt.Errorf("load review item %s for revocation: %w", itemID, err)
	}
	if userID == nil || resourceID == nil {
		return "", nil
	}
	err := jitgrant.KeepAdministrator(ctx, tx, orgID, func() error {
		return revokeResourceAssignment(ctx, tx, resourceType, *userID, *resourceID, orgID)
	})
	if errors.Is(err, jitgrant.ErrLastAdministrator) {
		return "", errLastAdministrator
	}
	if err != nil {
		return "", fmt.Errorf("revoke access for review item %s: %w", itemID, err)
	}

	// Hand a circuit-severance intent to the access-service so this revoke also
	// severs the user's live overlay circuits (Wave B2). Best-effort; the DB
	// removal above + attribute reconcile already deny new dials.
	// Written with the revocation, so a decision that is rolled back severs
	// nobody; in a savepoint, so a failed write does not fail the revocation.
	if err := pgx.BeginFunc(ctx, tx, func(sp pgx.Tx) error {
		return s.enqueueNetworkRevocation(ctx, sp, *userID, orgID, "access_review")
	}); err != nil && ctx.Err() != nil {
		return "", ctx.Err()
	}

	// Audit the revocation in the same transaction: if the revoke rolls back, so
	// does its audit row. actor = the reviewer, target = the affected user.
	details, _ := json.Marshal(map[string]any{
		"review_item_id": itemID,
		"resource_type":  resourceType,
		"resource_id":    *resourceID,
	})
	if _, err := tx.Exec(ctx, `
		INSERT INTO audit_events (id, event_type, category, action, outcome, actor_id, actor_ip, target_id, target_type, details, created_at, org_id)
		VALUES (gen_random_uuid(), 'access', 'governance', 'access_review.revoked', 'success', $1, '0.0.0.0', $2, 'user', $3, NOW(), $4)
	`, decidedBy, *userID, string(details), orgID); err != nil {
		return "", fmt.Errorf("audit access-review revocation for item %s: %w", itemID, err)
	}

	return *userID, nil
}

// killUserSessions forces a user to re-authenticate by setting the user-wide
// token-revocation marker, so a live session cannot keep using access that has
// just been severed. why names the path, because the marker is one key and the
// log line is the only place the caller survives.
//
// It used to write auth:user_revoked:<uid>, a key format that came from
// internal/auth's TokenService -- a service no binary reaches. NOTHING HAS EVER
// READ THAT KEY. The enforcement point is internal/oauth's
// IsAccessTokenRevoked, which reads the marker internal/revocation defines, so
// every revocation this function performed was written where no check would
// find it and the reviewed user's session and access tokens kept working until
// they expired on their own. The write succeeded, the audit said the access was
// revoked, and the access survived.
//
// Best-effort remains right: the revocation has already committed, so a Redis
// hiccup must not fail the request. Guards a missing Redis (e.g. in tests)
// rather than panicking.
func (s *Service) killUserSessions(ctx context.Context, userID, why string) {
	if s.redis == nil || s.redis.Client == nil {
		return
	}
	if err := revocation.RevokeUserTokens(ctx, s.redis.RevocationDB(), userID); err != nil {
		s.logger.Warn("failed to invalidate sessions after severing access",
			zap.String("user_id", logsafe.Clean(userID)),
			zap.String("reason", why),
			zap.Error(err))
	}
}

// CreatePolicy creates a new policy
func (s *Service) CreatePolicy(ctx context.Context, policy *Policy) error {
	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}

	s.logger.Info("Creating policy", zap.String("name", policy.Name))

	if policy.ID == "" {
		policy.ID = uuid.New().String()
	}
	now := time.Now()
	policy.CreatedAt = now
	policy.UpdatedAt = now

	_, err = s.db.Pool.Exec(ctx, `
		INSERT INTO policies (id, name, description, type, enabled, priority, created_at, updated_at, org_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
	`, policy.ID, policy.Name, policy.Description, policy.Type, policy.Enabled,
		policy.Priority, policy.CreatedAt, policy.UpdatedAt, org.ID)
	if err != nil {
		return err
	}

	// Persist policy rules
	for _, rule := range policy.Rules {
		if rule.ID == "" {
			rule.ID = uuid.New().String()
		}
		ruleCondition, _ := json.Marshal(rule.Condition)
		ruleActions, _ := json.Marshal(map[string]interface{}{"effect": rule.Effect, "priority": rule.Priority})
		_, err = s.db.Pool.Exec(ctx, `
			INSERT INTO policy_rules (id, policy_id, rule_type, conditions, actions, created_at, org_id)
			VALUES ($1, $2, $3, $4, $5, $6, $7)
		`, rule.ID, policy.ID, rule.Effect, ruleCondition, ruleActions, time.Now(), org.ID)
		if err != nil {
			s.logger.Error("Failed to insert policy rule", zap.Error(err))
		}
	}

	return nil
}

// GetPolicy retrieves a policy by ID
func (s *Service) GetPolicy(ctx context.Context, policyID string) (*Policy, error) {
	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, err
	}

	var policy Policy
	err = s.db.Pool.QueryRow(ctx, `
		SELECT id, name, description, type, enabled, priority, created_at, updated_at
		FROM policies WHERE id = $1 AND org_id = $2
	`, policyID, org.ID).Scan(
		&policy.ID, &policy.Name, &policy.Description, &policy.Type,
		&policy.Enabled, &policy.Priority, &policy.CreatedAt, &policy.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	// Load the policy's rules — without this policy.Rules is empty and every
	// EvaluatePolicy silently returns "allow" (the evaluators loop over no rules).
	rules, rerr := s.loadPolicyRules(ctx, policy.ID, org.ID)
	if rerr != nil {
		s.logger.Warn("Failed to load rules for policy", zap.String("policy_id", policy.ID), zap.Error(rerr))
	}
	policy.Rules = rules
	return &policy, nil
}

// loadPolicyRules loads a policy's rules, mapping the on-disk schema
// (rule_type, conditions, actions) back onto the PolicyRule the evaluators
// expect. The write side (CreatePolicy/UpdatePolicy) stores rule.Effect in
// rule_type, rule.Condition in the conditions JSONB, and {effect, priority} in
// the actions JSONB — so we read them back from exactly there. Shared by
// GetPolicy and ListPolicies so the evaluators always see the rules.
func (s *Service) loadPolicyRules(ctx context.Context, policyID, orgID string) ([]PolicyRule, error) {
	rows, err := s.db.Pool.Query(ctx, `
		SELECT id, rule_type, conditions, actions
		FROM policy_rules
		WHERE policy_id = $1 AND org_id = $2
		ORDER BY (actions->>'priority')::int DESC NULLS LAST, created_at
	`, policyID, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var rules []PolicyRule
	for rows.Next() {
		var rule PolicyRule
		var ruleType string
		var conditionJSON, actionsJSON []byte
		if err := rows.Scan(&rule.ID, &ruleType, &conditionJSON, &actionsJSON); err != nil {
			s.logger.Warn("Failed to scan policy rule", zap.Error(err))
			continue
		}
		if len(conditionJSON) > 0 {
			if err := json.Unmarshal(conditionJSON, &rule.Condition); err != nil {
				s.logger.Warn("Failed to parse rule condition", zap.String("rule_id", rule.ID), zap.Error(err))
			}
		}
		// rule_type carries the effect; the actions JSONB carries the canonical
		// {effect, priority} the write side persisted. Prefer actions.effect
		// when present, else fall back to rule_type.
		rule.Effect = ruleType
		if len(actionsJSON) > 0 {
			var actions struct {
				Effect   string `json:"effect"`
				Priority int    `json:"priority"`
			}
			if err := json.Unmarshal(actionsJSON, &actions); err != nil {
				s.logger.Warn("Failed to parse rule actions", zap.String("rule_id", rule.ID), zap.Error(err))
			} else {
				if actions.Effect != "" {
					rule.Effect = actions.Effect
				}
				rule.Priority = actions.Priority
			}
		}
		rules = append(rules, rule)
	}
	return rules, nil
}

// ListPolicies retrieves all policies
func (s *Service) ListPolicies(ctx context.Context, offset, limit int) ([]Policy, int, error) {
	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, 0, err
	}

	var total int
	err = s.db.Pool.QueryRow(ctx, "SELECT COUNT(*) FROM policies WHERE org_id = $1", org.ID).Scan(&total)
	if err != nil {
		return nil, 0, err
	}

	rows, err := s.db.Pool.Query(ctx, `
		SELECT id, name, description, type, enabled, priority, created_at, updated_at
		FROM policies
		WHERE org_id = $1
		ORDER BY priority DESC, created_at DESC
		OFFSET $2 LIMIT $3
	`, org.ID, offset, limit)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var policies []Policy
	for rows.Next() {
		var p Policy
		if err := rows.Scan(
			&p.ID, &p.Name, &p.Description, &p.Type,
			&p.Enabled, &p.Priority, &p.CreatedAt, &p.UpdatedAt,
		); err != nil {
			return nil, 0, err
		}
		policies = append(policies, p)
	}

	// Load rules for each policy (shared with GetPolicy).
	for i := range policies {
		rules, err := s.loadPolicyRules(ctx, policies[i].ID, org.ID)
		if err != nil {
			s.logger.Warn("Failed to load rules for policy", zap.String("policy_id", policies[i].ID), zap.Error(err))
			continue
		}
		policies[i].Rules = rules
	}

	return policies, total, nil
}

// UpdatePolicy updates an existing policy
func (s *Service) UpdatePolicy(ctx context.Context, policyID string, policy *Policy) error {
	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}

	s.logger.Info("Updating policy", zap.String("policy_id", policyID))

	now := time.Now()
	policy.UpdatedAt = now

	_, err = s.db.Pool.Exec(ctx, `
		UPDATE policies
		SET name = $2, description = $3, type = $4, enabled = $5, priority = $6, updated_at = $7
		WHERE id = $1 AND org_id = $8
	`, policyID, policy.Name, policy.Description, policy.Type, policy.Enabled, policy.Priority, now, org.ID)
	if err != nil {
		return err
	}

	// Delete old rules and re-insert new ones
	_, err = s.db.Pool.Exec(ctx, "DELETE FROM policy_rules WHERE policy_id = $1 AND org_id = $2", policyID, org.ID)
	if err != nil {
		return fmt.Errorf("failed to delete old policy rules: %w", err)
	}
	for _, rule := range policy.Rules {
		if rule.ID == "" {
			rule.ID = uuid.New().String()
		}
		ruleCondition, _ := json.Marshal(rule.Condition)
		ruleActions, _ := json.Marshal(map[string]interface{}{"effect": rule.Effect, "priority": rule.Priority})
		_, err = s.db.Pool.Exec(ctx, `
			INSERT INTO policy_rules (id, policy_id, rule_type, conditions, actions, created_at, org_id)
			VALUES ($1, $2, $3, $4, $5, $6, $7)
		`, rule.ID, policyID, rule.Effect, ruleCondition, ruleActions, time.Now(), org.ID)
		if err != nil {
			s.logger.Error("Failed to insert policy rule", zap.Error(err))
		}
	}

	return nil
}

// DeletePolicy deletes a policy
func (s *Service) DeletePolicy(ctx context.Context, policyID string) error {
	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}

	s.logger.Info("Deleting policy", zap.String("policy_id", policyID))

	// Delete associated rules first
	_, err = s.db.Pool.Exec(ctx, "DELETE FROM policy_rules WHERE policy_id = $1 AND org_id = $2", policyID, org.ID)
	if err != nil {
		return fmt.Errorf("failed to delete policy rules: %w", err)
	}
	_, err = s.db.Pool.Exec(ctx, "DELETE FROM policies WHERE id = $1 AND org_id = $2", policyID, org.ID)
	return err
}

// EvaluatePolicy evaluates a policy against a request
func (s *Service) EvaluatePolicy(ctx context.Context, policyID string, request map[string]interface{}) (bool, error) {
	s.logger.Debug("Evaluating policy", zap.String("policy_id", policyID))

	// Get the policy
	policy, err := s.GetPolicy(ctx, policyID)
	if err != nil {
		return false, err
	}

	// If policy is disabled, allow by default
	if !policy.Enabled {
		return true, nil
	}

	// Basic rule evaluation based on policy type
	switch policy.Type {
	case PolicyTypeSoD:
		// Separation of Duty: check if user has conflicting roles
		return s.evaluateSoDPolicy(ctx, policy, request)
	case PolicyTypeTimebound:
		// Timebound: check if current time is within allowed window
		return s.evaluateTimeboundPolicy(ctx, policy, request)
	case PolicyTypeLocation:
		// Location-based: check if request IP is from allowed location
		return s.evaluateLocationPolicy(ctx, policy, request)
	case PolicyTypeRiskBased:
		// Risk-based: evaluate risk score
		return s.evaluateRiskBasedPolicy(ctx, policy, request)
	case PolicyTypeConditionalAccess:
		// Conditional access: device trust, geo-fencing, step-up auth
		return s.evaluateConditionalAccessPolicy(ctx, policy, request)
	default:
		return true, nil
	}
}

func (s *Service) evaluateSoDPolicy(ctx context.Context, policy *Policy, request map[string]interface{}) (bool, error) {
	// Get user roles from request
	userRoles, ok := request["roles"].([]interface{})
	if !ok {
		return true, nil // No roles to check
	}

	roleSet := make(map[string]bool)
	for _, r := range userRoles {
		if role, ok := r.(string); ok {
			roleSet[strings.ToLower(role)] = true
		}
	}

	// Check conflict pairs from policy rules (data-driven).
	//
	// The lookup and the type assertion are one statement so the condition
	// contract is stated the same way every other evaluator states it:
	// `rule.Condition["<key>"].(<type>)`. That single line is where
	// internal/governance/policy_condition_test.go reads what the console must
	// send, and this read was the one it could not see -- which is how a policy
	// editor that sent `conflicting_roles` as a comma-separated STRING went
	// unnoticed while the assertion here has always wanted a list.
	for _, rule := range policy.Rules {
		conflictList, ok := rule.Condition["conflicting_roles"].([]interface{})
		if !ok || len(conflictList) < 2 {
			continue
		}
		allPresent := true
		var conflictNames []string
		for _, cr := range conflictList {
			roleName, ok := cr.(string)
			if !ok {
				allPresent = false
				break
			}
			conflictNames = append(conflictNames, roleName)
			if !roleSet[strings.ToLower(roleName)] {
				allPresent = false
				break
			}
		}
		if allPresent {
			s.logger.Warn("SoD policy violation detected",
				zap.String("policy_id", policy.ID),
				zap.Strings("conflicting_roles", conflictNames))
			return false, nil
		}
	}

	return true, nil
}

func (s *Service) evaluateTimeboundPolicy(ctx context.Context, policy *Policy, request map[string]interface{}) (bool, error) {
	now := time.Now()
	hour := now.Hour()
	weekday := now.Weekday()

	// Defaults
	startHour := 9
	endHour := 18
	allowedDays := map[time.Weekday]bool{
		time.Monday: true, time.Tuesday: true, time.Wednesday: true,
		time.Thursday: true, time.Friday: true,
	}

	// Parse from policy rules if available
	for _, rule := range policy.Rules {
		if sh, ok := rule.Condition["start_hour"].(float64); ok {
			startHour = int(sh)
		}
		if eh, ok := rule.Condition["end_hour"].(float64); ok {
			endHour = int(eh)
		}
		if days, ok := rule.Condition["allowed_days"].([]interface{}); ok {
			allowedDays = map[time.Weekday]bool{}
			for _, d := range days {
				if dayStr, ok := d.(string); ok {
					switch strings.ToLower(dayStr) {
					case "monday":
						allowedDays[time.Monday] = true
					case "tuesday":
						allowedDays[time.Tuesday] = true
					case "wednesday":
						allowedDays[time.Wednesday] = true
					case "thursday":
						allowedDays[time.Thursday] = true
					case "friday":
						allowedDays[time.Friday] = true
					case "saturday":
						allowedDays[time.Saturday] = true
					case "sunday":
						allowedDays[time.Sunday] = true
					}
				}
			}
		}
	}

	// Day check
	if !allowedDays[weekday] {
		s.logger.Info("Timebound policy: access outside allowed days",
			zap.String("policy_id", policy.ID))
		return false, nil
	}

	// Business hours check
	if hour < startHour || hour >= endHour {
		s.logger.Info("Timebound policy: access outside business hours",
			zap.String("policy_id", policy.ID))
		return false, nil
	}

	return true, nil
}

func (s *Service) evaluateLocationPolicy(ctx context.Context, policy *Policy, request map[string]interface{}) (bool, error) {
	// Check if IP is from allowed locations
	ip, ok := request["ip"].(string)
	if !ok {
		return true, nil // No IP to check
	}

	// Parse allowed IP prefixes from policy rules, fall back to private ranges
	allowedPrefixes := []string{}
	for _, rule := range policy.Rules {
		if prefixes, ok := rule.Condition["allowed_ip_prefixes"].([]interface{}); ok {
			for _, p := range prefixes {
				if prefix, ok := p.(string); ok {
					allowedPrefixes = append(allowedPrefixes, prefix)
				}
			}
		}
	}
	if len(allowedPrefixes) == 0 {
		allowedPrefixes = []string{"10.", "192.168.", "172.16.", "172.17.", "172.18.", "127.0.0.1"}
	}

	for _, prefix := range allowedPrefixes {
		if len(ip) >= len(prefix) && ip[:len(prefix)] == prefix {
			return true, nil
		}
	}

	s.logger.Warn("Location policy: access from unauthorized IP",
		zap.String("policy_id", policy.ID),
		zap.String("ip", ip))
	return false, nil
}

func (s *Service) evaluateRiskBasedPolicy(ctx context.Context, policy *Policy, request map[string]interface{}) (bool, error) {
	// Calculate risk score based on various factors
	riskScore := 0

	// Check for new device
	if isNewDevice, ok := request["is_new_device"].(bool); ok && isNewDevice {
		riskScore += 30
	}

	// Check for unusual location
	if isUnusualLocation, ok := request["is_unusual_location"].(bool); ok && isUnusualLocation {
		riskScore += 25
	}

	// Check for failed attempts
	if failedAttempts, ok := request["failed_attempts"].(float64); ok {
		riskScore += int(failedAttempts) * 10
	}

	// Parse threshold from policy rules, fall back to 50
	threshold := 50
	for _, rule := range policy.Rules {
		if t, ok := rule.Condition["risk_threshold"].(float64); ok {
			threshold = int(t)
			break
		}
	}
	if riskScore >= threshold {
		s.logger.Warn("Risk-based policy: high risk score",
			zap.String("policy_id", policy.ID),
			zap.Int("risk_score", riskScore),
			zap.Int("threshold", threshold))
		return false, nil
	}

	return true, nil
}

func (s *Service) evaluateConditionalAccessPolicy(ctx context.Context, policy *Policy, request map[string]interface{}) (bool, error) {
	for _, rule := range policy.Rules {
		// Check require_mfa condition
		if requireMFA, ok := rule.Condition["require_mfa"].(bool); ok && requireMFA {
			authMethods, _ := request["auth_methods"].([]interface{})
			hasMFA := false
			for _, m := range authMethods {
				if method, ok := m.(string); ok && (method == "totp" || method == "step_up_mfa" || method == "webauthn") {
					hasMFA = true
					break
				}
			}
			if !hasMFA {
				s.logger.Warn("Conditional access: MFA required but not present",
					zap.String("policy_id", policy.ID))
				return false, nil
			}
		}

		// Check device_trust_required condition
		if deviceTrustRequired, ok := rule.Condition["device_trust_required"].(bool); ok && deviceTrustRequired {
			deviceTrusted, _ := request["device_trusted"].(bool)
			if !deviceTrusted {
				s.logger.Warn("Conditional access: trusted device required",
					zap.String("policy_id", policy.ID))
				return false, nil
			}
		}

		// Check allowed_locations condition (country codes)
		if allowedStr, ok := rule.Condition["allowed_locations"].(string); ok && allowedStr != "" {
			location, _ := request["location"].(string)
			allowed := false
			for _, loc := range strings.Split(allowedStr, ",") {
				loc = strings.TrimSpace(loc)
				if strings.Contains(strings.ToUpper(location), strings.ToUpper(loc)) {
					allowed = true
					break
				}
			}
			if !allowed {
				s.logger.Warn("Conditional access: location not allowed",
					zap.String("policy_id", policy.ID),
					zap.String("location", location))
				return false, nil
			}
		}

		// Check blocked_locations condition (country codes)
		if blockedStr, ok := rule.Condition["blocked_locations"].(string); ok && blockedStr != "" {
			location, _ := request["location"].(string)
			for _, loc := range strings.Split(blockedStr, ",") {
				loc = strings.TrimSpace(loc)
				if strings.Contains(strings.ToUpper(location), strings.ToUpper(loc)) {
					s.logger.Warn("Conditional access: location blocked",
						zap.String("policy_id", policy.ID),
						zap.String("location", location))
					return false, nil
				}
			}
		}

		// Check max_risk_score condition
		if maxScoreStr, ok := rule.Condition["max_risk_score"].(string); ok && maxScoreStr != "" {
			maxScore := 100
			fmt.Sscanf(maxScoreStr, "%d", &maxScore)
			riskScore := 0
			if rs, ok := request["risk_score"].(float64); ok {
				riskScore = int(rs)
			}
			if riskScore > maxScore {
				s.logger.Warn("Conditional access: risk score too high",
					zap.String("policy_id", policy.ID),
					zap.Int("risk_score", riskScore),
					zap.Int("max_allowed", maxScore))
				return false, nil
			}
		}

		// Check effect — if step_up_mfa, check if step-up has been done
		if rule.Effect == "step_up_mfa" {
			authMethods, _ := request["auth_methods"].([]interface{})
			hasStepUp := false
			for _, m := range authMethods {
				if method, ok := m.(string); ok && method == "step_up_mfa" {
					hasStepUp = true
					break
				}
			}
			if !hasStepUp {
				s.logger.Info("Conditional access: step-up MFA required",
					zap.String("policy_id", policy.ID))
				return false, nil
			}
		}
	}

	return true, nil
}

// UpdateAccessReview updates an existing access review
func (s *Service) UpdateAccessReview(ctx context.Context, reviewID string, update *AccessReview) error {
	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}

	s.logger.Info("Updating access review", zap.String("review_id", reviewID))

	// Check if review exists and is not completed
	existing, err := s.GetAccessReview(ctx, reviewID)
	if err != nil {
		return err
	}

	if existing.Status == ReviewStatusCompleted {
		return ErrReviewCompleted
	}

	_, err = s.db.Pool.Exec(ctx, `
		UPDATE access_reviews
		SET name = $2, description = $3, start_date = $4, end_date = $5
		WHERE id = $1 AND org_id = $6
	`, reviewID, update.Name, update.Description, update.StartDate, update.EndDate, org.ID)

	return err
}

// UpdateReviewStatus updates the status of an access review
func (s *Service) UpdateReviewStatus(ctx context.Context, reviewID string, newStatus ReviewStatus) error {
	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}
	review, given, err := s.updateReviewStatus(ctx, reviewID, newStatus)
	if err != nil {
		return err
	}
	s.tellReassigned(ctx, org.ID, review, given)
	return nil
}

// updateReviewStatus is UpdateReviewStatus without telling the administrators
// who were given the reviewer's own items: a campaign run tells its reviewers
// itself. It answers the review as it was and how many items each was given.
func (s *Service) updateReviewStatus(ctx context.Context, reviewID string, newStatus ReviewStatus) (*AccessReview, map[string]int, error) {
	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, nil, err
	}

	s.logger.Info("Updating review status",
		zap.String("review_id", reviewID),
		zap.String("new_status", string(newStatus)))

	// Get current review
	review, err := s.GetAccessReview(ctx, reviewID)
	if err != nil {
		return nil, nil, err
	}

	// Validate status transition
	if !isValidStatusTransition(review.Status, newStatus) {
		return nil, nil, ErrInvalidStatusTransition
	}

	var given map[string]int

	// Start transaction
	tx, err := s.db.Pool.Begin(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback(ctx)

	// The row stays locked, so no decision is being written while the items are
	// counted, and the deadline sweep cannot close the review in between.
	var current ReviewStatus
	if err := tx.QueryRow(ctx, `SELECT status FROM access_reviews WHERE id = $1 AND org_id = $2 FOR UPDATE`,
		reviewID, org.ID).Scan(&current); err != nil {
		return nil, nil, err
	}
	if current != review.Status {
		return nil, nil, ErrInvalidStatusTransition
	}
	if newStatus == ReviewStatusCompleted {
		var undecided bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM review_items
			WHERE review_id = $1 AND org_id = $2 AND COALESCE(decision, '') NOT IN ('approved', 'revoked', 'flagged'))`,
			reviewID, org.ID).Scan(&undecided); err != nil {
			return nil, nil, fmt.Errorf("look for undecided items: %w", err)
		}
		if undecided {
			return nil, nil, errUndecidedItems
		}
	}

	// Update status
	var completedAt *time.Time
	if newStatus == ReviewStatusCompleted {
		now := time.Now()
		completedAt = &now
	}

	_, err = tx.Exec(ctx, `
		UPDATE access_reviews
		SET status = $2, completed_at = $3
		WHERE id = $1 AND org_id = $4
	`, reviewID, newStatus, completedAt, org.ID)
	if err != nil {
		return nil, nil, err
	}

	// If starting review, populate review items
	if newStatus == ReviewStatusInProgress && review.Status == ReviewStatusPending {
		if err := s.populateReviewItems(ctx, tx, review); err != nil {
			return nil, nil, err
		}
		if given, err = reassignOwnItems(ctx, tx, org.ID, reviewID); err != nil {
			return nil, nil, fmt.Errorf("reassign the reviewer's own items: %w", err)
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, nil, err
	}
	if review.Type == ReviewTypeVendorAccess && newStatus == ReviewStatusInProgress {
		s.notifyVendorReviewers(ctx, org.ID, review)
	}
	return review, given, nil
}

// ListReviewItems returns the items for a specific review
func (s *Service) ListReviewItems(ctx context.Context, reviewID string, offset, limit int, decisionFilter string) ([]ReviewItem, int, error) {
	return s.listReviewItemsFor(ctx, reviewID, offset, limit, decisionFilter, "")
}

// listReviewItemsFor is ListReviewItems, narrowed to the items itemReviewer
// decides when it is not empty.
func (s *Service) listReviewItemsFor(ctx context.Context, reviewID string, offset, limit int, decisionFilter, itemReviewer string) ([]ReviewItem, int, error) {
	s.logger.Debug("Listing review items", zap.String("review_id", reviewID))

	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, 0, err
	}

	// Build query based on filter
	baseQuery := `
		SELECT ri.id, ri.review_id, COALESCE(ri.user_id::text, ''), ri.resource_type, ri.resource_id,
		       COALESCE(ri.resource_name, ''), ri.decision,
		       COALESCE(ri.decided_by::text, ''), ri.decided_at, COALESCE(ri.comments, ''),
		       COALESCE(u.first_name || ' ' || u.last_name, u.username, '') as user_name,
		       COALESCE(u.email, '') as user_email
		FROM review_items ri
		LEFT JOIN users u ON ri.user_id = u.id AND u.org_id = ri.org_id
		WHERE ri.review_id = $1 AND ri.org_id = $2
	`
	countQuery := "SELECT COUNT(*) FROM review_items WHERE review_id = $1 AND org_id = $2"

	args := []interface{}{reviewID, org.ID}
	countArgs := []interface{}{reviewID, org.ID}

	if decisionFilter != "" {
		baseQuery += " AND ri.decision = $3"
		countQuery += " AND decision = $3"
		args = append(args, decisionFilter)
		countArgs = append(countArgs, decisionFilter)
	}

	if itemReviewer != "" {
		args = append(args, itemReviewer)
		countArgs = append(countArgs, itemReviewer)
		baseQuery += " AND " + itemReviewedBy("ri", "$"+strconv.Itoa(len(args)))
		countQuery += " AND " + itemReviewedBy("review_items", "$"+strconv.Itoa(len(countArgs)))
	}

	baseQuery += " ORDER BY ri.created_at DESC, ri.id OFFSET $" + strconv.Itoa(len(args)+1) + " LIMIT $" + strconv.Itoa(len(args)+2)
	args = append(args, offset, limit)

	// Get total count
	var total int
	err = s.db.Pool.QueryRow(ctx, countQuery, countArgs...).Scan(&total)
	if err != nil {
		return nil, 0, err
	}

	// Get items
	rows, err := s.db.Pool.Query(ctx, baseQuery, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var items []ReviewItem
	for rows.Next() {
		var item ReviewItem
		var userName, userEmail string
		if err := rows.Scan(
			&item.ID, &item.ReviewID, &item.UserID, &item.ResourceType, &item.ResourceID,
			&item.ResourceName, &item.Decision, &item.DecidedBy, &item.DecidedAt, &item.Comments,
			&userName, &userEmail,
		); err != nil {
			return nil, 0, err
		}
		items = append(items, item)
	}

	return items, total, nil
}

// BatchSubmitDecisions submits decisions for multiple review items. It returns
// the items it left undecided because they would keep the decider's own access.
func (s *Service) BatchSubmitDecisions(ctx context.Context, reviewID string, itemIDs []string, decision ReviewDecision, comments string, decidedBy string) ([]string, error) {
	s.logger.Info("Batch submitting decisions",
		zap.String("review_id", reviewID),
		zap.Int("item_count", len(itemIDs)),
		zap.String("decision", string(decision)))

	if len(itemIDs) == 0 {
		return nil, nil
	}

	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, err
	}

	now := time.Now()

	// Use a transaction for batch update
	tx, err := s.db.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	vendorReview, err := checkReviewDecision(ctx, tx, org.ID, reviewID, decision)
	if err != nil {
		return nil, err
	}

	// Update each item, and for revocations remove the underlying access in the
	// same transaction — otherwise a batch "revoke" only relabels rows.
	var revokedUserIDs, refused []string
	for _, itemID := range itemIDs {
		err := refuseSelfReview(ctx, tx, org.ID, reviewID, itemID, decision, decidedBy)
		if errors.Is(err, errSelfReview) {
			refused = append(refused, itemID)
			continue
		}
		if err != nil {
			return nil, err
		}
		tag, err := tx.Exec(ctx, `
			UPDATE review_items
			SET decision = $2, comments = $3, decided_by = $4, decided_at = $5
			WHERE id = $1 AND review_id = $6 AND org_id = $7
			  AND decision IS DISTINCT FROM 'revoked'
		`, itemID, decision, comments, decidedBy, now, reviewID, org.ID)
		if err != nil {
			return nil, err
		}
		if tag.RowsAffected() == 0 {
			if vendorReview {
				return nil, errItemRevoked
			}
			if gone, err := itemRevoked(ctx, tx, org.ID, reviewID, itemID); err != nil {
				return nil, err
			} else if gone {
				return nil, errItemRevoked
			}
		}
		if decision == ReviewDecisionRevoked && tag.RowsAffected() > 0 {
			uids, err := s.revokeItem(ctx, tx, reviewID, itemID, org.ID, decidedBy)
			if err != nil {
				return nil, err
			}
			revokedUserIDs = append(revokedUserIDs, uids...)
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}

	// Invalidate revoked users' sessions after the batch has committed.
	for _, uid := range revokedUserIDs {
		s.killUserSessions(ctx, uid, "access_review_batch")
	}
	return refused, nil
}

// populateReviewItems generates review items when a review is started
func (s *Service) populateReviewItems(ctx context.Context, tx pgx.Tx, review *AccessReview) error {
	s.logger.Info("Populating review items", zap.String("review_id", review.ID))

	switch review.Type {
	case ReviewTypeUserAccess:
		// Get all users and their role assignments
		return s.populateUserAccessItems(ctx, tx, review.ID)
	case ReviewTypeRoleAssignment:
		// Get all role assignments
		return s.populateRoleAssignmentItems(ctx, tx, review.ID)
	case ReviewTypeApplicationAccess:
		// Get all application access
		return s.populateApplicationAccessItems(ctx, tx, review.ID)
	case ReviewTypePrivilegedAccess:
		// Get privileged role assignments (admin, etc.)
		return s.populatePrivilegedAccessItems(ctx, tx, review.ID)
	case ReviewTypeVendorAccess:
		return s.populateVendorAccessItems(ctx, tx, review)
	default:
		return nil
	}
}

func (s *Service) populateUserAccessItems(ctx context.Context, tx pgx.Tx, reviewID string) error {
	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}

	// Get all user-role assignments
	rows, err := s.db.Pool.Query(ctx, `
		SELECT ur.user_id, r.id as role_id, r.name as role_name
		FROM user_roles ur
		JOIN roles r ON ur.role_id = r.id
		JOIN users u ON ur.user_id = u.id
		WHERE u.enabled = true AND u.org_id = $1 AND ur.org_id = $1 AND r.org_id = $1
		AND (ur.expires_at IS NULL OR ur.expires_at > NOW())
	`, org.ID)
	if err != nil {
		return err
	}
	defer rows.Close()

	for rows.Next() {
		var userID, roleID, roleName string
		if err := rows.Scan(&userID, &roleID, &roleName); err != nil {
			return err
		}

		_, err := tx.Exec(ctx, `
			INSERT INTO review_items (id, review_id, user_id, resource_type, resource_id, resource_name, decision, org_id)
			VALUES (gen_random_uuid(), $1, $2, 'role', $3, $4, 'pending', $5)
		`, reviewID, userID, roleID, roleName, org.ID)
		if err != nil {
			return err
		}
	}

	return nil
}

// populateRoleAssignmentItems builds a role-assignment review: one item per
// direct user-to-role assignment held by an enabled user of the org, named
// with the assignment's EFFECTIVE reach through composite roles.
//
// Measured on 2026-09-19: this function was
// `return s.populateUserAccessItems(ctx, tx, reviewID)` under the comment
// "Same as user access for now", so the two review types produced identical
// rows and a reviewer who chose "role assignment" learned nothing the other
// review did not already say. What a role-assignment review exists to show is
// what an assignment grants: a composite role hands its holder every
// descendant role (internal/access/privgraph.go walks the same composite_roles
// edges when it computes who can reach a resource), and a reviewer looking at
// "platform_admin" cannot certify it without knowing it also carries auditor
// and reader.
//
// The item stays one per DIRECT assignment because that is the only lever a
// revoke has: a role reached through a parent cannot be removed on its own,
// only by removing the parent (jitgrant.Revoke deletes the user_roles row).
// The reach goes into resource_name, the one free-text column review_items
// has; the type is 'role_assignment' so the console and the revocation switch
// can tell these rows from a user-access review's.
//
// The walk is bounded (depth 16) and uses UNION, so a cycle in composite_roles
// terminates; the root role is left out of its own reach.
func (s *Service) populateRoleAssignmentItems(ctx context.Context, tx pgx.Tx, reviewID string) error {
	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}

	rows, err := s.db.Pool.Query(ctx, `
		WITH RECURSIVE reach AS (
			SELECT ur.user_id, ur.role_id AS root_role, ur.role_id AS role_id, 0 AS depth
			FROM user_roles ur
			JOIN users u ON u.id = ur.user_id
			WHERE u.enabled = true AND u.org_id = $1 AND ur.org_id = $1
			  AND (ur.expires_at IS NULL OR ur.expires_at > NOW())
			UNION
			SELECT r.user_id, r.root_role, cr.child_role_id, r.depth + 1
			FROM reach r
			JOIN composite_roles cr ON cr.parent_role_id = r.role_id AND cr.org_id = $1
			WHERE r.depth < 16
		)
		SELECT r.user_id, r.root_role, root.name,
		       COALESCE(string_agg(DISTINCT child.name, ', ' ORDER BY child.name)
		                FILTER (WHERE r.depth > 0 AND child.id IS NOT NULL AND child.id <> r.root_role), '') AS reach
		FROM reach r
		JOIN roles root ON root.id = r.root_role AND root.org_id = $1
		LEFT JOIN roles child ON child.id = r.role_id AND child.org_id = $1 AND r.depth > 0
		GROUP BY r.user_id, r.root_role, root.name
		ORDER BY r.user_id, root.name
	`, org.ID)
	if err != nil {
		return err
	}
	defer rows.Close()

	for rows.Next() {
		var userID, roleID, roleName, reach string
		if err := rows.Scan(&userID, &roleID, &roleName, &reach); err != nil {
			return err
		}
		name := roleAssignmentItemName(roleName, reach)
		if _, err := tx.Exec(ctx, `
			INSERT INTO review_items (id, review_id, user_id, resource_type, resource_id, resource_name, decision, org_id)
			VALUES (gen_random_uuid(), $1, $2, 'role_assignment', $3, $4, 'pending', $5)
		`, reviewID, userID, roleID, name, org.ID); err != nil {
			return err
		}
	}
	return rows.Err()
}

// roleAssignmentItemName is the display name of a role-assignment review item:
// the role, and when composite roles extend it, what else it grants.
// review_items.resource_name is VARCHAR(255) in the shipped schema, so a long
// reach is cut with an ellipsis rather than failing the insert.
func roleAssignmentItemName(role, reach string) string {
	name := role
	if reach != "" {
		name = role + " (also grants: " + reach + ")"
	}
	const max = 255
	if r := []rune(name); len(r) > max {
		return string(r[:max-1]) + "…"
	}
	return name
}

func (s *Service) populateApplicationAccessItems(ctx context.Context, tx pgx.Tx, reviewID string) error {
	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}

	// Get all users with their group memberships (groups often map to app access)
	rows, err := s.db.Pool.Query(ctx, `
		SELECT gm.user_id, g.id as group_id, g.name as group_name
		FROM group_memberships gm
		JOIN groups g ON gm.group_id = g.id
		JOIN users u ON gm.user_id = u.id
		WHERE u.enabled = true AND u.org_id = $1 AND gm.org_id = $1 AND g.org_id = $1
		AND (gm.expires_at IS NULL OR gm.expires_at > NOW())
	`, org.ID)
	if err != nil {
		return err
	}
	defer rows.Close()

	for rows.Next() {
		var userID, groupID, groupName string
		if err := rows.Scan(&userID, &groupID, &groupName); err != nil {
			return err
		}

		_, err := tx.Exec(ctx, `
			INSERT INTO review_items (id, review_id, user_id, resource_type, resource_id, resource_name, decision, org_id)
			VALUES (gen_random_uuid(), $1, $2, 'group', $3, $4, 'pending', $5)
		`, reviewID, userID, groupID, groupName, org.ID)
		if err != nil {
			return err
		}
	}

	return nil
}

func (s *Service) populatePrivilegedAccessItems(ctx context.Context, tx pgx.Tx, reviewID string) error {
	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}

	// Get privileged role assignments (admin, manager, etc.)
	rows, err := s.db.Pool.Query(ctx, `
		SELECT ur.user_id, r.id as role_id, r.name as role_name
		FROM user_roles ur
		JOIN roles r ON ur.role_id = r.id
		JOIN users u ON ur.user_id = u.id
		WHERE u.enabled = true
		AND r.name IN ('admin', 'manager', 'auditor')
		AND u.org_id = $1 AND ur.org_id = $1 AND r.org_id = $1
		AND (ur.expires_at IS NULL OR ur.expires_at > NOW())
	`, org.ID)
	if err != nil {
		return err
	}
	defer rows.Close()

	for rows.Next() {
		var userID, roleID, roleName string
		if err := rows.Scan(&userID, &roleID, &roleName); err != nil {
			return err
		}

		_, err := tx.Exec(ctx, `
			INSERT INTO review_items (id, review_id, user_id, resource_type, resource_id, resource_name, decision, org_id)
			VALUES (gen_random_uuid(), $1, $2, 'privileged_role', $3, $4, 'pending', $5)
		`, reviewID, userID, roleID, roleName, org.ID)
		if err != nil {
			return err
		}
	}

	return nil
}

func isValidStatusTransition(current, next ReviewStatus) bool {
	transitions := map[ReviewStatus][]ReviewStatus{
		ReviewStatusPending:    {ReviewStatusInProgress, ReviewStatusCanceled},
		ReviewStatusInProgress: {ReviewStatusCompleted, ReviewStatusCanceled},
		ReviewStatusCompleted:  {},
		ReviewStatusExpired:    {},
		ReviewStatusCanceled:   {},
	}

	allowed, ok := transitions[current]
	if !ok {
		return false
	}

	for _, s := range allowed {
		if s == next {
			return true
		}
	}
	return false
}

// Custom errors
var (
	ErrReviewCompleted         = &ServiceError{Message: "cannot modify completed review"}
	ErrInvalidStatusTransition = &ServiceError{Message: "invalid status transition"}
)

type ServiceError struct {
	Message string
}

func (e *ServiceError) Error() string {
	return e.Message
}

// requireAdminWithoutOPA gates a write that runs the governance program
// itself. With OPA enforcing (ENABLE_OPA_AUTHZ=true, and
// OPA_AUTHZ_MODE not observe) its role table decides, as it always has, and this passes the request on. Without OPA,
// which is the default, nothing else decided: any signed-in user, an external
// (vendor) user included, could write an approval policy, an ABAC policy, a
// campaign or a review. An approval policy whose auto-approve condition the
// writer meets, on a role they then request, handed them that role, however
// privileged. Without OPA these writes need an administrator. The routes an
// ordinary user is meant to reach -- filing, cancelling and deciding access
// requests, deciding a review they are the reviewer of, the evaluate routes --
// are not gated here; their handlers decide who may do each.
func (s *Service) requireAdminWithoutOPA() gin.HandlerFunc {
	return func(c *gin.Context) {
		if s.config.OPADecides() {
			c.Next()
			return
		}
		for _, role := range []auth.Role{auth.RoleAdmin, auth.RoleSuperAdmin} {
			if ok, _ := auth.HasRoleInContext(c, role); ok {
				c.Next()
				return
			}
		}
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
			"error": "an administrator manages governance policies, campaigns and reviews",
			"code":  "admin_required",
		})
	}
}

// requireProgramReaderWithoutOPA gates a read of the governance program's own
// data: its policies, campaigns, SoD violations, privileged accounts and the
// entitlement warehouse, which together say who holds what across the
// organization and what would stop them. With OPA on, its role table decides.
// Without OPA these answered anyone signed in; they now need an administrator
// (admin or super_admin), an operator or an auditor, and anyone else gets 403
// with reader_required. A user's own access requests and approvals, and the
// access reviews (read by their reviewer), are not gated here.
func (s *Service) requireProgramReaderWithoutOPA() gin.HandlerFunc {
	return func(c *gin.Context) {
		if s.config.OPADecides() {
			c.Next()
			return
		}
		for _, role := range []auth.Role{auth.RoleAdmin, auth.RoleSuperAdmin, auth.RoleOperator, auth.RoleAuditor} {
			if ok, _ := auth.HasRoleInContext(c, role); ok {
				c.Next()
				return
			}
		}
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
			"error": "governance policies, campaigns and findings are read by an administrator, an operator or an auditor",
			"code":  "reader_required",
		})
	}
}

// RegisterRoutes registers governance service routes
func RegisterRoutes(router *gin.Engine, svc *Service, extraMiddleware ...gin.HandlerFunc) {
	gov := router.Group("/api/v1/governance")
	gov.Use(svc.openIDXAuthMiddleware())
	for _, mw := range extraMiddleware {
		gov.Use(mw)
	}
	// The writes that run the governance program itself: approval, ABAC and
	// governance policies, campaigns, reviews, the SoD, discovery and
	// entitlement jobs. See requireAdminWithoutOPA.
	adminWrite := svc.requireAdminWithoutOPA()
	// An administrator's writes also need a recent second factor (STEPUP_GATE).
	// See adminStepUp for the ones that do not.
	gov.Use(svc.adminStepUp())
	// What those writes are about: the policies, campaigns, SoD violations,
	// privileged accounts and entitlements. See requireProgramReaderWithoutOPA.
	programRead := svc.requireProgramReaderWithoutOPA()
	{
		// Access reviews
		gov.GET("/reviews", svc.handleListReviews)
		gov.POST("/reviews", adminWrite, svc.handleCreateReview)
		gov.GET("/reviews/:id", svc.handleGetReview)
		gov.PUT("/reviews/:id", adminWrite, svc.handleUpdateReview)
		gov.PATCH("/reviews/:id/status", adminWrite, svc.handleUpdateReviewStatus)
		gov.GET("/reviews/:id/items", svc.handleListReviewItems)
		gov.POST("/reviews/:id/items/:itemId/decision", svc.handleSubmitDecision)
		gov.POST("/reviews/:id/items/batch-decision", svc.handleBatchDecision)

		// Policies
		gov.GET("/policies", programRead, svc.handleListPolicies)
		gov.POST("/policies", adminWrite, svc.handleCreatePolicy)
		gov.GET("/policies/:id", programRead, svc.handleGetPolicy)
		gov.PUT("/policies/:id", adminWrite, svc.handleUpdatePolicy)
		gov.DELETE("/policies/:id", adminWrite, svc.handleDeletePolicy)
		gov.POST("/policies/:id/evaluate", svc.handleEvaluatePolicy)

		// Detective segregation-of-duties: sweep existing assignments for toxic
		// combinations and manage the violation register (dashboard). The
		// preventive control (evaluateSoDPolicy) blocks new grants; this finds
		// what already exists.
		gov.POST("/sod/sweep", adminWrite, svc.handleRunSoDSweep)
		gov.GET("/sod/violations", programRead, svc.handleListSoDViolations)
		gov.POST("/sod/violations/:id/status", adminWrite, svc.handleUpdateSoDViolationStatus)
		gov.GET("/sod/statistics", programRead, svc.handleSoDStatistics)

		// Privileged-account discovery: sweep the identity store for the
		// privileged population (standing admin grants, privileged groups,
		// service accounts, dormant privileged accounts) and track each to
		// onboarding. The discovery substrate for PAM/JIT.
		gov.POST("/privileged-accounts/scan", adminWrite, svc.handleRunPrivilegedDiscovery)
		gov.GET("/privileged-accounts", programRead, svc.handleListPrivilegedAccounts)
		gov.GET("/privileged-accounts/statistics", programRead, svc.handlePrivilegedStatistics)
		gov.POST("/privileged-accounts/:id/status", adminWrite, svc.handleUpdatePrivilegedAccountStatus)

		// Entitlement warehouse: one "who has access to what" surface unioning
		// every entitlement source, with orphaned-entitlement detection (owner
		// disabled/missing). The access-certification substrate.
		gov.POST("/entitlements/rebuild", adminWrite, svc.handleRebuildEntitlements)
		gov.GET("/entitlements", programRead, svc.handleListEntitlements)
		gov.GET("/entitlements/orphans", programRead, svc.handleListOrphanedEntitlements)
		gov.GET("/entitlements/statistics", programRead, svc.handleEntitlementStatistics)

		// Access request workflows
		gov.GET("/requests", svc.handleListAccessRequests)
		gov.POST("/requests", svc.handleCreateAccessRequest)
		gov.GET("/requests/:id", svc.handleGetAccessRequest)
		gov.POST("/requests/:id/approve", svc.handleApproveRequest)
		gov.POST("/requests/:id/deny", svc.handleDenyRequest)
		gov.POST("/requests/:id/cancel", svc.handleCancelRequest)
		gov.POST("/requests/:id/credential", svc.handleRetrieveCredential)
		gov.POST("/requests/:id/return", svc.handleReturnCredential)
		gov.GET("/my-approvals", svc.handleListPendingApprovals)

		// Approval policies
		gov.GET("/approval-policies", programRead, svc.handleListApprovalPolicies)
		gov.POST("/approval-policies", adminWrite, svc.handleCreateApprovalPolicy)
		gov.PUT("/approval-policies/:id", adminWrite, svc.handleUpdateApprovalPolicy)
		gov.DELETE("/approval-policies/:id", adminWrite, svc.handleDeleteApprovalPolicy)

		// Certification campaigns
		gov.GET("/campaigns", programRead, svc.handleListCampaigns)
		gov.POST("/campaigns", adminWrite, svc.handleCreateCampaign)
		gov.GET("/campaigns/:id", programRead, svc.handleGetCampaign)
		gov.PUT("/campaigns/:id", adminWrite, svc.handleUpdateCampaign)
		gov.DELETE("/campaigns/:id", adminWrite, svc.handleDeleteCampaign)
		gov.POST("/campaigns/:id/run", adminWrite, svc.handleRunCampaign)
		gov.GET("/campaigns/:id/runs", programRead, svc.handleGetCampaignRuns)

		// ABAC Policies
		gov.GET("/abac-policies", programRead, svc.handleListABACPolicies)
		gov.POST("/abac-policies", adminWrite, svc.handleCreateABACPolicy)
		gov.GET("/abac-policies/:id", programRead, svc.handleGetABACPolicy)
		gov.PUT("/abac-policies/:id", adminWrite, svc.handleUpdateABACPolicy)
		gov.DELETE("/abac-policies/:id", adminWrite, svc.handleDeleteABACPolicy)
		gov.POST("/abac-policies/evaluate", svc.handleEvaluateABACPolicies)
	}
}

// HTTP Handlers

func (s *Service) handleListReviews(c *gin.Context) {
	status := c.Query("status")

	offset := 0
	if o := c.Query("offset"); o != "" {
		if parsed, err := strconv.Atoi(o); err == nil {
			offset = parsed
		}
	}

	limit := 20
	if l := c.Query("limit"); l != "" {
		if parsed, err := strconv.Atoi(l); err == nil {
			limit = parsed
		}
	}

	reviewer, ok := reviewReaderScope(c)
	if !ok {
		return
	}
	reviews, total, err := s.ListAccessReviewsFor(c.Request.Context(), offset, limit, status, reviewer)
	if err != nil {
		s.logger.Error("failed to list access reviews", zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}
	c.Header("X-Total-Count", strconv.Itoa(total))
	c.JSON(200, reviews)
}

func (s *Service) handleCreateReview(c *gin.Context) {
	var review AccessReview
	if err := c.ShouldBindJSON(&review); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	if err := s.CreateAccessReview(c.Request.Context(), &review); err != nil {
		s.logger.Error("failed to create access review", zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}
	c.JSON(201, review)
}

func (s *Service) handleGetReview(c *gin.Context) {
	reviewer, ok := reviewReaderScope(c)
	if !ok {
		return
	}
	review, err := s.GetAccessReview(c.Request.Context(), c.Param("id"))
	if err != nil || (reviewer != "" && review.ReviewerID != reviewer && !s.reviewsAnItem(c.Request.Context(), review.ID, reviewer)) {
		c.JSON(404, gin.H{"error": "review not found"})
		return
	}
	c.JSON(200, review)
}

// reviewReaderScope says which access reviews the caller reads. An
// administrator (admin or super_admin) or an auditor reads every review of the
// organization, and gets "". Anyone else reads the reviews they are the
// reviewer of and no other, and gets their own id. A review's items name who holds what across
// the organization, so a review is not read by everyone signed in: that was
// the case without OPA, and with OPA on these routes are open to every
// signed-in caller so that a reviewer who is not an auditor reaches their own
// review. Writes 401 and answers false for a caller with no id.
func reviewReaderScope(c *gin.Context) (string, bool) {
	for _, role := range []auth.Role{auth.RoleSuperAdmin, auth.RoleAdmin, auth.RoleAuditor} {
		if ok, _ := auth.HasRoleInContext(c, role); ok {
			return "", true
		}
	}
	userID, _ := c.Get("user_id")
	callerID, _ := userID.(string)
	if callerID == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "user not authenticated"})
		return "", false
	}
	return callerID, true
}

func (s *Service) handleUpdateReview(c *gin.Context) {
	var review AccessReview
	if err := c.ShouldBindJSON(&review); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}

	if err := s.UpdateAccessReview(c.Request.Context(), c.Param("id"), &review); err != nil {
		if err == ErrReviewCompleted {
			c.JSON(400, gin.H{"error": err.Error()})
			return
		}
		s.logger.Error("failed to update access review", zap.String("id", c.Param("id")), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}
	c.JSON(200, review)
}

func (s *Service) handleUpdateReviewStatus(c *gin.Context) {
	var req struct {
		Status ReviewStatus `json:"status"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}

	if err := s.UpdateReviewStatus(c.Request.Context(), c.Param("id"), req.Status); err != nil {
		if err == ErrInvalidStatusTransition {
			c.JSON(400, gin.H{"error": err.Error()})
			return
		}
		var refused decisionRefusal
		if errors.As(err, &refused) {
			c.JSON(http.StatusConflict, gin.H{"error": refused.Error()})
			return
		}
		s.logger.Error("failed to update review status", zap.String("id", c.Param("id")), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	// Return updated review
	review, _ := s.GetAccessReview(c.Request.Context(), c.Param("id"))
	c.JSON(200, review)
}

func (s *Service) handleListReviewItems(c *gin.Context) {
	offset := 0
	if o := c.Query("offset"); o != "" {
		if parsed, err := strconv.Atoi(o); err == nil {
			offset = parsed
		}
	}

	limit := 50
	if l := c.Query("limit"); l != "" {
		if parsed, err := strconv.Atoi(l); err == nil {
			limit = parsed
		}
	}

	decisionFilter := c.Query("decision")

	reviewer, ok := reviewReaderScope(c)
	if !ok {
		return
	}
	itemReviewer := ""
	if reviewer != "" {
		review, err := s.GetAccessReview(c.Request.Context(), c.Param("id"))
		if err == nil && review.ReviewerID != reviewer && s.reviewsAnItem(c.Request.Context(), review.ID, reviewer) {
			// An item reviewer reads their own items and nobody else's.
			itemReviewer = reviewer
		} else if err != nil || review.ReviewerID != reviewer {
			c.JSON(404, gin.H{"error": "review not found"})
			return
		}
	}

	items, total, err := s.listReviewItemsFor(c.Request.Context(), c.Param("id"), offset, limit, decisionFilter, itemReviewer)
	if err != nil {
		s.logger.Error("failed to list review items", zap.String("review_id", c.Param("id")), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	c.Header("X-Total-Count", strconv.Itoa(total))
	c.JSON(200, items)
}

// authorizeReviewDecision enforces that the caller may decide items in the
// given access review. Access reviews are a SOX/ISO detective control: only the
// ASSIGNED reviewer (access_reviews.reviewer_id) or an administrator may record
// or override a decision. The governance route group is authenticated but not
// admin-gated, so without this check any authenticated org user could approve or
// revoke any review item (self-approve their own access, or silently rubber-stamp
// someone else's certification). Returns true if authorized; otherwise it writes
// the HTTP error and returns false.
func (s *Service) authorizeReviewDecision(c *gin.Context, reviewID string, itemIDs ...string) bool {
	if isAdmin, _ := auth.HasRoleInContext(c, auth.RoleAdmin); isAdmin {
		return true
	}
	userID, _ := c.Get("user_id")
	callerID, _ := userID.(string)
	if callerID == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "user not authenticated"})
		return false
	}

	org, err := orgctx.From(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return false
	}

	var reviewerID, reviewType string
	err = s.db.Pool.QueryRow(c.Request.Context(),
		`SELECT COALESCE(reviewer_id::text, ''), type FROM access_reviews WHERE id = $1 AND org_id = $2`,
		reviewID, org.ID).Scan(&reviewerID, &reviewType)
	if err != nil {
		// Not found (or scoped out) — do not leak which; treat as forbidden.
		c.JSON(http.StatusForbidden, gin.H{"error": "not authorized to decide this review"})
		return false
	}
	external, err := s.refuseExternalReviewer(c.Request.Context(), org.ID, reviewType, callerID)
	if err != nil {
		s.logger.Error("could not check the reviewer's account", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "internal server error"})
		return false
	}
	if external {
		c.JSON(http.StatusForbidden, gin.H{"error": "an external user cannot decide a vendor access review", "code": "external_approver"})
		return false
	}
	if reviewerID == "" || reviewerID != callerID {
		mine, err := s.decidesEveryItem(c.Request.Context(), org.ID, reviewID, callerID, itemIDs)
		if err != nil {
			s.logger.Error("could not check the item reviewer", zap.Error(err))
		}
		if mine {
			return true
		}
		c.JSON(http.StatusForbidden, gin.H{"error": "only the assigned reviewer or an administrator may decide this review"})
		return false
	}
	return true
}

func (s *Service) handleBatchDecision(c *gin.Context) {
	var req struct {
		ItemIDs  []string       `json:"item_ids"`
		Decision ReviewDecision `json:"decision"`
		Comments string         `json:"comments"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}

	if !s.authorizeReviewDecision(c, c.Param("id"), req.ItemIDs...) {
		return
	}

	userID, exists := c.Get("user_id")
	decidedBy := ""
	if exists {
		if str, ok := userID.(string); ok {
			decidedBy = str
		}
	}

	refusedItems, err := s.BatchSubmitDecisions(c.Request.Context(), c.Param("id"), req.ItemIDs, req.Decision, req.Comments, decidedBy)
	if err != nil {
		var refused decisionRefusal
		if errors.As(err, &refused) {
			c.JSON(http.StatusConflict, gin.H{"error": refused.Error()})
			return
		}
		s.logger.Error("failed to batch submit decisions", zap.String("review_id", c.Param("id")), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	out := gin.H{"status": "submitted", "count": len(req.ItemIDs) - len(refusedItems)}
	if len(refusedItems) > 0 {
		out["refused"], out["refused_reason"] = refusedItems, errSelfReview.Error()
	}
	c.JSON(200, out)
}

func (s *Service) handleSubmitDecision(c *gin.Context) {
	var req struct {
		Decision ReviewDecision `json:"decision"`
		Comments string         `json:"comments"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}

	userID, exists := c.Get("user_id")
	if !exists {
		c.JSON(401, gin.H{"error": "user not authenticated"})
		return
	}
	userIDStr, ok := userID.(string)
	if !ok {
		c.JSON(500, gin.H{"error": "invalid user ID format"})
		return
	}
	if !s.authorizeReviewDecision(c, c.Param("id"), c.Param("itemId")) {
		return
	}
	if err := s.SubmitReviewDecision(c.Request.Context(), c.Param("id"), c.Param("itemId"), req.Decision, req.Comments, userIDStr); err != nil {
		var refused decisionRefusal
		if errors.As(err, &refused) {
			status := http.StatusConflict
			if refused == errSelfReview {
				status = http.StatusForbidden
			}
			c.JSON(status, gin.H{"error": refused.Error()})
			return
		}
		s.logger.Error("failed to submit review decision", zap.String("item_id", c.Param("itemId")), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}
	c.JSON(200, gin.H{"status": "submitted"})
}

func (s *Service) handleListPolicies(c *gin.Context) {
	offset := 0
	if o := c.Query("offset"); o != "" {
		if parsed, err := strconv.Atoi(o); err == nil {
			offset = parsed
		}
	}

	limit := 20
	if l := c.Query("limit"); l != "" {
		if parsed, err := strconv.Atoi(l); err == nil {
			limit = parsed
		}
	}

	policies, total, err := s.ListPolicies(c.Request.Context(), offset, limit)
	if err != nil {
		s.logger.Error("failed to list policies", zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}
	c.Header("X-Total-Count", strconv.Itoa(total))
	c.JSON(200, policies)
}

func (s *Service) handleCreatePolicy(c *gin.Context) {
	var policy Policy
	if err := c.ShouldBindJSON(&policy); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	if err := s.CreatePolicy(c.Request.Context(), &policy); err != nil {
		s.logger.Error("failed to create policy", zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}
	c.JSON(201, policy)
}

func (s *Service) handleGetPolicy(c *gin.Context) {
	policy, err := s.GetPolicy(c.Request.Context(), c.Param("id"))
	if err != nil {
		c.JSON(404, gin.H{"error": "policy not found"})
		return
	}
	c.JSON(200, policy)
}

func (s *Service) handleUpdatePolicy(c *gin.Context) {
	var policy Policy
	if err := c.ShouldBindJSON(&policy); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	if err := s.UpdatePolicy(c.Request.Context(), c.Param("id"), &policy); err != nil {
		s.logger.Error("failed to update policy", zap.String("id", c.Param("id")), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}
	c.JSON(200, policy)
}

func (s *Service) handleDeletePolicy(c *gin.Context) {
	if err := s.DeletePolicy(c.Request.Context(), c.Param("id")); err != nil {
		s.logger.Error("failed to delete policy", zap.String("id", c.Param("id")), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}
	c.JSON(204, nil)
}

func (s *Service) handleEvaluatePolicy(c *gin.Context) {
	var req map[string]interface{}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}

	allowed, err := s.EvaluatePolicy(c.Request.Context(), c.Param("id"), req)
	if err != nil {
		s.logger.Error("failed to evaluate policy", zap.String("id", c.Param("id")), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}

	// For conditional access policies, check if step-up MFA should be suggested
	response := gin.H{"allowed": allowed}
	if !allowed {
		policy, pErr := s.GetPolicy(c.Request.Context(), c.Param("id"))
		if pErr == nil && policy.Type == PolicyTypeConditionalAccess {
			for _, rule := range policy.Rules {
				if rule.Effect == "step_up_mfa" {
					response["step_up_required"] = true
					break
				}
			}
		}
	}
	c.JSON(200, response)
}

// --- Certification Campaigns ---

// ScheduledCampaign represents a scheduled certification campaign
type ScheduledCampaign struct {
	ID               string     `json:"id"`
	Name             string     `json:"name"`
	Description      string     `json:"description"`
	Type             string     `json:"type"`
	Schedule         string     `json:"schedule"`
	ReviewerStrategy string     `json:"reviewer_strategy"`
	ReviewerID       *string    `json:"reviewer_id,omitempty"`
	ReviewerRole     *string    `json:"reviewer_role,omitempty"`
	AutoRevoke       bool       `json:"auto_revoke"`
	GracePeriodDays  int        `json:"grace_period_days"`
	DurationDays     int        `json:"duration_days"`
	Status           string     `json:"status"`
	LastRunAt        *time.Time `json:"last_run_at,omitempty"`
	NextRunAt        *time.Time `json:"next_run_at,omitempty"`
	CreatedBy        *string    `json:"created_by,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
	UpdatedAt        time.Time  `json:"updated_at"`
}

// CampaignRun represents a single execution of a campaign
type CampaignRun struct {
	ID               string     `json:"id"`
	CampaignID       string     `json:"campaign_id"`
	ReviewID         *string    `json:"review_id,omitempty"`
	Status           string     `json:"status"`
	StartedAt        time.Time  `json:"started_at"`
	Deadline         time.Time  `json:"deadline"`
	CompletedAt      *time.Time `json:"completed_at,omitempty"`
	TotalItems       int        `json:"total_items"`
	ReviewedItems    int        `json:"reviewed_items"`
	AutoRevokedItems int        `json:"auto_revoked_items"`
	// ReviewerReplaced is set when the campaign's named reviewer could not
	// review this run and an administrator got it instead.
	ReviewerReplaced bool      `json:"reviewer_replaced"`
	CreatedAt        time.Time `json:"created_at"`
}

// computeNextRunAt calculates the next run time based on the campaign schedule
func computeNextRunAt(schedule string, from time.Time) *time.Time {
	var next time.Time
	switch schedule {
	case "quarterly":
		next = from.AddDate(0, 0, 90)
	case "semi_annual":
		next = from.AddDate(0, 0, 180)
	case "annual":
		next = from.AddDate(0, 0, 365)
	default:
		// "once" or unknown schedule -> no next run
		return nil
	}
	return &next
}

// CreateCampaign inserts a new certification campaign
func (s *Service) CreateCampaign(ctx context.Context, campaign *ScheduledCampaign) error {
	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}

	s.logger.Info("Creating certification campaign", zap.String("name", campaign.Name))

	if campaign.ID == "" {
		campaign.ID = uuid.New().String()
	}
	now := time.Now()
	campaign.CreatedAt = now
	campaign.UpdatedAt = now
	if campaign.Status == "" {
		campaign.Status = "active"
	}
	campaign.ReviewerStrategy = reviewerStrategy(campaign.ReviewerStrategy)
	campaign.DurationDays = campaignDays(campaign.DurationDays)
	if err := s.normalizeVendorCampaign(ctx, org.ID, campaign); err != nil {
		return err
	}
	campaign.NextRunAt = computeNextRunAt(campaign.Schedule, now)

	_, err = s.db.Pool.Exec(ctx, `
		INSERT INTO certification_campaigns (id, name, description, type, schedule, reviewer_strategy,
			reviewer_id, reviewer_role, auto_revoke, grace_period_days, duration_days,
			status, next_run_at, created_by, created_at, updated_at, org_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
	`, campaign.ID, campaign.Name, campaign.Description, campaign.Type, campaign.Schedule,
		campaign.ReviewerStrategy, campaign.ReviewerID, campaign.ReviewerRole,
		campaign.AutoRevoke, campaign.GracePeriodDays, campaign.DurationDays,
		campaign.Status, campaign.NextRunAt, campaign.CreatedBy, campaign.CreatedAt, campaign.UpdatedAt, org.ID)

	return err
}

// ListCampaigns retrieves campaigns with pagination and optional status filter
func (s *Service) ListCampaigns(ctx context.Context, offset, limit int, status string) ([]ScheduledCampaign, int, error) {
	var total int
	countQuery := "SELECT COUNT(*) FROM certification_campaigns"
	countArgs := []interface{}{}

	if status != "" {
		countQuery += " WHERE status = $1"
		countArgs = append(countArgs, status)
	}

	err := s.db.Pool.QueryRow(ctx, countQuery, countArgs...).Scan(&total)
	if err != nil {
		return nil, 0, err
	}

	baseQuery := `
		SELECT id, name, description, type, schedule, reviewer_strategy,
		       reviewer_id, reviewer_role, auto_revoke, grace_period_days, duration_days,
		       status, last_run_at, next_run_at, created_by, created_at, updated_at
		FROM certification_campaigns
	`

	args := []interface{}{}
	paramIdx := 1

	if status != "" {
		baseQuery += " WHERE status = $" + strconv.Itoa(paramIdx)
		args = append(args, status)
		paramIdx++
	}

	baseQuery += " ORDER BY created_at DESC OFFSET $" + strconv.Itoa(paramIdx) + " LIMIT $" + strconv.Itoa(paramIdx+1)
	args = append(args, offset, limit)

	rows, err := s.db.Pool.Query(ctx, baseQuery, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var campaigns []ScheduledCampaign
	for rows.Next() {
		var c ScheduledCampaign
		if err := rows.Scan(
			&c.ID, &c.Name, &c.Description, &c.Type, &c.Schedule, &c.ReviewerStrategy,
			&c.ReviewerID, &c.ReviewerRole, &c.AutoRevoke, &c.GracePeriodDays, &c.DurationDays,
			&c.Status, &c.LastRunAt, &c.NextRunAt, &c.CreatedBy, &c.CreatedAt, &c.UpdatedAt,
		); err != nil {
			return nil, 0, err
		}
		campaigns = append(campaigns, c)
	}

	return campaigns, total, nil
}

// GetCampaign retrieves a single certification campaign by ID
func (s *Service) GetCampaign(ctx context.Context, id string) (*ScheduledCampaign, error) {
	org, orgErr := orgctx.From(ctx)
	if orgErr != nil {
		return nil, orgErr
	}
	var c ScheduledCampaign
	err := s.db.Pool.QueryRow(ctx, `
		SELECT id, name, description, type, schedule, reviewer_strategy,
		       reviewer_id, reviewer_role, auto_revoke, grace_period_days, duration_days,
		       status, last_run_at, next_run_at, created_by, created_at, updated_at
		FROM certification_campaigns WHERE id = $1 AND org_id = $2
	`, id, org.ID).Scan(
		&c.ID, &c.Name, &c.Description, &c.Type, &c.Schedule, &c.ReviewerStrategy,
		&c.ReviewerID, &c.ReviewerRole, &c.AutoRevoke, &c.GracePeriodDays, &c.DurationDays,
		&c.Status, &c.LastRunAt, &c.NextRunAt, &c.CreatedBy, &c.CreatedAt, &c.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// UpdateCampaign updates an existing certification campaign
func (s *Service) UpdateCampaign(ctx context.Context, campaign *ScheduledCampaign) error {
	org, orgErr := orgctx.From(ctx)
	if orgErr != nil {
		return orgErr
	}
	s.logger.Info("Updating certification campaign", zap.String("id", campaign.ID))

	now := time.Now()
	campaign.UpdatedAt = now
	campaign.ReviewerStrategy = reviewerStrategy(campaign.ReviewerStrategy)
	campaign.DurationDays = campaignDays(campaign.DurationDays)
	if err := s.normalizeVendorCampaign(ctx, org.ID, campaign); err != nil {
		return err
	}
	campaign.NextRunAt = computeNextRunAt(campaign.Schedule, now)

	_, err := s.db.Pool.Exec(ctx, `
		UPDATE certification_campaigns
		SET name = $2, description = $3, type = $4, schedule = $5, reviewer_strategy = $6,
		    reviewer_id = $7, reviewer_role = $8, auto_revoke = $9, grace_period_days = $10,
		    duration_days = $11, status = $12, next_run_at = $13, updated_at = $14
		WHERE id = $1 AND org_id = $15
	`, campaign.ID, campaign.Name, campaign.Description, campaign.Type, campaign.Schedule,
		campaign.ReviewerStrategy, campaign.ReviewerID, campaign.ReviewerRole,
		campaign.AutoRevoke, campaign.GracePeriodDays, campaign.DurationDays,
		campaign.Status, campaign.NextRunAt, campaign.UpdatedAt, org.ID)

	return err
}

// DeleteCampaign deletes a certification campaign and its runs
func (s *Service) DeleteCampaign(ctx context.Context, id string) error {
	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}
	s.logger.Info("Deleting certification campaign", zap.String("id", id))

	// Both deletes name the tenant. A delete that matches nothing is silent, so
	// without it the caller is told the campaign is gone either way.
	_, err = s.db.Pool.Exec(ctx,
		"DELETE FROM campaign_runs WHERE campaign_id = $1 AND org_id = $2", id, org.ID)
	if err != nil {
		return fmt.Errorf("failed to delete campaign runs: %w", err)
	}

	_, err = s.db.Pool.Exec(ctx,
		"DELETE FROM certification_campaigns WHERE id = $1 AND org_id = $2", id, org.ID)
	return err
}

// RunCampaign triggers a single run of a certification campaign
func (s *Service) RunCampaign(ctx context.Context, campaignID string) (*CampaignRun, error) {
	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, err
	}

	s.logger.Info("Running certification campaign", zap.String("campaign_id", campaignID))

	campaign, err := s.GetCampaign(ctx, campaignID)
	if err != nil {
		return nil, fmt.Errorf("campaign not found: %w", err)
	}

	now := time.Now()

	// A vendor access review names a reviewer only for specific_user; without
	// one each item goes to its sponsor. Every other review has a reviewer.
	// A named reviewer who can no longer review is replaced by an administrator.
	reviewerID, replaced := "", false
	named := campaign.ReviewerStrategy == reviewerStrategySpecificUser && campaign.ReviewerID != nil
	if ReviewType(campaign.Type) != ReviewTypeVendorAccess || named {
		if reviewerID, err = s.campaignReviewer(ctx, org.ID, campaign); err != nil {
			return nil, err
		}
		replaced = named && !strings.EqualFold(reviewerID, *campaign.ReviewerID)
	}

	// Create an access review for this campaign run
	reviewName := fmt.Sprintf("%s - %s", campaign.Name, now.Format("2006-01-02 15:04"))
	reviewType := ReviewType(campaign.Type)
	deadline := now.AddDate(0, 0, campaignDays(campaign.DurationDays))

	review := &AccessReview{
		Name:        reviewName,
		Description: fmt.Sprintf("Auto-generated review from campaign: %s", campaign.Name),
		Type:        reviewType,
		ReviewerID:  reviewerID,
		StartDate:   now,
		EndDate:     deadline,
	}

	if err := s.CreateAccessReview(ctx, review); err != nil {
		return nil, fmt.Errorf("failed to create access review: %w", err)
	}

	// Start the review to populate items
	if _, _, err := s.updateReviewStatus(ctx, review.ID, ReviewStatusInProgress); err != nil {
		if review.Type == ReviewTypeVendorAccess {
			return nil, fmt.Errorf("start the vendor access review: %w", err)
		}
		s.logger.Warn("Failed to start review for campaign run",
			zap.String("review_id", review.ID), zap.Error(err))
	}
	// An item left without a reviewer of its own is the administrator's.
	if err := s.assignItemReviewers(ctx, org.ID, review.ID, campaign.ReviewerStrategy); err != nil {
		s.logger.Warn("campaign run: assigning the item reviewers failed", zap.Error(err))
	}
	// Again, since that rewrote each item's reviewer, and before anyone is told.
	if _, err := reassignOwnItems(ctx, s.db.Pool, org.ID, review.ID); err != nil {
		s.logger.Warn("campaign run: reassigning the reviewer's own items failed", zap.Error(err))
	}

	// Count total items generated.
	//
	// This is written into campaign_runs.total_items and is what the campaign
	// page reports as the size of the review. A discarded error recorded a
	// campaign of zero items -- a certification with nothing to certify,
	// according to its own record.
	var totalItems int
	if err := s.db.Pool.QueryRow(ctx,
		"SELECT COUNT(*) FROM review_items WHERE review_id = $1 AND org_id = $2",
		review.ID, org.ID).Scan(&totalItems); err != nil {
		return nil, fmt.Errorf("count review items for campaign run: %w", err)
	}

	// Create campaign run
	run := &CampaignRun{
		ID:         uuid.New().String(),
		CampaignID: campaignID,
		ReviewID:   &review.ID,
		Status:     "in_progress",
		StartedAt:  now,
		Deadline:   deadline,
		TotalItems: totalItems,
		CreatedAt:  now,

		ReviewerReplaced: replaced,
	}

	if err := s.recordCampaignRun(ctx, org.ID, run); err != nil {
		return nil, fmt.Errorf("failed to create campaign run: %w", err)
	}

	// Update campaign last_run_at and next_run_at
	nextRunAt := computeNextRunAt(campaign.Schedule, now)
	_, err = s.db.Pool.Exec(ctx, `
		UPDATE certification_campaigns
		SET last_run_at = $2, next_run_at = $3, updated_at = $4
		WHERE id = $1 AND org_id = $5
	`, campaignID, now, nextRunAt, now, org.ID)
	if err != nil {
		s.logger.Error("Failed to update campaign run timestamps", zap.Error(err))
	}
	// Without a named reviewer it is a vendor access review, whose sponsors were
	// told as it started.
	if reviewerID != "" {
		s.notifyCampaignReviewers(ctx, org.ID, review.ID, review.Name, reviewerID, replaced)
	}

	return run, nil
}

// recordCampaignRun writes a run. reviewer_replaced is written only when set,
// with the run or not at all.
func (s *Service) recordCampaignRun(ctx context.Context, orgID string, run *CampaignRun) error {
	tx, err := s.db.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `
		INSERT INTO campaign_runs (id, campaign_id, review_id, status, started_at, deadline,
			total_items, reviewed_items, auto_revoked_items, created_at, org_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
	`, run.ID, run.CampaignID, run.ReviewID, run.Status, run.StartedAt,
		run.Deadline, run.TotalItems, run.ReviewedItems, run.AutoRevokedItems, run.CreatedAt, orgID); err != nil {
		return err
	}
	if run.ReviewerReplaced {
		if _, err := tx.Exec(ctx, `UPDATE campaign_runs SET reviewer_replaced = true WHERE id = $1 AND org_id = $2`,
			run.ID, orgID); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// GetCampaignRuns retrieves all runs for a specific campaign
func (s *Service) GetCampaignRuns(ctx context.Context, campaignID string) ([]CampaignRun, error) {
	org, orgErr := orgctx.From(ctx)
	if orgErr != nil {
		return nil, orgErr
	}
	rows, err := s.db.Pool.Query(ctx, `
		SELECT id, campaign_id, review_id, status, started_at, deadline,
		       completed_at, total_items, reviewed_items, auto_revoked_items, created_at, reviewer_replaced
		FROM campaign_runs
		WHERE campaign_id = $1 AND org_id = $2
		ORDER BY created_at DESC
	`, campaignID, org.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var runs []CampaignRun
	for rows.Next() {
		var r CampaignRun
		if err := rows.Scan(
			&r.ID, &r.CampaignID, &r.ReviewID, &r.Status, &r.StartedAt, &r.Deadline,
			&r.CompletedAt, &r.TotalItems, &r.ReviewedItems, &r.AutoRevokedItems, &r.CreatedAt, &r.ReviewerReplaced,
		); err != nil {
			return nil, err
		}
		runs = append(runs, r)
	}

	return runs, nil
}

// --- Campaign HTTP Handlers ---

func (s *Service) handleListCampaigns(c *gin.Context) {
	status := c.Query("status")

	offset := 0
	if o := c.Query("offset"); o != "" {
		if parsed, err := strconv.Atoi(o); err == nil {
			offset = parsed
		}
	}

	limit := 20
	if l := c.Query("limit"); l != "" {
		if parsed, err := strconv.Atoi(l); err == nil {
			limit = parsed
		}
	}

	campaigns, total, err := s.ListCampaigns(c.Request.Context(), offset, limit, status)
	if err != nil {
		s.logger.Error("failed to list campaigns", zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}
	c.Header("X-Total-Count", strconv.Itoa(total))
	c.JSON(200, campaigns)
}

func (s *Service) handleCreateCampaign(c *gin.Context) {
	var campaign ScheduledCampaign
	if err := c.ShouldBindJSON(&campaign); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}

	// Set created_by from auth context if available
	if userID, exists := c.Get("user_id"); exists {
		if uid, ok := userID.(string); ok {
			campaign.CreatedBy = &uid
		}
	}

	if err := s.CreateCampaign(c.Request.Context(), &campaign); err != nil {
		var refused campaignRefusal
		if errors.As(err, &refused) {
			c.JSON(400, gin.H{"error": refused.Error()})
			return
		}
		s.logger.Error("failed to create campaign", zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}
	c.JSON(201, campaign)
}

func (s *Service) handleGetCampaign(c *gin.Context) {
	campaign, err := s.GetCampaign(c.Request.Context(), c.Param("id"))
	if err != nil {
		c.JSON(404, gin.H{"error": "campaign not found"})
		return
	}
	c.JSON(200, campaign)
}

func (s *Service) handleUpdateCampaign(c *gin.Context) {
	var campaign ScheduledCampaign
	if err := c.ShouldBindJSON(&campaign); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	campaign.ID = c.Param("id")

	if err := s.UpdateCampaign(c.Request.Context(), &campaign); err != nil {
		var refused campaignRefusal
		if errors.As(err, &refused) {
			c.JSON(400, gin.H{"error": refused.Error()})
			return
		}
		s.logger.Error("failed to update campaign", zap.String("id", campaign.ID), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}
	c.JSON(200, campaign)
}

func (s *Service) handleDeleteCampaign(c *gin.Context) {
	if err := s.DeleteCampaign(c.Request.Context(), c.Param("id")); err != nil {
		s.logger.Error("failed to delete campaign", zap.String("id", c.Param("id")), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}
	c.JSON(204, nil)
}

func (s *Service) handleRunCampaign(c *gin.Context) {
	run, err := s.RunCampaign(c.Request.Context(), c.Param("id"))
	if err != nil {
		s.logger.Error("failed to run campaign", zap.String("id", c.Param("id")), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}
	c.JSON(201, run)
}

func (s *Service) handleGetCampaignRuns(c *gin.Context) {
	runs, err := s.GetCampaignRuns(c.Request.Context(), c.Param("id"))
	if err != nil {
		s.logger.Error("failed to get campaign runs", zap.String("id", c.Param("id")), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}
	c.JSON(200, runs)
}

// --- Campaign Scheduler ---

// StartCampaignScheduler runs a background loop that checks for campaigns due to run
// and for campaign runs that have exceeded their deadline.
func (s *Service) StartCampaignScheduler(ctx context.Context) {
	ctx = orgctx.WithBypassRLS(ctx)
	// Leader-gated: trigger due campaigns + deadline checks once per interval
	// cluster-wide (avoids launching each campaign N times across replicas).
	var rdb *redis.Client
	if s.redis != nil {
		rdb = s.redis.Client
	}
	leader.RunPeriodic(ctx, rdb, s.logger, "governance:campaign-scheduler", 1*time.Hour, func(ctx context.Context) {
		s.checkCampaignSchedules(ctx)
		s.checkCampaignDeadlines(ctx)
		s.checkVendorReviewDeadlines(ctx)
		s.checkAttestationCampaigns(ctx)
	})
	<-ctx.Done()
}

// checkCampaignSchedules finds active campaigns whose next_run_at has passed and triggers them.
func (s *Service) checkCampaignSchedules(ctx context.Context) {
	rows, err := s.db.Pool.Query(ctx, `
		SELECT id, org_id FROM certification_campaigns
		WHERE status = 'active' AND next_run_at IS NOT NULL AND next_run_at <= NOW()
	`)
	if err != nil {
		s.logger.Error("Failed to query due campaigns", zap.Error(err))
		return
	}
	defer rows.Close()

	type dueCampaign struct {
		id    string
		orgID string
	}
	var due []dueCampaign
	for rows.Next() {
		var c dueCampaign
		if err := rows.Scan(&c.id, &c.orgID); err != nil {
			s.logger.Error("Failed to scan campaign ID", zap.Error(err))
			continue
		}
		due = append(due, c)
	}

	// certification_campaigns/campaign_runs are org-scoped (v69). The SELECT above
	// runs under WithBypassRLS (set in StartCampaignScheduler) so it sees due
	// campaigns across all orgs; each campaign is then run under its own org so the
	// access reviews and campaign_run rows it generates land in the right tenant and
	// satisfy the FORCE-RLS WITH CHECK belt.
	for _, c := range due {
		s.logger.Info("Scheduler triggering campaign run", zap.String("campaign_id", c.id))
		runCtx := orgctx.With(ctx, orgctx.Org{ID: c.orgID})
		if _, err := s.RunCampaign(runCtx, c.id); err != nil {
			s.logger.Error("Scheduler failed to run campaign",
				zap.String("campaign_id", c.id), zap.Error(err))
		}
	}
}

// --- ABAC (Attribute-Based Access Control) Policies ---

// ABACPolicy represents an attribute-based access control policy
type ABACPolicy struct {
	ID           string          `json:"id"`
	Name         string          `json:"name"`
	Description  string          `json:"description"`
	ResourceType string          `json:"resource_type"`
	ResourceID   *string         `json:"resource_id,omitempty"`
	Conditions   []ABACCondition `json:"conditions"`
	Effect       string          `json:"effect"`
	Priority     int             `json:"priority"`
	Enabled      bool            `json:"enabled"`
	CreatedAt    time.Time       `json:"created_at"`
	UpdatedAt    time.Time       `json:"updated_at"`
}

// ABACCondition represents a single condition within an ABAC policy
type ABACCondition struct {
	Attribute string      `json:"attribute"`
	Operator  string      `json:"operator"`
	Value     interface{} `json:"value"`
}

// ABACEvaluationRequest represents a request to evaluate ABAC policies
type ABACEvaluationRequest struct {
	UserAttributes map[string]interface{} `json:"user_attributes"`
	ResourceType   string                 `json:"resource_type"`
	ResourceID     string                 `json:"resource_id"`
}

// ABACEvaluationResult represents the result of an ABAC policy evaluation
type ABACEvaluationResult struct {
	Allowed  bool   `json:"allowed"`
	Reason   string `json:"reason,omitempty"`
	PolicyID string `json:"policy_id,omitempty"`
	// Matched reports whether any policy applied; Mode is the configured
	// ABAC_ENFORCE state. Both are surfaced so the page cannot imply that a
	// policy which matched nothing, or which is evaluated in "off" mode,
	// affects any real decision.
	Matched bool   `json:"matched"`
	Mode    string `json:"mode"`
}

// CreateABACPolicy creates a new ABAC policy
func (s *Service) CreateABACPolicy(ctx context.Context, policy *ABACPolicy) error {
	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}

	s.logger.Info("Creating ABAC policy", zap.String("name", policy.Name))

	if policy.ID == "" {
		policy.ID = uuid.New().String()
	}
	now := time.Now()
	policy.CreatedAt = now
	policy.UpdatedAt = now

	conditionsJSON, err := json.Marshal(policy.Conditions)
	if err != nil {
		return fmt.Errorf("failed to marshal conditions: %w", err)
	}

	_, err = s.db.Pool.Exec(ctx, `
		INSERT INTO abac_policies (id, name, description, resource_type, resource_id, conditions, effect, priority, enabled, created_at, updated_at, org_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
	`, policy.ID, policy.Name, policy.Description, policy.ResourceType, policy.ResourceID,
		conditionsJSON, policy.Effect, policy.Priority, policy.Enabled, policy.CreatedAt, policy.UpdatedAt, org.ID)
	if err != nil {
		return fmt.Errorf("failed to insert ABAC policy: %w", err)
	}

	return nil
}

// ListABACPolicies retrieves ABAC policies with optional resource type filter
func (s *Service) ListABACPolicies(ctx context.Context, resourceType string, offset, limit int) ([]ABACPolicy, int, error) {
	var total int
	var countQuery string
	var countArgs []interface{}

	if resourceType != "" {
		countQuery = "SELECT COUNT(*) FROM abac_policies WHERE resource_type = $1"
		countArgs = append(countArgs, resourceType)
	} else {
		countQuery = "SELECT COUNT(*) FROM abac_policies"
	}

	err := s.db.Pool.QueryRow(ctx, countQuery, countArgs...).Scan(&total)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to count ABAC policies: %w", err)
	}

	var query string
	var queryArgs []interface{}

	if resourceType != "" {
		query = `
			SELECT id, name, description, resource_type, resource_id, conditions, effect, priority, enabled, created_at, updated_at
			FROM abac_policies
			WHERE resource_type = $1
			ORDER BY priority DESC, created_at DESC
			OFFSET $2 LIMIT $3
		`
		queryArgs = []interface{}{resourceType, offset, limit}
	} else {
		query = `
			SELECT id, name, description, resource_type, resource_id, conditions, effect, priority, enabled, created_at, updated_at
			FROM abac_policies
			ORDER BY priority DESC, created_at DESC
			OFFSET $1 LIMIT $2
		`
		queryArgs = []interface{}{offset, limit}
	}

	rows, err := s.db.Pool.Query(ctx, query, queryArgs...)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to query ABAC policies: %w", err)
	}
	defer rows.Close()

	var policies []ABACPolicy
	for rows.Next() {
		var p ABACPolicy
		var conditionsJSON []byte
		if err := rows.Scan(
			&p.ID, &p.Name, &p.Description, &p.ResourceType, &p.ResourceID,
			&conditionsJSON, &p.Effect, &p.Priority, &p.Enabled, &p.CreatedAt, &p.UpdatedAt,
		); err != nil {
			return nil, 0, fmt.Errorf("failed to scan ABAC policy: %w", err)
		}
		if len(conditionsJSON) > 0 {
			if err := json.Unmarshal(conditionsJSON, &p.Conditions); err != nil {
				s.logger.Warn("Failed to parse ABAC conditions", zap.String("policy_id", p.ID), zap.Error(err))
			}
		}
		policies = append(policies, p)
	}

	return policies, total, nil
}

// GetABACPolicy retrieves a single ABAC policy by ID
func (s *Service) GetABACPolicy(ctx context.Context, id string) (*ABACPolicy, error) {
	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, err
	}
	var p ABACPolicy
	var conditionsJSON []byte
	err = s.db.Pool.QueryRow(ctx, `
		SELECT id, name, description, resource_type, resource_id, conditions, effect, priority, enabled, created_at, updated_at
		FROM abac_policies WHERE id = $1 AND org_id = $2
	`, id, org.ID).Scan(
		&p.ID, &p.Name, &p.Description, &p.ResourceType, &p.ResourceID,
		&conditionsJSON, &p.Effect, &p.Priority, &p.Enabled, &p.CreatedAt, &p.UpdatedAt,
	)
	if err != nil {
		if err == pgx.ErrNoRows {
			return nil, fmt.Errorf("ABAC policy not found")
		}
		return nil, fmt.Errorf("failed to get ABAC policy: %w", err)
	}
	if len(conditionsJSON) > 0 {
		if err := json.Unmarshal(conditionsJSON, &p.Conditions); err != nil {
			s.logger.Warn("Failed to parse ABAC conditions", zap.String("policy_id", p.ID), zap.Error(err))
		}
	}
	return &p, nil
}

// UpdateABACPolicy updates an existing ABAC policy
func (s *Service) UpdateABACPolicy(ctx context.Context, policy *ABACPolicy) error {
	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}
	s.logger.Info("Updating ABAC policy", zap.String("policy_id", policy.ID))

	now := time.Now()
	policy.UpdatedAt = now

	conditionsJSON, err := json.Marshal(policy.Conditions)
	if err != nil {
		return fmt.Errorf("failed to marshal conditions: %w", err)
	}

	result, err := s.db.Pool.Exec(ctx, `
		UPDATE abac_policies
		SET name = $2, description = $3, resource_type = $4, resource_id = $5,
			conditions = $6, effect = $7, priority = $8, enabled = $9, updated_at = $10
		WHERE id = $1 AND org_id = $11
	`, policy.ID, policy.Name, policy.Description, policy.ResourceType, policy.ResourceID,
		conditionsJSON, policy.Effect, policy.Priority, policy.Enabled, now, org.ID)
	if err != nil {
		return fmt.Errorf("failed to update ABAC policy: %w", err)
	}
	if result.RowsAffected() == 0 {
		return fmt.Errorf("ABAC policy not found")
	}

	return nil
}

// DeleteABACPolicy deletes an ABAC policy by ID
func (s *Service) DeleteABACPolicy(ctx context.Context, id string) error {
	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}
	s.logger.Info("Deleting ABAC policy", zap.String("policy_id", id))

	result, err := s.db.Pool.Exec(ctx, "DELETE FROM abac_policies WHERE id = $1 AND org_id = $2", id, org.ID)
	if err != nil {
		return fmt.Errorf("failed to delete ABAC policy: %w", err)
	}
	if result.RowsAffected() == 0 {
		return fmt.Errorf("ABAC policy not found")
	}
	return nil
}

// EvaluateABACPolicies is the ABAC Policies page's "Test" button, and it now
// runs the SAME evaluator the enforcement points do (internal/abac). That was
// the whole defect: this function used to BE the evaluator and had no other
// caller, so the page confirmed a decision nothing in the product would ever
// make. Keeping it as a wrapper rather than a second implementation is what
// stops the page and the enforcement points drifting apart again.
func (s *Service) EvaluateABACPolicies(ctx context.Context, req ABACEvaluationRequest) ABACEvaluationResult {
	orgID := ""
	if org, err := orgctx.From(ctx); err == nil {
		orgID = org.ID
	}
	s.logger.Info("Evaluating ABAC policies",
		zap.String("resource_type", req.ResourceType),
		zap.String("resource_id", req.ResourceID))

	res := abac.Evaluate(ctx, s.db, orgID, abac.EvaluationRequest{
		UserAttributes: req.UserAttributes,
		ResourceType:   req.ResourceType,
		ResourceID:     req.ResourceID,
	})
	return ABACEvaluationResult{
		Allowed:  res.Allowed,
		Reason:   res.Reason,
		PolicyID: res.PolicyID,
		Matched:  res.Matched,
		Mode:     string(abac.ParseMode(s.abacMode())),
	}
}

// abacMode reports the configured ABAC_ENFORCE value, so the page can tell an
// admin whether the policy they are testing decides anything yet.
func (s *Service) abacMode() string {
	if s.config == nil {
		return string(abac.ModeOff)
	}
	return s.config.ABACEnforce
}

// --- ABAC HTTP Handlers ---

func (s *Service) handleCreateABACPolicy(c *gin.Context) {
	var policy ABACPolicy
	if err := c.ShouldBindJSON(&policy); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	if policy.Name == "" {
		c.JSON(400, gin.H{"error": "name is required"})
		return
	}
	if policy.ResourceType == "" {
		c.JSON(400, gin.H{"error": "resource_type is required"})
		return
	}
	if policy.Effect != "allow" && policy.Effect != "deny" {
		c.JSON(400, gin.H{"error": "effect must be 'allow' or 'deny'"})
		return
	}
	if err := s.CreateABACPolicy(c.Request.Context(), &policy); err != nil {
		s.logger.Error("failed to create ABAC policy", zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}
	c.JSON(201, policy)
}

func (s *Service) handleListABACPolicies(c *gin.Context) {
	resourceType := c.Query("resource_type")

	offset := 0
	if o := c.Query("offset"); o != "" {
		if parsed, err := strconv.Atoi(o); err == nil {
			offset = parsed
		}
	}

	limit := 20
	if l := c.Query("limit"); l != "" {
		if parsed, err := strconv.Atoi(l); err == nil {
			limit = parsed
		}
	}

	policies, total, err := s.ListABACPolicies(c.Request.Context(), resourceType, offset, limit)
	if err != nil {
		s.logger.Error("failed to list ABAC policies", zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}
	c.Header("X-Total-Count", strconv.Itoa(total))
	c.JSON(200, policies)
}

func (s *Service) handleGetABACPolicy(c *gin.Context) {
	policy, err := s.GetABACPolicy(c.Request.Context(), c.Param("id"))
	if err != nil {
		c.JSON(404, gin.H{"error": "ABAC policy not found"})
		return
	}
	c.JSON(200, policy)
}

func (s *Service) handleUpdateABACPolicy(c *gin.Context) {
	var policy ABACPolicy
	if err := c.ShouldBindJSON(&policy); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	policy.ID = c.Param("id")
	if err := s.UpdateABACPolicy(c.Request.Context(), &policy); err != nil {
		if strings.Contains(err.Error(), "not found") {
			c.JSON(404, gin.H{"error": "ABAC policy not found"})
			return
		}
		s.logger.Error("failed to update ABAC policy", zap.String("id", policy.ID), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}
	c.JSON(200, policy)
}

func (s *Service) handleDeleteABACPolicy(c *gin.Context) {
	if err := s.DeleteABACPolicy(c.Request.Context(), c.Param("id")); err != nil {
		if strings.Contains(err.Error(), "not found") {
			c.JSON(404, gin.H{"error": "ABAC policy not found"})
			return
		}
		s.logger.Error("failed to delete ABAC policy", zap.String("id", c.Param("id")), zap.Error(err))
		c.JSON(500, gin.H{"error": "internal server error"})
		return
	}
	c.JSON(204, nil)
}

func (s *Service) handleEvaluateABACPolicies(c *gin.Context) {
	var req ABACEvaluationRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	if req.ResourceType == "" {
		c.JSON(400, gin.H{"error": "resource_type is required"})
		return
	}
	result := s.EvaluateABACPolicies(c.Request.Context(), req)
	c.JSON(200, result)
}
