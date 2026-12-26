// Package apikeys provides API key and service account management for OpenIDX
package apikeys

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/database"
	"github.com/openidx/openidx/internal/common/orgctx"
)

// ServiceAccount represents a non-human identity used for programmatic access
type ServiceAccount struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	OwnerID     *string   `json:"owner_id,omitempty"`
	Status      string    `json:"status"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// APIKey represents an API key record (the plaintext key is never stored)
type APIKey struct {
	ID               string     `json:"id"`
	Name             string     `json:"name"`
	KeyPrefix        string     `json:"key_prefix"`
	UserID           *string    `json:"user_id,omitempty"`
	ServiceAccountID *string    `json:"service_account_id,omitempty"`
	Scopes           []string   `json:"scopes"`
	ExpiresAt        *time.Time `json:"expires_at,omitempty"`
	LastUsedAt       *time.Time `json:"last_used_at,omitempty"`
	Status           string     `json:"status"`
	CreatedAt        time.Time  `json:"created_at"`
}

// APIKeyInfo contains the validated identity behind an API key
type APIKeyInfo struct {
	KeyID            string   `json:"key_id"`
	UserID           string   `json:"user_id"`
	ServiceAccountID string   `json:"service_account_id"`
	Scopes           []string `json:"scopes"`
	Status           string   `json:"status"`
	// OrgID is the organization the key belongs to. The auth layer
	// sets the request's tenant from it — an API key is the tenancy
	// signal for programmatic callers, the analog of the JWT org_id
	// claim. Validation looks the key up by its globally-unique hash
	// (there is no tenant context yet at that point), so OrgID is
	// reported out, not filtered on.
	OrgID string `json:"org_id"`
}

// Service manages API keys and service accounts
type Service struct {
	db     *database.PostgresDB
	redis  *database.RedisClient
	logger *zap.Logger
}

// NewService creates a new API keys service
func NewService(db *database.PostgresDB, redis *database.RedisClient, logger *zap.Logger) *Service {
	return &Service{
		db:     db,
		redis:  redis,
		logger: logger,
	}
}

// ---------------------------------------------------------------------------
// Service Accounts
// ---------------------------------------------------------------------------

// CreateServiceAccount creates a new service account in the caller's org
func (s *Service) CreateServiceAccount(ctx context.Context, name, description, ownerID string) (*ServiceAccount, error) {
	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, err
	}

	id := uuid.New().String()
	now := time.Now().UTC()

	var ownerParam interface{} = ownerID
	if ownerID == "" {
		ownerParam = nil
	}

	_, err = s.db.Pool.Exec(ctx,
		`INSERT INTO service_accounts (id, name, description, owner_id, status, created_at, updated_at, org_id)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		id, name, description, ownerParam, "active", now, now, org.ID,
	)
	if err != nil {
		s.logger.Error("failed to create service account", zap.Error(err))
		return nil, fmt.Errorf("failed to create service account: %w", err)
	}

	var ownerPtr *string
	if ownerID != "" {
		ownerPtr = &ownerID
	}

	return &ServiceAccount{
		ID:          id,
		Name:        name,
		Description: description,
		OwnerID:     ownerPtr,
		Status:      "active",
		CreatedAt:   now,
		UpdatedAt:   now,
	}, nil
}

// ListServiceAccounts returns a paginated list of the caller's org's service accounts
func (s *Service) ListServiceAccounts(ctx context.Context, limit, offset int) ([]ServiceAccount, int, error) {
	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, 0, err
	}

	var total int
	err = s.db.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM service_accounts WHERE org_id = $1`, org.ID).Scan(&total)
	if err != nil {
		s.logger.Error("failed to count service accounts", zap.Error(err))
		return nil, 0, fmt.Errorf("failed to count service accounts: %w", err)
	}

	rows, err := s.db.Pool.Query(ctx,
		`SELECT id, name, description, owner_id, status, created_at, updated_at
		 FROM service_accounts
		 WHERE org_id = $1
		 ORDER BY created_at DESC
		 LIMIT $2 OFFSET $3`,
		org.ID, limit, offset,
	)
	if err != nil {
		s.logger.Error("failed to list service accounts", zap.Error(err))
		return nil, 0, fmt.Errorf("failed to list service accounts: %w", err)
	}
	defer rows.Close()

	accounts, err := scanServiceAccounts(rows)
	if err != nil {
		return nil, 0, err
	}

	return accounts, total, nil
}

// GetServiceAccount retrieves a service account by ID within the caller's org.
// A row in another org reads as not-found (404, not 403) to avoid leaking
// the existence of other tenants' service accounts.
func (s *Service) GetServiceAccount(ctx context.Context, id string) (*ServiceAccount, error) {
	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, err
	}

	var sa ServiceAccount
	err = s.db.Pool.QueryRow(ctx,
		`SELECT id, name, description, owner_id, status, created_at, updated_at
		 FROM service_accounts WHERE id = $1 AND org_id = $2`,
		id, org.ID,
	).Scan(&sa.ID, &sa.Name, &sa.Description, &sa.OwnerID, &sa.Status, &sa.CreatedAt, &sa.UpdatedAt)
	if err != nil {
		if err == pgx.ErrNoRows {
			return nil, fmt.Errorf("service account not found")
		}
		s.logger.Error("failed to get service account", zap.Error(err))
		return nil, fmt.Errorf("failed to get service account: %w", err)
	}

	return &sa, nil
}

// DeleteServiceAccount removes a service account and its associated API keys,
// scoped to the caller's org. A service account in another org reads as
// not-found rather than being deleted.
func (s *Service) DeleteServiceAccount(ctx context.Context, id string) error {
	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}

	// Fetch key hashes before deletion so we can clear the Redis cache
	rows, err := s.db.Pool.Query(ctx,
		`SELECT key_hash FROM api_keys WHERE service_account_id = $1 AND org_id = $2`,
		id, org.ID,
	)
	if err != nil {
		s.logger.Error("failed to query api keys for service account", zap.Error(err))
		return fmt.Errorf("failed to delete service account: %w", err)
	}

	var hashes []string
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			rows.Close()
			return fmt.Errorf("failed to scan key hash: %w", err)
		}
		hashes = append(hashes, h)
	}
	rows.Close()

	// Delete the service account; api_keys rows should cascade
	tag, err := s.db.Pool.Exec(ctx,
		`DELETE FROM service_accounts WHERE id = $1 AND org_id = $2`, id, org.ID,
	)
	if err != nil {
		s.logger.Error("failed to delete service account", zap.Error(err))
		return fmt.Errorf("failed to delete service account: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("service account not found")
	}

	// Clear Redis cache for all associated keys
	for _, h := range hashes {
		s.redis.Client.Del(ctx, "apikey:"+h)
	}

	return nil
}

// ---------------------------------------------------------------------------
// API Keys
// ---------------------------------------------------------------------------

// CreateAPIKey generates a new API key, stores its hash, and returns the
// plaintext key exactly once.
func (s *Service) CreateAPIKey(ctx context.Context, name string, userID, serviceAccountID *string, scopes []string, expiresAt *time.Time) (string, *APIKey, error) {
	org, err := orgctx.From(ctx)
	if err != nil {
		return "", nil, err
	}
	return s.insertAPIKey(ctx, s.db.Pool, org.ID, name, userID, serviceAccountID, scopes, expiresAt)
}

// execer is the pool, or a transaction on it.
type execer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

func (s *Service) insertAPIKey(ctx context.Context, db execer, orgID, name string, userID, serviceAccountID *string, scopes []string, expiresAt *time.Time) (string, *APIKey, error) {
	// Generate 32 random bytes and encode as hex (64 hex chars)
	randBytes := make([]byte, 32)
	if _, err := rand.Read(randBytes); err != nil {
		return "", nil, fmt.Errorf("failed to generate random key: %w", err)
	}

	plaintext := "oidx_" + hex.EncodeToString(randBytes)
	keyPrefix := plaintext[:12] // "oidx_" + first 7 hex chars

	hash := sha256.Sum256([]byte(plaintext))
	keyHash := hex.EncodeToString(hash[:])

	id := uuid.New().String()
	now := time.Now().UTC()

	_, err := db.Exec(ctx,
		`INSERT INTO api_keys (id, name, key_prefix, key_hash, user_id, service_account_id, scopes, expires_at, status, created_at, org_id)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
		id, name, keyPrefix, keyHash, userID, serviceAccountID, scopes, expiresAt, "active", now, orgID,
	)
	if err != nil {
		s.logger.Error("failed to create api key", zap.Error(err))
		return "", nil, fmt.Errorf("failed to create api key: %w", err)
	}

	apiKey := &APIKey{
		ID:               id,
		Name:             name,
		KeyPrefix:        keyPrefix,
		UserID:           userID,
		ServiceAccountID: serviceAccountID,
		Scopes:           scopes,
		ExpiresAt:        expiresAt,
		Status:           "active",
		CreatedAt:        now,
	}

	return plaintext, apiKey, nil
}

// ValidateAPIKey checks a raw API key string against stored hashes and returns
// the associated identity information. Results are cached in Redis for 1 hour.
func (s *Service) ValidateAPIKey(ctx context.Context, rawKey string) (*APIKeyInfo, error) {
	hash := sha256.Sum256([]byte(rawKey))
	keyHash := hex.EncodeToString(hash[:])
	cacheKey := "apikey:" + keyHash

	// Check Redis cache first
	cached, err := s.redis.Client.Get(ctx, cacheKey).Result()
	if err == nil && cached != "" {
		var info APIKeyInfo
		if jsonErr := json.Unmarshal([]byte(cached), &info); jsonErr == nil {
			// Fire-and-forget: update last_used_at
			go s.updateLastUsed(keyHash)
			return &info, nil
		}
	}

	// Cache miss -- query the database
	var (
		keyID            string
		userID           *string
		serviceAccountID *string
		scopes           []string
		status           string
		expiresAt        *time.Time
		orgID            string
	)

	// The key is the identity: looked up by its globally-unique hash
	// before any tenant is resolved, so org_id is read out of the row
	// (returned to the caller) rather than filtered on.
	// Bypass RLS: this runs before any tenant is resolved (the key hash IS the
	// identity), so under the openidx_app role the fail-closed policy would
	// otherwise return zero rows for every key. org_id is read out of the row.
	err = s.db.Pool.QueryRow(orgctx.WithBypassRLS(ctx),
		//orgscope:ignore auth path — keyed by globally-unique key_hash before tenant resolution
		`SELECT id, user_id, service_account_id, scopes, status, expires_at, org_id
		 FROM api_keys WHERE key_hash = $1`,
		keyHash,
	).Scan(&keyID, &userID, &serviceAccountID, &scopes, &status, &expiresAt, &orgID)
	if err != nil {
		if err == pgx.ErrNoRows {
			return nil, fmt.Errorf("invalid api key")
		}
		s.logger.Error("failed to validate api key", zap.Error(err))
		return nil, fmt.Errorf("failed to validate api key: %w", err)
	}

	if status != "active" {
		return nil, fmt.Errorf("api key is %s", status)
	}

	if expiresAt != nil && expiresAt.Before(time.Now().UTC()) {
		return nil, fmt.Errorf("api key has expired")
	}

	info := &APIKeyInfo{
		KeyID:  keyID,
		Status: status,
		Scopes: scopes,
		OrgID:  orgID,
	}
	if userID != nil {
		info.UserID = *userID
	}
	if serviceAccountID != nil {
		info.ServiceAccountID = *serviceAccountID
	}

	// Cache the result for an hour, but never past the key's own expiry: a
	// cached answer is not checked against it again.
	ttl := time.Hour
	if expiresAt != nil {
		ttl = min(ttl, time.Until(*expiresAt))
	}
	if data, jsonErr := json.Marshal(info); jsonErr == nil && ttl > 0 {
		s.redis.Client.Set(ctx, cacheKey, string(data), ttl)
	}

	// Fire-and-forget: update last_used_at
	go s.updateLastUsed(keyHash)

	return info, nil
}

// ListAPIKeys returns all API keys for a given owner (user or service account)
// within the caller's org.
func (s *Service) ListAPIKeys(ctx context.Context, ownerID string, ownerType string) ([]APIKey, error) {
	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, err
	}

	var query string
	switch strings.ToLower(ownerType) {
	case "user":
		query = `SELECT id, name, key_prefix, user_id, service_account_id, scopes, expires_at, last_used_at, status, created_at
				 FROM api_keys WHERE user_id = $1 AND org_id = $2 ORDER BY created_at DESC`
	case "service_account":
		query = `SELECT id, name, key_prefix, user_id, service_account_id, scopes, expires_at, last_used_at, status, created_at
				 FROM api_keys WHERE service_account_id = $1 AND org_id = $2 ORDER BY created_at DESC`
	default:
		return nil, fmt.Errorf("invalid owner type: %s (expected 'user' or 'service_account')", ownerType)
	}

	rows, err := s.db.Pool.Query(ctx, query, ownerID, org.ID)
	if err != nil {
		s.logger.Error("failed to list api keys", zap.Error(err))
		return nil, fmt.Errorf("failed to list api keys: %w", err)
	}
	defer rows.Close()

	return scanAPIKeys(rows)
}

// RotateServiceAccountKey revokes every active key of a service account in the
// caller's org and creates one that replaces them, in one transaction. The new
// key has the scopes of the newest key it replaces.
func (s *Service) RotateServiceAccountKey(ctx context.Context, serviceAccountID string) (string, *APIKey, error) {
	org, err := orgctx.From(ctx)
	if err != nil {
		return "", nil, err
	}
	tx, err := s.db.Pool.Begin(ctx)
	if err != nil {
		return "", nil, fmt.Errorf("begin key rotation: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	rows, err := tx.Query(ctx,
		`UPDATE api_keys SET status = 'revoked'
		  WHERE service_account_id = $1 AND org_id = $2 AND status = 'active'
		  RETURNING key_hash, COALESCE(scopes, '{}'), created_at`, serviceAccountID, org.ID)
	if err != nil {
		return "", nil, fmt.Errorf("revoke the old keys: %w", err)
	}
	var (
		hashes []string
		scopes []string
		newest time.Time
	)
	for rows.Next() {
		var hash string
		var keyScopes []string
		var createdAt time.Time
		if err := rows.Scan(&hash, &keyScopes, &createdAt); err != nil {
			rows.Close()
			return "", nil, fmt.Errorf("revoke the old keys: %w", err)
		}
		hashes = append(hashes, hash)
		if len(hashes) == 1 || createdAt.After(newest) {
			newest, scopes = createdAt, keyScopes
		}
	}
	if err := rows.Err(); err != nil {
		return "", nil, fmt.Errorf("revoke the old keys: %w", err)
	}

	plaintext, key, err := s.insertAPIKey(ctx, tx, org.ID, "auto-rotated", nil, &serviceAccountID, scopes, nil)
	if err != nil {
		return "", nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return "", nil, fmt.Errorf("commit key rotation: %w", err)
	}
	for _, hash := range hashes {
		s.redis.Client.Del(ctx, "apikey:"+hash)
	}
	return plaintext, key, nil
}

// RevokeAPIKey marks a single API key in the caller's org as revoked and
// clears its cache. A key in another org reads as not-found.
func (s *Service) RevokeAPIKey(ctx context.Context, keyID string) error {
	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}

	var keyHash string
	err = s.db.Pool.QueryRow(ctx,
		`UPDATE api_keys SET status = 'revoked' WHERE id = $1 AND org_id = $2 RETURNING key_hash`,
		keyID, org.ID,
	).Scan(&keyHash)
	if err != nil {
		if err == pgx.ErrNoRows {
			return fmt.Errorf("api key not found")
		}
		s.logger.Error("failed to revoke api key", zap.Error(err))
		return fmt.Errorf("failed to revoke api key: %w", err)
	}

	s.redis.Client.Del(ctx, "apikey:"+keyHash)
	return nil
}

// RevokeAllUserKeys revokes every API key owned by a user and clears the
// corresponding Redis caches
func (s *Service) RevokeAllUserKeys(ctx context.Context, userID string) error {
	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}

	rows, err := s.db.Pool.Query(ctx,
		`UPDATE api_keys SET status = 'revoked' WHERE user_id = $1 AND status = 'active' AND org_id = $2 RETURNING key_hash`,
		userID, org.ID,
	)
	if err != nil {
		s.logger.Error("failed to revoke all user keys", zap.Error(err))
		return fmt.Errorf("failed to revoke all user keys: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var keyHash string
		if err := rows.Scan(&keyHash); err != nil {
			s.logger.Error("failed to scan key hash during revocation", zap.Error(err))
			continue
		}
		s.redis.Client.Del(ctx, "apikey:"+keyHash)
	}

	return rows.Err()
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

// updateLastUsed sets the last_used_at timestamp for a key identified by its
// hash. It uses a background context so the caller is not blocked.
func (s *Service) updateLastUsed(keyHash string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, err := s.db.Pool.Exec(orgctx.WithBypassRLS(ctx),
		//orgscope:ignore background fire-and-forget keyed by globally-unique key_hash; no tenant context
		`UPDATE api_keys SET last_used_at = $1 WHERE key_hash = $2`,
		time.Now().UTC(), keyHash,
	)
	if err != nil {
		s.logger.Warn("failed to update last_used_at", zap.Error(err))
	}
}

// scanServiceAccounts reads all rows into a slice of ServiceAccount
func scanServiceAccounts(rows pgx.Rows) ([]ServiceAccount, error) {
	var accounts []ServiceAccount
	for rows.Next() {
		var sa ServiceAccount
		if err := rows.Scan(&sa.ID, &sa.Name, &sa.Description, &sa.OwnerID, &sa.Status, &sa.CreatedAt, &sa.UpdatedAt); err != nil {
			return nil, fmt.Errorf("failed to scan service account: %w", err)
		}
		accounts = append(accounts, sa)
	}
	return accounts, rows.Err()
}

// scanAPIKeys reads all rows into a slice of APIKey
func scanAPIKeys(rows pgx.Rows) ([]APIKey, error) {
	var keys []APIKey
	for rows.Next() {
		var k APIKey
		if err := rows.Scan(
			&k.ID, &k.Name, &k.KeyPrefix,
			&k.UserID, &k.ServiceAccountID,
			&k.Scopes,
			&k.ExpiresAt, &k.LastUsedAt,
			&k.Status, &k.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("failed to scan api key: %w", err)
		}
		keys = append(keys, k)
	}
	return keys, rows.Err()
}
