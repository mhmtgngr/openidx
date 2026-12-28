// Package oauth — OAuth client data-access layer.
//
// OAuthClientStore is the first aggregate extracted from the oauth service with
// the Repository pattern (the same shape proven in the identity service — see
// docs/architecture/design-patterns-review.md). It shows the pattern generalizes
// across services: SQL isolated in one type, tenant-scoped, primary-vs-replica
// chosen per query.
//
// Pool choice:
//   - GetByClientID reads the PRIMARY. Client lookup gates every token grant and
//     validates the client secret; a just-rotated secret or a just-disabled
//     client must be seen immediately (read-after-write), so we do not risk
//     replica lag on this security-critical path.
//   - List reads the replica (admin/dashboard, lag-tolerant).
//   - Create/Update/Delete are writes → primary.
package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/openidx/openidx/internal/common/database"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/revocation"
)

// ErrOAuthClientNotFound is the sentinel for an OAuth client miss within the tenant.
var ErrOAuthClientNotFound = errors.New("oauth client not found")

// OAuthClientStore is the data-access port for OAuth clients.
type OAuthClientStore interface {
	// GetByClientID returns the full client (incl. secret) by client_id in the
	// tenant, or ErrOAuthClientNotFound. Reads the PRIMARY (security-critical).
	GetByClientID(ctx context.Context, clientID string) (*OAuthClient, error)

	// List returns a page of clients (summary fields) plus the total count.
	// Reads the replica (lag-tolerant).
	List(ctx context.Context, offset, limit int) ([]OAuthClient, int, error)

	// Create inserts a client (primary).
	Create(ctx context.Context, client *OAuthClient) error

	// Update mutates a client by client_id (primary). Returns ErrOAuthClientNotFound
	// when no row matches.
	Update(ctx context.Context, clientID string, client *OAuthClient) error

	// Delete removes a client by client_id (primary). Idempotent.
	Delete(ctx context.Context, clientID string) error
}

// PostgresOAuthClientStore is the pgx implementation of OAuthClientStore.
type PostgresOAuthClientStore struct {
	db           *database.PostgresDB
	queryTimeout time.Duration
}

// NewPostgresOAuthClientStore constructs the pgx-backed client repository. The
// timeout bounds each query (mirrors the service's withDBTimeout).
func NewPostgresOAuthClientStore(db *database.PostgresDB) *PostgresOAuthClientStore {
	return &PostgresOAuthClientStore{db: db, queryTimeout: 5 * time.Second}
}

func (r *PostgresOAuthClientStore) withTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, r.queryTimeout)
}

// GetByClientID implements OAuthClientStore. Reads the PRIMARY on purpose.
func (r *PostgresOAuthClientStore) GetByClientID(ctx context.Context, clientID string) (*OAuthClient, error) {
	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, err
	}
	dbCtx, cancel := r.withTimeout(ctx)
	defer cancel()

	var client OAuthClient
	var clientSecret, description, logoURI, policyURI, tosURI, backChannelLogoutURI *string
	var redirectURIsJSON, grantTypesJSON, responseTypesJSON, scopesJSON []byte
	// NULL means the client registered nothing, which is not the same as an
	// empty list: postLogoutRedirectAllowed reads the difference (v199).
	var postLogoutRedirectURIsJSON []byte
	// NULL means uncapped, which is every browser client. Only the native
	// clients — the ones whose refresh token sits at rest on a device someone
	// can pick up — carry a family cap (v187).
	var refreshTokenMaxLifetime *int

	var apiAccess bool
	// NULL means the client may exchange tokens for itself only (v209).
	var tokenExchangeAudiencesJSON []byte
	err = r.db.Pool.QueryRow(dbCtx, `
		SELECT id, client_id, client_secret, name, description, type,
		       redirect_uris, grant_types, response_types, scopes,
		       logo_uri, policy_uri, tos_uri, pkce_required,
		       allow_refresh_token, access_token_lifetime, refresh_token_lifetime,
		       refresh_token_max_lifetime, back_channel_logout_uri,
		       post_logout_redirect_uris, api_access, token_exchange_audiences,
		       created_at, updated_at
		FROM oauth_clients WHERE client_id = $1 AND org_id = $2
	`, clientID, org.ID).Scan(
		&client.ID, &client.ClientID, &clientSecret, &client.Name, &description,
		&client.Type, &redirectURIsJSON, &grantTypesJSON, &responseTypesJSON, &scopesJSON,
		&logoURI, &policyURI, &tosURI, &client.PKCERequired,
		&client.AllowRefreshToken, &client.AccessTokenLifetime, &client.RefreshTokenLifetime,
		&refreshTokenMaxLifetime, &backChannelLogoutURI,
		&postLogoutRedirectURIsJSON, &apiAccess, &tokenExchangeAudiencesJSON,
		&client.CreatedAt, &client.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrOAuthClientNotFound
		}
		return nil, fmt.Errorf("get oauth client: %w", err)
	}

	if clientSecret != nil {
		client.ClientSecret = *clientSecret
	}
	if description != nil {
		client.Description = *description
	}
	if logoURI != nil {
		client.LogoURI = *logoURI
	}
	if policyURI != nil {
		client.PolicyURI = *policyURI
	}
	if tosURI != nil {
		client.TOSUri = *tosURI
	}
	if refreshTokenMaxLifetime != nil {
		client.RefreshTokenMaxLifetime = *refreshTokenMaxLifetime
	}
	if backChannelLogoutURI != nil {
		client.BackChannelLogoutURI = *backChannelLogoutURI
	}
	client.APIAccess = &apiAccess
	json.Unmarshal(redirectURIsJSON, &client.RedirectURIs)
	json.Unmarshal(grantTypesJSON, &client.GrantTypes)
	json.Unmarshal(responseTypesJSON, &client.ResponseTypes)
	json.Unmarshal(scopesJSON, &client.Scopes)
	// A NULL column leaves the slice nil, which is what the logout path reads
	// as "this client registered nothing" and falls back on (v199).
	json.Unmarshal(postLogoutRedirectURIsJSON, &client.PostLogoutRedirectURIs)
	if tokenExchangeAudiencesJSON != nil {
		var audiences []string
		if err := json.Unmarshal(tokenExchangeAudiencesJSON, &audiences); err != nil {
			return nil, fmt.Errorf("get oauth client: token_exchange_audiences: %w", err)
		}
		client.TokenExchangeAudiences = &audiences
	}

	return &client, nil
}

// List implements OAuthClientStore. Reads the replica.
func (r *PostgresOAuthClientStore) List(ctx context.Context, offset, limit int) ([]OAuthClient, int, error) {
	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, 0, err
	}
	dbCtx, cancel := r.withTimeout(ctx)
	defer cancel()

	var total int
	if err := r.db.Reader().QueryRow(dbCtx,
		"SELECT COUNT(*) FROM oauth_clients WHERE org_id = $1", org.ID).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count oauth clients: %w", err)
	}

	rows, err := r.db.Reader().Query(dbCtx, `
		SELECT id, client_id, name, description, type, api_access, created_at, updated_at
		FROM oauth_clients
		WHERE org_id = $3
		ORDER BY created_at DESC
		OFFSET $1 LIMIT $2
	`, offset, limit, org.ID)
	if err != nil {
		return nil, 0, fmt.Errorf("list oauth clients: %w", err)
	}
	defer rows.Close()

	var clients []OAuthClient
	for rows.Next() {
		var c OAuthClient
		var desc *string
		var apiAccess bool
		if err := rows.Scan(&c.ID, &c.ClientID, &c.Name, &desc, &c.Type, &apiAccess, &c.CreatedAt, &c.UpdatedAt); err != nil {
			return nil, 0, fmt.Errorf("scan oauth client: %w", err)
		}
		if desc != nil {
			c.Description = *desc
		}
		c.APIAccess = &apiAccess
		clients = append(clients, c)
	}
	return clients, total, rows.Err()
}

// ErrAccessTokenLifetimeTooLong refuses a client that would mint an access
// token nothing could revoke for its whole life.
//
// The per-user revocation marker -- what /oauth/logout-all, an access review, a
// leaver's deprovisioning and the kill switch all write -- lives for
// revocation.MarkerTTL. A token minted for longer than that outlives the record
// that revokes it, and IsAccessTokenRevoked reads a missing marker as "not
// revoked" because it cannot tell never-revoked from expired. The token starts
// working again.
//
// Refused at registration rather than clamped, so whoever configures it is told
// the number and the reason. Minting clamps as well, for the rows that already
// carry a longer value: see OAuthClient.EffectiveAccessTokenLifetime.
var ErrAccessTokenLifetimeTooLong = fmt.Errorf(
	"access_token_lifetime may not exceed %d seconds (%s): the per-user revocation marker lives that long, "+
		"and a token that outlives its marker is accepted again once the marker expires",
	maxAccessTokenLifetimeSeconds, revocation.MarkerTTL)

func validateAccessTokenLifetime(client *OAuthClient) error {
	if client.AccessTokenLifetime > maxAccessTokenLifetimeSeconds {
		return ErrAccessTokenLifetimeTooLong
	}
	return nil
}

// Create implements OAuthClientStore. WRITE — primary.
func (r *PostgresOAuthClientStore) Create(ctx context.Context, client *OAuthClient) error {
	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}
	if err := validateAccessTokenLifetime(client); err != nil {
		return err
	}
	if err := validateBackChannelLogoutURI(client.BackChannelLogoutURI); err != nil {
		return err
	}
	if err := validatePostLogoutRedirectURIs(client.PostLogoutRedirectURIs); err != nil {
		return err
	}
	if err := validateTokenExchangeAudiences(client.TokenExchangeAudiences); err != nil {
		return err
	}
	now := time.Now()
	client.CreatedAt = now
	client.UpdatedAt = now
	if client.AccessTokenLifetime == 0 {
		client.AccessTokenLifetime = defaultAccessTokenLifetimeSeconds
	}
	if client.RefreshTokenLifetime == 0 {
		client.RefreshTokenLifetime = 86400
	}

	redirectURIsJSON, _ := json.Marshal(client.RedirectURIs)
	grantTypesJSON, _ := json.Marshal(client.GrantTypes)
	responseTypesJSON, _ := json.Marshal(client.ResponseTypes)
	scopesJSON, _ := json.Marshal(client.Scopes)
	postLogoutRedirectURIsJSON := marshalPostLogoutRedirectURIs(client.PostLogoutRedirectURIs)

	dbCtx, cancel := r.withTimeout(ctx)
	defer cancel()

	// A client registered without saying may not call OpenIDX's own APIs:
	// that is the column default (v205), and the right answer for a
	// third-party application, which is what most registrations are.
	apiAccess := client.MayCallAPI()
	client.APIAccess = &apiAccess
	_, err = r.db.Pool.Exec(dbCtx, `
		INSERT INTO oauth_clients (
			id, client_id, client_secret, name, description, type,
			redirect_uris, grant_types, response_types, scopes,
			logo_uri, policy_uri, tos_uri, pkce_required,
			allow_refresh_token, access_token_lifetime, refresh_token_lifetime,
			created_at, updated_at, org_id, back_channel_logout_uri,
			post_logout_redirect_uris, api_access, token_exchange_audiences
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, NULLIF($21, ''), $22, $23, $24)
	`, client.ID, client.ClientID, storedClientSecret(client.ClientSecret), client.Name, client.Description,
		client.Type, redirectURIsJSON, grantTypesJSON, responseTypesJSON, scopesJSON,
		client.LogoURI, client.PolicyURI, client.TOSUri, client.PKCERequired,
		client.AllowRefreshToken, client.AccessTokenLifetime, client.RefreshTokenLifetime,
		client.CreatedAt, client.UpdatedAt, org.ID, strings.TrimSpace(client.BackChannelLogoutURI),
		postLogoutRedirectURIsJSON, apiAccess, marshalTokenExchangeAudiences(client.TokenExchangeAudiences))
	if err != nil {
		return fmt.Errorf("create oauth client: %w", err)
	}
	return nil
}

// Update implements OAuthClientStore. WRITE — primary.
func (r *PostgresOAuthClientStore) Update(ctx context.Context, clientID string, client *OAuthClient) error {
	if err := validateAccessTokenLifetime(client); err != nil {
		return err
	}
	if err := validateBackChannelLogoutURI(client.BackChannelLogoutURI); err != nil {
		return err
	}
	if err := validatePostLogoutRedirectURIs(client.PostLogoutRedirectURIs); err != nil {
		return err
	}
	if err := validateTokenExchangeAudiences(client.TokenExchangeAudiences); err != nil {
		return err
	}
	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}
	now := time.Now()
	client.UpdatedAt = now

	redirectURIsJSON, _ := json.Marshal(client.RedirectURIs)
	grantTypesJSON, _ := json.Marshal(client.GrantTypes)
	responseTypesJSON, _ := json.Marshal(client.ResponseTypes)
	scopesJSON, _ := json.Marshal(client.Scopes)
	postLogoutRedirectURIsJSON := marshalPostLogoutRedirectURIs(client.PostLogoutRedirectURIs)

	dbCtx, cancel := r.withTimeout(ctx)
	defer cancel()

	// refresh_token_max_lifetime is deliberately NOT in this SET list. The
	// console's client editor does not offer the field, so it would arrive as
	// the struct's zero value on every save — and zero means uncapped, which
	// would quietly remove the family cap from a native client the first time
	// anyone renamed it. The cap is set by migration; changing it is a
	// deliberate SQL change, not a side effect of editing a description.
	//
	// api_access and token_exchange_audiences are written only when the
	// caller sent them, for the same reason: a nil APIAccess or
	// TokenExchangeAudiences leaves the column as it is. Dynamic registration's
	// update never sends either.
	result, err := r.db.Pool.Exec(dbCtx, `
		UPDATE oauth_clients
		SET name = $2, description = $3, redirect_uris = $4, grant_types = $5,
		    response_types = $6, scopes = $7, pkce_required = $8,
		    allow_refresh_token = $9, access_token_lifetime = $10,
		    refresh_token_lifetime = $11, updated_at = $12,
		    back_channel_logout_uri = NULLIF($14, ''),
		    post_logout_redirect_uris = $15,
		    api_access = COALESCE($16, api_access),
		    token_exchange_audiences = COALESCE($17, token_exchange_audiences)
		WHERE client_id = $1 AND org_id = $13
	`, clientID, client.Name, client.Description, redirectURIsJSON, grantTypesJSON,
		responseTypesJSON, scopesJSON, client.PKCERequired, client.AllowRefreshToken,
		client.AccessTokenLifetime, client.RefreshTokenLifetime, now, org.ID,
		strings.TrimSpace(client.BackChannelLogoutURI), postLogoutRedirectURIsJSON, client.APIAccess,
		marshalTokenExchangeAudiences(client.TokenExchangeAudiences))
	if err != nil {
		return fmt.Errorf("update oauth client: %w", err)
	}
	if result.RowsAffected() == 0 {
		return ErrOAuthClientNotFound
	}
	return nil
}

// Delete implements OAuthClientStore. WRITE — primary. Idempotent.
func (r *PostgresOAuthClientStore) Delete(ctx context.Context, clientID string) error {
	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}
	dbCtx, cancel := r.withTimeout(ctx)
	defer cancel()
	if _, err := r.db.Pool.Exec(dbCtx,
		`DELETE FROM oauth_clients WHERE client_id = $1 AND org_id = $2`, clientID, org.ID); err != nil {
		return fmt.Errorf("delete oauth client: %w", err)
	}
	return nil
}

// Ensure the concrete type satisfies the interface at compile time.
var _ OAuthClientStore = (*PostgresOAuthClientStore)(nil)
