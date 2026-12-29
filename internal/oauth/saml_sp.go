// Package oauth provides SAML Service Provider registration and management
package oauth

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/logsafe"
	"github.com/openidx/openidx/internal/common/orgctx"
)

// SAMLServiceProvider represents a registered Service Provider
type SAMLServiceProvider struct {
	ID                   string            `json:"id" db:"id"`
	Name                 string            `json:"name" db:"name"`
	Description          string            `json:"description" db:"description"`
	EntityID             string            `json:"entity_id" db:"entity_id"`
	ACSURL               string            `json:"acs_url" db:"acs_url"`
	SLOURL               string            `json:"slo_url,omitempty" db:"slo_url"`
	MetadataURL          string            `json:"metadata_url,omitempty" db:"metadata_url"`
	Certificate          string            `json:"certificate,omitempty" db:"certificate"`
	NameIDFormat         string            `json:"name_id_format" db:"name_id_format"`
	AttributeMappings    map[string]string `json:"attribute_mappings,omitempty" db:"attribute_mappings"`
	WantAssertionsSigned bool              `json:"want_assertions_signed" db:"want_assertions_signed"`
	EncryptionEnabled    bool              `json:"encryption_enabled" db:"encryption_enabled"`
	// EncryptionCertificate is the SP's encryption certificate (use="encryption"
	// in its metadata). Empty means assertions are encrypted to Certificate.
	EncryptionCertificate string `json:"encryption_certificate,omitempty" db:"encryption_certificate"`
	// RequireSignedAuthnRequests refuses an AuthnRequest from this SP unless it
	// carries a signature that verifies against Certificate.
	RequireSignedAuthnRequests bool       `json:"require_signed_authn_requests" db:"require_signed_authn_requests"`
	Enabled                    bool       `json:"enabled" db:"enabled"`
	CreatedAt                  time.Time  `json:"created_at" db:"created_at"`
	UpdatedAt                  time.Time  `json:"updated_at" db:"updated_at"`
	LastUsedAt                 *time.Time `json:"last_used_at,omitempty" db:"last_used_at"`
}

// CreateSAMLServiceProviderRequest is the request to create a new SP
type CreateSAMLServiceProviderRequest struct {
	Name                       string            `json:"name" binding:"required"`
	Description                string            `json:"description"`
	EntityID                   string            `json:"entity_id" binding:"required"`
	ACSURL                     string            `json:"acs_url" binding:"required"`
	SLOURL                     string            `json:"slo_url"`
	MetadataURL                string            `json:"metadata_url"`
	Certificate                string            `json:"certificate"`
	NameIDFormat               string            `json:"name_id_format"`
	AttributeMappings          map[string]string `json:"attribute_mappings"`
	WantAssertionsSigned       bool              `json:"want_assertions_signed"`
	EncryptionEnabled          bool              `json:"encryption_enabled"`
	EncryptionCertificate      string            `json:"encryption_certificate"`
	RequireSignedAuthnRequests bool              `json:"require_signed_authn_requests"`
	// Enabled is a POINTER on purpose. As a plain bool, a request that simply
	// omits the field decodes to Go's zero value (false) and is written to the
	// column verbatim, silently overriding its DEFAULT true -- so every SP
	// created by the admin console (whose form has no enable switch) was born
	// disabled. Measured on the live database: both existing rows have
	// enabled=f, including one created through the UI. nil now means "not
	// specified", and the default is enabled.
	Enabled     *bool  `json:"enabled"`
	MetadataXML string `json:"metadata_xml"` // For uploading metadata directly
}

// UpdateSAMLServiceProviderRequest is the request to update an SP
type UpdateSAMLServiceProviderRequest struct {
	Name                       *string           `json:"name"`
	Description                *string           `json:"description"`
	EntityID                   *string           `json:"entity_id"`
	ACSURL                     *string           `json:"acs_url"`
	SLOURL                     *string           `json:"slo_url"`
	MetadataURL                *string           `json:"metadata_url"`
	Certificate                *string           `json:"certificate"`
	NameIDFormat               *string           `json:"name_id_format"`
	AttributeMappings          map[string]string `json:"attribute_mappings"`
	WantAssertionsSigned       *bool             `json:"want_assertions_signed"`
	EncryptionEnabled          *bool             `json:"encryption_enabled"`
	EncryptionCertificate      *string           `json:"encryption_certificate"`
	RequireSignedAuthnRequests *bool             `json:"require_signed_authn_requests"`
	Enabled                    *bool             `json:"enabled"`
}

// boolPtr returns a pointer to b, for request fields where "unset" and
// "false" must stay distinguishable.
func boolPtr(b bool) *bool { return &b }

// resolveSPEnabled turns the tri-state request field into the value written to
// the column: nil means the caller did not specify, and a new SP is enabled.
// This lives in one place so the rule is testable rather than restated at each
// call site (a test that re-implements the rule proves only that the test
// agrees with itself).
func resolveSPEnabled(requested *bool) bool {
	if requested == nil {
		return true
	}
	return *requested
}

// SAMLServiceProviderListResponse is the paginated list response.
//
// The list is emitted under BOTH "service_providers" and "providers". The
// admin console reads "service_providers" and always has; this handler only
// ever sent "providers", so every registration succeeded and the list stayed
// empty ("No SAML service providers found") with no error anywhere -- the
// worst shape of bug, because the UI looks healthy and the data looks lost.
// Emitting both keeps any existing consumer of "providers" working, so this
// is additive rather than a rename that breaks the other half.
type SAMLServiceProviderListResponse struct {
	ServiceProviders []SAMLServiceProvider `json:"service_providers"`
	// Deprecated: kept so an existing client of this field keeps working.
	Providers []SAMLServiceProvider `json:"providers"`
	Total     int64                 `json:"total"`
	Page      int                   `json:"page"`
	PageSize  int                   `json:"page_size"`
	// SignOnEnabled is SAML_IDP_ENABLED: with it off, no service provider on
	// this list can sign anyone in, and the console says so.
	SignOnEnabled bool `json:"sign_on_enabled"`
}

// handleListSAMLServiceProviders lists all registered SPs with pagination
// GET /api/v1/saml/service-providers
func (s *Service) handleListSAMLServiceProviders(c *gin.Context) {
	// Parse pagination parameters
	page := getIntParam(c, "page", 1)
	pageSize := getIntParam(c, "page_size", 20)
	enabledOnly := c.Query("enabled") == "true"
	search := c.Query("search")

	offset := (page - 1) * pageSize

	org, err := orgctx.From(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}

	// Build query. The org predicate is $1 and always present, which also makes
	// the count simple: before v144 this listed and counted every tenant's
	// federation partners, and the count branch had to guess whether the caller
	// had passed a search term to decide which args to reuse.
	query := `SELECT id, name, description, entity_id, acs_url, slo_url, metadata_url,
	          certificate, name_id_format, attribute_mappings, want_assertions_signed,
	          encryption_enabled, encryption_certificate, require_signed_authn_requests,
	          enabled, created_at, updated_at, last_used_at
	          FROM saml_service_providers`
	countQuery := `SELECT COUNT(*) FROM saml_service_providers`

	args := []interface{}{org.ID}
	whereClause := " WHERE org_id = $1"

	if enabledOnly {
		whereClause += " AND enabled = true"
	}

	if search != "" {
		whereClause += " AND (name ILIKE $2 OR description ILIKE $2 OR entity_id ILIKE $2)"
		args = append(args, "%"+search+"%")
	}

	countQuery += whereClause
	countArgs := append([]interface{}(nil), args...)

	query += whereClause + " ORDER BY name ASC LIMIT $" + fmt.Sprint(len(args)+1) + " OFFSET $" + fmt.Sprint(len(args)+2)
	args = append(args, pageSize, offset)

	// Get total count
	var total int64
	if err := s.db.Pool.QueryRow(c.Request.Context(), countQuery, countArgs...).Scan(&total); err != nil {
		s.logger.Error("Failed to count SAML service providers", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to list service providers"})
		return
	}

	// Query providers
	rows, err := s.db.Pool.Query(c.Request.Context(), query, args...)
	if err != nil {
		s.logger.Error("Failed to list SAML service providers", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to list service providers"})
		return
	}
	defer rows.Close()

	providers, err := scanSAMLServiceProviders(rows)
	if err != nil {
		s.logger.Error("Failed to scan SAML service providers", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to scan service providers"})
		return
	}

	c.JSON(http.StatusOK, SAMLServiceProviderListResponse{
		ServiceProviders: providers,
		Providers:        providers,
		Total:            total,
		Page:             page,
		PageSize:         pageSize,
		SignOnEnabled:    s.samlSignOnEnabled(),
	})
}

// handleGetSAMLServiceProvider gets a single SP by ID
// GET /api/v1/saml/service-providers/:id
func (s *Service) handleGetSAMLServiceProvider(c *gin.Context) {
	spID := c.Param("id")

	sp, err := s.getSAMLServiceProviderByID(c.Request.Context(), spID)
	if err != nil {
		if errors.Is(err, ErrSPNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "Service provider not found"})
			return
		}
		s.logger.Error("Failed to get SAML service provider", zap.Error(err), logsafe.String("id", spID))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to get service provider"})
		return
	}

	c.JSON(http.StatusOK, sp)
}

// handleCreateSAMLServiceProvider creates a new SP registration
// POST /api/v1/saml/service-providers
func (s *Service) handleCreateSAMLServiceProvider(c *gin.Context) {
	var req CreateSAMLServiceProviderRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body", "details": err.Error()})
		return
	}

	// If metadata XML is provided, parse it to extract configuration
	if req.MetadataXML != "" {
		if err := s.parseMetadataIntoRequest(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid metadata XML", "details": err.Error()})
			return
		}
	}

	// If metadata URL is provided, fetch it
	if req.MetadataURL != "" && req.MetadataXML == "" {
		metadata, err := s.FetchSAMLMetadata(c.Request.Context(), req.MetadataURL)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Failed to fetch metadata", "details": err.Error()})
			return
		}

		applyMetadataToRequest(&req, metadata)
	}

	// Validate required fields
	if req.NameIDFormat == "" {
		req.NameIDFormat = NameIDFormatEmail
	}

	// Check for duplicate entity ID -- INSTALL-WIDE, on purpose. A SAML entity
	// id is a globally unique URI by specification, and it is what resolves the
	// tenant on an incoming AuthnRequest, so two tenants registering the same
	// one would make that lookup ambiguous. Scoping this check by org would let
	// them, and the conflict would surface as somebody else's single sign-on
	// arriving at the wrong tenant. Bypassed so it can see the whole install.
	var exists bool
	err := s.db.Pool.QueryRow(orgctx.WithBypassRLS(c.Request.Context()),
		//orgscope:ignore entity_id is globally unique by the SAML specification and is the key that resolves the tenant on an incoming request; this duplicate check must span orgs or two tenants could claim the same one
		"SELECT EXISTS(SELECT 1 FROM saml_service_providers WHERE entity_id = $1)",
		req.EntityID).Scan(&exists)
	if err == nil && exists {
		c.JSON(http.StatusConflict, gin.H{"error": "Service provider with this entity ID already exists"})
		return
	}

	// Create the SP
	sp, err := s.createSAMLServiceProvider(c.Request.Context(), &req)
	if err != nil {
		if errors.Is(err, errSPAddress) {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		s.logger.Error("Failed to create SAML service provider", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create service provider"})
		return
	}

	s.logger.Info("Created SAML service provider",
		zap.String("id", sp.ID),
		zap.String("name", sp.Name),
		zap.String("entity_id", sp.EntityID),
	)

	c.JSON(http.StatusCreated, sp)
}

// handleUpdateSAMLServiceProvider updates an existing SP registration
// PUT /api/v1/saml/service-providers/:id
func (s *Service) handleUpdateSAMLServiceProvider(c *gin.Context) {
	spID := c.Param("id")

	var req UpdateSAMLServiceProviderRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body", "details": err.Error()})
		return
	}

	sp, err := s.updateSAMLServiceProvider(c.Request.Context(), spID, &req)
	if err != nil {
		if errors.Is(err, ErrSPNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "Service provider not found"})
			return
		}
		if errors.Is(err, errSPAddress) {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		s.logger.Error("Failed to update SAML service provider", zap.Error(err), logsafe.String("id", spID))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to update service provider"})
		return
	}

	s.logger.Info("Updated SAML service provider", logsafe.String("id", spID))

	c.JSON(http.StatusOK, sp)
}

// handleDeleteSAMLServiceProvider deletes an SP registration
// DELETE /api/v1/saml/service-providers/:id
func (s *Service) handleDeleteSAMLServiceProvider(c *gin.Context) {
	spID := c.Param("id")
	// An id that is not a UUID names no service provider. The DELETE below
	// would fail on the cast and answer 500, a server failure, for a request
	// that only asked about something that is not there.
	if _, err := uuid.Parse(spID); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Service provider not found"})
		return
	}

	err := s.deleteSAMLServiceProvider(c.Request.Context(), spID)
	if err != nil {
		if errors.Is(err, ErrSPNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "Service provider not found"})
			return
		}
		s.logger.Error("Failed to delete SAML service provider", zap.Error(err), logsafe.String("id", spID))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to delete service provider"})
		return
	}

	s.logger.Info("Deleted SAML service provider", logsafe.String("id", spID))

	c.JSON(http.StatusOK, gin.H{"message": "Service provider deleted"})
}

// handleRotateSPCertificate rotates the certificate for an SP
// POST /api/v1/saml/service-providers/:id/rotate-certificate
func (s *Service) handleRotateSPCertificate(c *gin.Context) {
	spID := c.Param("id")
	// Not a UUID: no service provider, as for a delete.
	if _, err := uuid.Parse(spID); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Service provider not found"})
		return
	}

	var req struct {
		Certificate string `json:"certificate" binding:"required"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body", "details": err.Error()})
		return
	}

	org, err := orgctx.From(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}

	now := time.Now()
	// Replacing a partner's certificate decides whose requests this IdP will
	// trust, so the bare id this used to take was the sharpest edge on the table.
	result, err := s.db.Pool.Exec(c.Request.Context(), `
		UPDATE saml_service_providers
		SET certificate = $1, updated_at = $2
		WHERE id = $3 AND org_id = $4
	`, req.Certificate, now, spID, org.ID)

	if err != nil {
		s.logger.Error("Failed to rotate SP certificate", zap.Error(err), logsafe.String("id", spID))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to rotate certificate"})
		return
	}

	if result.RowsAffected() == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "Service provider not found"})
		return
	}

	s.logger.Info("Rotated SAML SP certificate", logsafe.String("id", spID))

	c.JSON(http.StatusOK, gin.H{"message": "Certificate rotated successfully"})
}

// handleImportSAMLMetadata imports an SP from its metadata
// POST /api/v1/saml/service-providers/import-metadata
func (s *Service) handleImportSAMLMetadata(c *gin.Context) {
	var req struct {
		MetadataURL string `json:"metadata_url"`
		MetadataXML string `json:"metadata_xml"`
		Name        string `json:"name"` // Optional override name
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body", "details": err.Error()})
		return
	}

	var metadata *SPMetadata
	var err error

	// Get metadata from URL or direct XML
	if req.MetadataURL != "" {
		metadata, err = s.FetchSAMLMetadata(c.Request.Context(), req.MetadataURL)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Failed to fetch metadata", "details": err.Error()})
			return
		}
	} else if req.MetadataXML != "" {
		metadata, err = s.parseSPMetadata(req.MetadataXML)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Failed to parse metadata", "details": err.Error()})
			return
		}
	} else {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Either metadata_url or metadata_xml is required"})
		return
	}

	// Validate metadata
	if err := ValidateSAMLMetadata(metadata); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid metadata", "details": err.Error()})
		return
	}

	// Create SP from metadata
	createReq := &CreateSAMLServiceProviderRequest{
		Name:        req.Name,
		Description: "Imported from SAML metadata",
		MetadataURL: req.MetadataURL,
		Enabled:     boolPtr(true),
		MetadataXML: req.MetadataXML,
	}
	applyMetadataToRequest(createReq, metadata)

	// Use entity ID as name if not provided
	if createReq.Name == "" {
		createReq.Name = metadata.EntityID
	}

	sp, err := s.createSAMLServiceProvider(c.Request.Context(), createReq)
	if err != nil {
		if errors.Is(err, errSPAddress) {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		s.logger.Error("Failed to create SP from metadata", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to import service provider"})
		return
	}

	s.logger.Info("Imported SAML service provider from metadata",
		zap.String("id", sp.ID),
		zap.String("entity_id", sp.EntityID),
	)

	c.JSON(http.StatusCreated, sp)
}

// Database operations

// getSAMLServiceProviderByID retrieves an SP by ID
func (s *Service) getSAMLServiceProviderByID(ctx context.Context, id string) (*SAMLServiceProvider, error) {
	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, err
	}

	var sp SAMLServiceProvider
	var sloURL, metadataURL, certificate, encryptionCertificate *string
	var attrMappingsJSON []byte
	var lastUsedAt *time.Time

	err = s.db.Pool.QueryRow(ctx, `
		SELECT id, name, COALESCE(description, ''), entity_id, acs_url, slo_url, metadata_url,
		       certificate, name_id_format, attribute_mappings, want_assertions_signed,
		       encryption_enabled, encryption_certificate, require_signed_authn_requests,
		       enabled, created_at, updated_at, last_used_at
		FROM saml_service_providers
		WHERE id = $1 AND org_id = $2
	`, id, org.ID).Scan(&sp.ID, &sp.Name, &sp.Description, &sp.EntityID, &sp.ACSURL, &sloURL,
		&metadataURL, &certificate, &sp.NameIDFormat, &attrMappingsJSON,
		&sp.WantAssertionsSigned, &sp.EncryptionEnabled, &encryptionCertificate,
		&sp.RequireSignedAuthnRequests, &sp.Enabled,
		&sp.CreatedAt, &sp.UpdatedAt, &lastUsedAt)

	if err != nil {
		return nil, ErrSPNotFound
	}

	if sloURL != nil {
		sp.SLOURL = *sloURL
	}
	if metadataURL != nil {
		sp.MetadataURL = *metadataURL
	}
	if certificate != nil {
		sp.Certificate = *certificate
	}
	if encryptionCertificate != nil {
		sp.EncryptionCertificate = *encryptionCertificate
	}
	if lastUsedAt != nil {
		sp.LastUsedAt = lastUsedAt
	}
	if len(attrMappingsJSON) > 0 {
		_ = json.Unmarshal(attrMappingsJSON, &sp.AttributeMappings)
	}

	return &sp, nil
}

// getSAMLServiceProviderByEntityID retrieves an SP by its entity ID
func (s *Service) getSAMLServiceProviderByEntityID(ctx context.Context, entityID string) (*SAMLServiceProvider, error) {
	var sp SAMLServiceProvider
	var sloURL, metadataURL, certificate, encryptionCertificate *string
	var attrMappingsJSON []byte
	var lastUsedAt *time.Time

	// PRE-TENANT-RESOLUTION. An incoming AuthnRequest names an entity id and
	// nothing else; the SP this finds is what tells the IdP whose request it is.
	// Scoping this by app.org_id would mean it could never succeed on a request
	// that has not been resolved yet -- and the resolution is what it is for.
	// Same class as api-key-by-hash and route-by-host, which
	// TestPreResolutionLookupsUnderRLS pins.
	//orgscope:ignore pre-tenant-resolution lookup: entity_id is globally unique by the SAML specification and identifies the tenant, so this must span orgs
	err := s.db.Pool.QueryRow(orgctx.WithBypassRLS(ctx), `
		SELECT id, name, COALESCE(description, ''), entity_id, acs_url, slo_url, metadata_url,
		       certificate, name_id_format, attribute_mappings, want_assertions_signed,
		       encryption_enabled, encryption_certificate, require_signed_authn_requests,
		       enabled, created_at, updated_at, last_used_at
		FROM saml_service_providers
		WHERE entity_id = $1
	`, entityID).Scan(&sp.ID, &sp.Name, &sp.Description, &sp.EntityID, &sp.ACSURL, &sloURL,
		&metadataURL, &certificate, &sp.NameIDFormat, &attrMappingsJSON,
		&sp.WantAssertionsSigned, &sp.EncryptionEnabled, &encryptionCertificate,
		&sp.RequireSignedAuthnRequests, &sp.Enabled,
		&sp.CreatedAt, &sp.UpdatedAt, &lastUsedAt)

	if err != nil {
		return nil, ErrSPNotFound
	}

	if sloURL != nil {
		sp.SLOURL = *sloURL
	}
	if metadataURL != nil {
		sp.MetadataURL = *metadataURL
	}
	if certificate != nil {
		sp.Certificate = *certificate
	}
	if encryptionCertificate != nil {
		sp.EncryptionCertificate = *encryptionCertificate
	}
	if lastUsedAt != nil {
		sp.LastUsedAt = lastUsedAt
	}
	if len(attrMappingsJSON) > 0 {
		_ = json.Unmarshal(attrMappingsJSON, &sp.AttributeMappings)
	}

	return &sp, nil
}

// errSPAddress refuses a service provider's address that is not a web address.
var errSPAddress = errors.New("acs_url and slo_url must be http or https addresses")

// webAddress reports whether raw is an absolute http or https address. An
// assertion is posted to acs_url by a form in the user's browser, on this
// server's own page, and slo_url is a redirect: any other scheme there is code.
func webAddress(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Host != "" && (u.Scheme == "http" || u.Scheme == "https")
}

// createSAMLServiceProvider creates a new SP in the database
func (s *Service) createSAMLServiceProvider(ctx context.Context, req *CreateSAMLServiceProviderRequest) (*SAMLServiceProvider, error) {
	if !webAddress(req.ACSURL) || (req.SLOURL != "" && !webAddress(req.SLOURL)) {
		return nil, errSPAddress
	}
	id := uuid.New().String()
	enabled := resolveSPEnabled(req.Enabled)

	attrMappingsJSON, _ := json.Marshal(req.AttributeMappings)
	now := time.Now()

	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, err
	}

	// One statement: the service provider and the application its sign-on
	// rules are read from (saml_sso.go) exist together or not at all.
	_, err = s.db.Pool.Exec(ctx, `
		WITH application AS (
			INSERT INTO applications (id, client_id, name, description, type, protocol, base_url, redirect_uris, enabled, org_id)
			VALUES (gen_random_uuid(), $19, $3, $4, 'web', 'saml', '', '{}', true, $2)
		)
		INSERT INTO saml_service_providers (
			id, org_id, name, description, entity_id, acs_url, slo_url, metadata_url,
			certificate, name_id_format, attribute_mappings, want_assertions_signed,
			encryption_enabled, encryption_certificate, require_signed_authn_requests,
			enabled, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)
	`, id, org.ID, req.Name, req.Description, req.EntityID, req.ACSURL, req.SLOURL,
		req.MetadataURL, req.Certificate, req.NameIDFormat, attrMappingsJSON,
		req.WantAssertionsSigned, req.EncryptionEnabled, nullIfBlank(req.EncryptionCertificate),
		req.RequireSignedAuthnRequests, enabled, now, now, samlClientID(id))

	if err != nil {
		return nil, err
	}

	return &SAMLServiceProvider{
		ID:                         id,
		Name:                       req.Name,
		Description:                req.Description,
		EntityID:                   req.EntityID,
		ACSURL:                     req.ACSURL,
		SLOURL:                     req.SLOURL,
		MetadataURL:                req.MetadataURL,
		Certificate:                req.Certificate,
		NameIDFormat:               req.NameIDFormat,
		AttributeMappings:          req.AttributeMappings,
		WantAssertionsSigned:       req.WantAssertionsSigned,
		EncryptionEnabled:          req.EncryptionEnabled,
		EncryptionCertificate:      req.EncryptionCertificate,
		RequireSignedAuthnRequests: req.RequireSignedAuthnRequests,
		Enabled:                    enabled,
		CreatedAt:                  now,
		UpdatedAt:                  now,
	}, nil
}

// samlSPUpdatableColumns is the closed allow-list of columns
// updateSAMLServiceProvider is permitted to touch. The builder below
// rejects anything else even if a future bug tries to wire it in.
// updated_at is appended unconditionally and is therefore in the set too.
var samlSPUpdatableColumns = map[string]struct{}{
	"name":                          {},
	"description":                   {},
	"entity_id":                     {},
	"acs_url":                       {},
	"slo_url":                       {},
	"metadata_url":                  {},
	"certificate":                   {},
	"name_id_format":                {},
	"attribute_mappings":            {},
	"want_assertions_signed":        {},
	"encryption_enabled":            {},
	"encryption_certificate":        {},
	"require_signed_authn_requests": {},
	"enabled":                       {},
	"updated_at":                    {},
}

// samlSPColumnRE is the runtime defense-in-depth check on column names.
// PostgreSQL identifiers are at most 63 chars and SQL-safe identifiers
// are [A-Za-z_][A-Za-z0-9_]*; we keep it lowercase to match our schema.
var samlSPColumnRE = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

// updateSAMLServiceProvider updates an existing SP
func (s *Service) updateSAMLServiceProvider(ctx context.Context, id string, req *UpdateSAMLServiceProviderRequest) (*SAMLServiceProvider, error) {
	if (req.ACSURL != nil && !webAddress(*req.ACSURL)) || (derefStr(req.SLOURL) != "" && !webAddress(*req.SLOURL)) {
		return nil, errSPAddress
	}
	// Get existing SP
	sp, err := s.getSAMLServiceProviderByID(ctx, id)
	if err != nil {
		return nil, err
	}

	now := time.Now()

	// Single source of truth for the (column → value, set?) mapping. By
	// pulling every column literal into one slice we kill the previous
	// pattern of scattered `fmt.Sprintf("column = $%d", argIdx)` calls in
	// if-blocks — any new column has to be added here, declared in
	// samlSPUpdatableColumns, AND go through the runtime allow-list check
	// in buildUpdateClause below.
	attrJSON, _ := json.Marshal(req.AttributeMappings)
	fields := []sqlUpdateField{
		{col: "name", val: derefStr(req.Name), set: req.Name != nil},
		{col: "description", val: derefStr(req.Description), set: req.Description != nil},
		{col: "entity_id", val: derefStr(req.EntityID), set: req.EntityID != nil},
		{col: "acs_url", val: derefStr(req.ACSURL), set: req.ACSURL != nil},
		{col: "slo_url", val: derefStr(req.SLOURL), set: req.SLOURL != nil},
		{col: "metadata_url", val: derefStr(req.MetadataURL), set: req.MetadataURL != nil},
		{col: "certificate", val: derefStr(req.Certificate), set: req.Certificate != nil},
		{col: "name_id_format", val: derefStr(req.NameIDFormat), set: req.NameIDFormat != nil},
		{col: "attribute_mappings", val: attrJSON, set: req.AttributeMappings != nil},
		{col: "want_assertions_signed", val: derefBool(req.WantAssertionsSigned), set: req.WantAssertionsSigned != nil},
		{col: "encryption_enabled", val: derefBool(req.EncryptionEnabled), set: req.EncryptionEnabled != nil},
		{col: "encryption_certificate", val: nullIfBlank(derefStr(req.EncryptionCertificate)), set: req.EncryptionCertificate != nil},
		{col: "require_signed_authn_requests", val: derefBool(req.RequireSignedAuthnRequests), set: req.RequireSignedAuthnRequests != nil},
		{col: "enabled", val: derefBool(req.Enabled), set: req.Enabled != nil},
	}

	setClauses, args, err := buildUpdateClause(fields, samlSPUpdatableColumns, samlSPColumnRE)
	if err != nil {
		return nil, err
	}
	if len(setClauses) == 0 {
		return sp, nil
	}

	// updated_at is always written when there's at least one user-driven
	// column to update.
	setClauses = append(setClauses, "updated_at = $"+strconv.Itoa(len(args)+1))
	args = append(args, now)
	args = append(args, id)

	// Mirror the requested changes onto the returned struct now that we
	// know we'll execute the UPDATE.
	if req.Name != nil {
		sp.Name = *req.Name
	}
	if req.Description != nil {
		sp.Description = *req.Description
	}
	if req.EntityID != nil {
		sp.EntityID = *req.EntityID
	}
	if req.ACSURL != nil {
		sp.ACSURL = *req.ACSURL
	}
	if req.SLOURL != nil {
		sp.SLOURL = *req.SLOURL
	}
	if req.MetadataURL != nil {
		sp.MetadataURL = *req.MetadataURL
	}
	if req.Certificate != nil {
		sp.Certificate = *req.Certificate
	}
	if req.NameIDFormat != nil {
		sp.NameIDFormat = *req.NameIDFormat
	}
	if req.AttributeMappings != nil {
		sp.AttributeMappings = req.AttributeMappings
	}
	if req.WantAssertionsSigned != nil {
		sp.WantAssertionsSigned = *req.WantAssertionsSigned
	}
	if req.EncryptionEnabled != nil {
		sp.EncryptionEnabled = *req.EncryptionEnabled
	}
	if req.EncryptionCertificate != nil {
		sp.EncryptionCertificate = *req.EncryptionCertificate
	}
	if req.RequireSignedAuthnRequests != nil {
		sp.RequireSignedAuthnRequests = *req.RequireSignedAuthnRequests
	}
	if req.Enabled != nil {
		sp.Enabled = *req.Enabled
	}

	// Table name + WHERE column are package-literal strings. The
	// SET clause comes from setClauses, every entry of which has been
	// allow-listed by buildUpdateClause.
	updOrg, err := orgctx.From(ctx)
	if err != nil {
		return nil, err
	}
	args = append(args, updOrg.ID)
	query := "UPDATE saml_service_providers SET " + strings.Join(setClauses, ", ") +
		" WHERE id = $" + strconv.Itoa(len(args)-1) +
		" AND org_id = $" + strconv.Itoa(len(args))

	_, err = s.db.Pool.Exec(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	// The application keeps the provider's name. An application an
	// administrator deleted is not created again here: that would give it back
	// without the sign-in rules the deleted one had.
	if req.Name != nil {
		if _, err := s.db.Pool.Exec(ctx,
			"UPDATE applications SET name = $1, updated_at = NOW() WHERE client_id = $2 AND org_id = $3",
			sp.Name, samlClientID(sp.ID), updOrg.ID); err != nil {
			return nil, err
		}
	}

	sp.UpdatedAt = now
	return sp, nil
}

// derefStr returns *p (or "" for nil). Used by the SQL update builder
// above to flatten *string columns into the args slice without inline
// dereferences.
func derefStr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// derefBool — see derefStr.
func derefBool(p *bool) bool {
	if p == nil {
		return false
	}
	return *p
}

// nullIfBlank stores an empty string as NULL, for the nullable text columns
// whose NULL means "not set" (encryption_certificate falls back to
// certificate when it is NULL).
func nullIfBlank(s string) interface{} {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	return s
}

// deleteSAMLServiceProvider deletes an SP
func (s *Service) deleteSAMLServiceProvider(ctx context.Context, id string) error {
	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}
	result, err := s.db.Pool.Exec(ctx,
		"DELETE FROM saml_service_providers WHERE id = $1 AND org_id = $2", id, org.ID)
	if err != nil {
		return err
	}
	if result.RowsAffected() == 0 {
		return ErrSPNotFound
	}
	if _, err := s.db.Pool.Exec(ctx,
		"DELETE FROM applications WHERE client_id = $1 AND org_id = $2", samlClientID(id), org.ID); err != nil {
		return fmt.Errorf("delete the service provider's application: %w", err)
	}
	return nil
}

// Helper functions

// scanSAMLServiceProviders scans a rowset into SAMLServiceProvider structs
func scanSAMLServiceProviders(rows pgx.Rows) ([]SAMLServiceProvider, error) {
	// The list query selects, in order:
	//   id, name, description, entity_id, acs_url, slo_url, metadata_url,
	//   certificate, name_id_format, attribute_mappings, want_assertions_signed,
	//   encryption_enabled, encryption_certificate, require_signed_authn_requests,
	//   enabled, created_at, updated_at, last_used_at
	// slo_url / metadata_url / certificate / encryption_certificate /
	// last_used_at are nullable, and
	// description may be NULL — scan them via pointers/COALESCE-equivalents so a
	// NULL doesn't fail the scan (which previously left the whole list nil).
	providers := []SAMLServiceProvider{}
	for rows.Next() {
		var sp SAMLServiceProvider
		var description, sloURL, metadataURL, certificate, encryptionCertificate *string
		var attrMappingsJSON []byte
		var lastUsedAt *time.Time

		if err := rows.Scan(
			&sp.ID, &sp.Name, &description, &sp.EntityID, &sp.ACSURL, &sloURL,
			&metadataURL, &certificate, &sp.NameIDFormat, &attrMappingsJSON,
			&sp.WantAssertionsSigned, &sp.EncryptionEnabled, &encryptionCertificate,
			&sp.RequireSignedAuthnRequests, &sp.Enabled,
			&sp.CreatedAt, &sp.UpdatedAt, &lastUsedAt,
		); err != nil {
			return nil, err
		}

		if description != nil {
			sp.Description = *description
		}
		if sloURL != nil {
			sp.SLOURL = *sloURL
		}
		if metadataURL != nil {
			sp.MetadataURL = *metadataURL
		}
		if certificate != nil {
			sp.Certificate = *certificate
		}
		if encryptionCertificate != nil {
			sp.EncryptionCertificate = *encryptionCertificate
		}
		if lastUsedAt != nil {
			sp.LastUsedAt = lastUsedAt
		}
		if len(attrMappingsJSON) > 0 {
			_ = json.Unmarshal(attrMappingsJSON, &sp.AttributeMappings)
		}
		providers = append(providers, sp)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return providers, nil
}

// parseMetadataIntoRequest extracts SP configuration from metadata XML
func (s *Service) parseMetadataIntoRequest(req *CreateSAMLServiceProviderRequest) error {
	metadata, err := s.parseSPMetadata(req.MetadataXML)
	if err != nil {
		return err
	}
	applyMetadataToRequest(req, metadata)
	return nil
}

// applyMetadataToRequest fills what a registration request leaves empty from
// the service provider's metadata: entity id, the HTTP-POST ACS URL, the
// HTTP-Redirect SLO URL and the signing and encryption certificates. The
// metadata's own statements -- WantAssertionsSigned, and AuthnRequestsSigned,
// which makes this IdP refuse unsigned requests in the SP's name -- are
// carried over as the SP makes them, but never switch off a requirement the
// request itself asks for.
func applyMetadataToRequest(req *CreateSAMLServiceProviderRequest, md *SPMetadata) {
	if req.EntityID == "" {
		req.EntityID = md.EntityID
	}
	if req.ACSURL == "" {
		req.ACSURL = md.PostACSURL()
	}
	if req.SLOURL == "" {
		req.SLOURL = md.RedirectSLOURL()
	}
	signing, encryption := md.Certificates()
	if req.Certificate == "" {
		req.Certificate = signing
	}
	if req.EncryptionCertificate == "" {
		req.EncryptionCertificate = encryption
	}
	req.WantAssertionsSigned = req.WantAssertionsSigned || md.SPSSODescriptor.WantAssertionsSigned
	req.RequireSignedAuthnRequests = req.RequireSignedAuthnRequests || md.SPSSODescriptor.AuthnRequestsSigned
}

// parseSPMetadata parses SP metadata XML into a struct
func (s *Service) parseSPMetadata(xmlData string) (*SPMetadata, error) {
	var metadata SPMetadata
	if err := xml.Unmarshal([]byte(xmlData), &metadata); err != nil {
		return nil, fmt.Errorf("failed to parse metadata XML: %w", err)
	}
	return &metadata, nil
}

// getIntParam gets an integer query parameter with a default value
func getIntParam(c *gin.Context, key string, defaultValue int) int {
	value := c.Query(key)
	if value == "" {
		return defaultValue
	}
	var result int
	if _, err := fmt.Sscanf(value, "%d", &result); err != nil {
		return defaultValue
	}
	return result
}
