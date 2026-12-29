// Package oauth provides SAML 2.0 Identity Provider functionality
package oauth

import (
	"compress/flate"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/beevik/etree"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/openidx/openidx/internal/common/logsafe"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/metrics"
	"go.uber.org/zap"
)

// SAML-related errors
var (
	ErrInvalidAuthnRequest = errors.New("invalid saml authn request")
	ErrInvalidSAMLResponse = errors.New("invalid saml response")
	ErrSAMLSignatureFailed = errors.New("saml signature verification failed")
	ErrSPNotFound          = errors.New("service provider not found")
	ErrSPDisabled          = errors.New("service provider is disabled")
	ErrNameIDNotSupported  = errors.New("requested name id format not supported")
)

// NameIDFormat constants
const (
	NameIDFormatEmail       = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
	NameIDFormatPersistent  = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
	NameIDFormatTransient   = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
	NameIDFormatUnspecified = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"
)

// SAML binding constants
const (
	SAMLBindingHTTPRedirect = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
	SAMLBindingHTTPPost     = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
	SAMLBindingSOAP         = "urn:oasis:names:tc:SAML:2.0:bindings:SOAP"
)

// SAML protocol constants
const (
	SAMLProtocolNamespace  = "urn:oasis:names:tc:SAML:2.0:protocol"
	SAMLAssertionNamespace = "urn:oasis:names:tc:SAML:2.0:assertion"
	SAMLMetadataNamespace  = "urn:oasis:names:tc:SAML:2.0:metadata"
	XMLDSigNamespace       = "http://www.w3.org/2000/09/xmldsig#"
	XMLSchemaNamespace     = "http://www.w3.org/2001/XMLSchema"
	XMLSchemaInstanceNS    = "http://www.w3.org/2001/XMLSchema-instance"
)

// AuthnRequest represents an incoming SAML Authentication Request from an SP
type AuthnRequest struct {
	XMLName                     xml.Name               `xml:"AuthnRequest"`
	ID                          string                 `xml:"ID,attr"`
	Version                     string                 `xml:"Version,attr"`
	IssueInstant                string                 `xml:"IssueInstant,attr"`
	Destination                 string                 `xml:"Destination,attr,omitempty"`
	ProtocolBinding             string                 `xml:"ProtocolBinding,attr,omitempty"`
	AssertionConsumerServiceURL string                 `xml:"AssertionConsumerServiceURL,attr,omitempty"`
	Issuer                      string                 `xml:"Issuer"`
	NameIDPolicy                *NameIDPolicy          `xml:"NameIDPolicy,omitempty"`
	RequestedAuthnContext       *RequestedAuthnContext `xml:"RequestedAuthnContext,omitempty"`
	ForceAuthn                  bool                   `xml:"ForceAuthn,attr,omitempty"`
	IsPassive                   bool                   `xml:"IsPassive,attr,omitempty"`
	// Subject, when present, asks about one particular person.
	Subject    *struct{} `xml:"Subject,omitempty"`
	Conditions *struct {
		NotOnOrAfter string `xml:"NotOnOrAfter,attr"`
	} `xml:"Conditions,omitempty"`
}

// NameIDPolicy specifies the NameID format requested by the SP
type NameIDPolicy struct {
	Format          string `xml:"Format,attr,omitempty"`
	AllowCreate     bool   `xml:"AllowCreate,attr,omitempty"`
	SPNameQualifier string `xml:"SPNameQualifier,attr,omitempty"`
}

// RequestedAuthnContext specifies authentication context requirements
type RequestedAuthnContext struct {
	Comparison            string   `xml:"Comparison,attr,omitempty"`
	AuthnContextClassRefs []string `xml:"AuthnContextClassRef"`
}

// SAMLUser represents user information for SAML assertion
type SAMLUser struct {
	ID           string
	Email        string
	FirstName    string
	LastName     string
	DisplayName  string
	Groups       []string
	Roles        []string
	SessionIndex string
	AuthnInstant time.Time
	// AuthnContextClass is how the person signed in, as the assertion says
	// it. Empty means PasswordProtectedTransport.
	AuthnContextClass string
}

// SAMLResponseBuilder constructs SAML Response assertions
type SAMLResponseBuilder struct {
	idp           *Service
	responseID    string
	assertionID   string
	requestID     string
	destination   string
	issuer        string
	audience      string
	issueInstant  time.Time
	notBefore     time.Time
	notOnOrAfter  time.Time
	authnInstant  time.Time
	authnContext  string
	sessionIndex  string
	nameID        string
	nameIDFormat  string
	attributes    []SAMLAttribute
	signAssertion bool
	signResponse  bool
	// encryptTo, when set, is the certificate the signed assertion is
	// encrypted to (EncryptedAssertion).
	encryptTo *x509.Certificate
}

// SAMLAttribute represents an attribute in the assertion
type SAMLAttribute struct {
	Name       string
	NameFormat string
	Values     []string
}

// NewSAMLResponseBuilder creates a new SAML Response builder
func (s *Service) NewSAMLResponseBuilder() *SAMLResponseBuilder {
	now := time.Now().UTC()
	return &SAMLResponseBuilder{
		idp:          s,
		responseID:   "_" + uuid.New().String(),
		assertionID:  "_" + uuid.New().String(),
		issueInstant: now,
		notBefore:    now.Add(-5 * time.Minute), // Allow for clock skew
		notOnOrAfter: now.Add(5 * time.Minute),  // Short validity window
		authnInstant: now,
		sessionIndex: "_" + uuid.New().String(),
		authnContext: samlClassPPT,
		nameIDFormat: NameIDFormatEmail,
		// Both signatures, always. The assertion signature is what a service
		// provider that asks for signed assertions checks; the Response
		// signature is what SAML2Int requires ([SDP-IDP30]) and what covers an
		// encrypted assertion's ciphertext. Every SAML stack accepts both.
		signAssertion: true,
		signResponse:  true,
	}
}

// SetEncryptionCertificate makes Build encrypt the signed assertion to cert.
func (b *SAMLResponseBuilder) SetEncryptionCertificate(cert *x509.Certificate) *SAMLResponseBuilder {
	b.encryptTo = cert
	return b
}

// SetRequest sets the request details from an incoming AuthnRequest
func (b *SAMLResponseBuilder) SetRequest(requestID, destination string) *SAMLResponseBuilder {
	b.requestID = requestID
	b.destination = destination
	return b
}

// SetIssuer sets the IdP entity ID
func (b *SAMLResponseBuilder) SetIssuer(issuer string) *SAMLResponseBuilder {
	b.issuer = issuer
	return b
}

// SetAudience sets the SP entity ID (audience)
func (b *SAMLResponseBuilder) SetAudience(audience string) *SAMLResponseBuilder {
	b.audience = audience
	return b
}

// SetSubject sets the subject information
func (b *SAMLResponseBuilder) SetSubject(nameID string, format string) *SAMLResponseBuilder {
	b.nameID = nameID
	b.nameIDFormat = format
	return b
}

// SetAttributes sets the user attributes
func (b *SAMLResponseBuilder) SetAttributes(attributes []SAMLAttribute) *SAMLResponseBuilder {
	b.attributes = attributes
	return b
}

// SetSessionIndex sets the session index
func (b *SAMLResponseBuilder) SetSessionIndex(sessionIndex string) *SAMLResponseBuilder {
	b.sessionIndex = sessionIndex
	return b
}

// Build creates the signed SAML Response: the assertion is signed, then
// encrypted when the service provider asked for encryption, and then the
// Response around it is signed, so the Response signature covers what is
// actually sent.
func (b *SAMLResponseBuilder) Build() (string, error) {
	if b.issuer == "" {
		b.issuer = b.idp.issuer
	}
	if !b.signAssertion && !b.signResponse {
		// Nothing a service provider could verify would be left. Refuse here
		// rather than hand one a response it must reject, or worse, accept.
		return "", fmt.Errorf("refusing to build a SAML response with no signature")
	}

	// Build attribute statement
	attrStatement := b.buildAttributeStatement()

	// Build the response XML
	response := IdPSAMLResponse{
		XMLNS:        SAMLProtocolNamespace,
		XMLNSSAML:    SAMLAssertionNamespace,
		ID:           b.responseID,
		Version:      "2.0",
		IssueInstant: b.issueInstant.Format(time.RFC3339),
		Destination:  b.destination,
		InResponseTo: b.requestID,
		Issuer: IdPIssuer{
			Value: b.issuer,
		},
		Status: IdPStatus{
			StatusCode: IdPStatusCode{
				Value: "urn:oasis:names:tc:SAML:2.0:status:Success",
			},
		},
		Assertion: IdPAssertion{
			XMLNS:        SAMLAssertionNamespace,
			XMLNSXS:      XMLSchemaNamespace,
			XMLNSXSI:     XMLSchemaInstanceNS,
			ID:           b.assertionID,
			Version:      "2.0",
			IssueInstant: b.issueInstant.Format(time.RFC3339),
			Issuer: IdPIssuer{
				Value: b.issuer,
			},
			Subject: IdPSubject{
				NameID: IdPNameID{
					Format: b.nameIDFormat,
					Value:  b.nameID,
				},
				SubjectConfirmation: IdPSubjectConfirmation{
					Method: "urn:oasis:names:tc:SAML:2.0:cm:bearer",
					SubjectConfirmationData: IdPSubjectConfirmationData{
						NotOnOrAfter: b.notOnOrAfter.Format(time.RFC3339),
						Recipient:    b.destination,
						InResponseTo: b.requestID,
					},
				},
			},
			Conditions: IdPConditions{
				NotBefore:    b.notBefore.Format(time.RFC3339),
				NotOnOrAfter: b.notOnOrAfter.Format(time.RFC3339),
				AudienceRestriction: IdPAudienceRestriction{
					Audience: b.audience,
				},
			},
			AuthnStatement: IdPAuthnStatement{
				AuthnInstant: b.authnInstant.Format(time.RFC3339),
				SessionIndex: b.sessionIndex,
				AuthnContext: IdPAuthnContext{
					AuthnContextClassRef: b.authnContext,
				},
			},
			AttributeStatement: attrStatement,
		},
	}

	xmlData, err := xml.MarshalIndent(response, "", "  ")
	if err != nil {
		return "", fmt.Errorf("failed to marshal SAML response: %w", err)
	}

	doc := etree.NewDocument()
	if err := doc.ReadFromString(xml.Header + string(xmlData)); err != nil {
		return "", fmt.Errorf("failed to parse SAML response: %w", err)
	}
	root := doc.Root()
	assertion := findAssertionElement(root)
	if assertion == nil {
		return "", fmt.Errorf("SAML response has no assertion")
	}

	// One signing context for the whole message: both signatures and the
	// certificate they name come from the same key, even across a rotation.
	ctx, err := b.idp.samlSigningContext()
	if err != nil {
		return "", fmt.Errorf("failed to sign SAML response: %w", err)
	}
	if b.signAssertion {
		if err := signEnvelopedInPlace(ctx, assertion); err != nil {
			return "", fmt.Errorf("failed to sign SAML assertion: %w", err)
		}
	}
	if b.encryptTo != nil {
		encrypted, err := encryptAssertionElement(assertion, b.encryptTo)
		if err != nil {
			return "", fmt.Errorf("failed to encrypt SAML assertion: %w", err)
		}
		idx := assertion.Index()
		root.RemoveChildAt(idx)
		root.InsertChildAt(idx, encrypted)
	}
	if b.signResponse {
		if err := signEnvelopedInPlace(ctx, root); err != nil {
			return "", fmt.Errorf("failed to sign SAML response: %w", err)
		}
	}

	out, err := doc.WriteToString()
	if err != nil {
		return "", fmt.Errorf("failed to serialize SAML response: %w", err)
	}
	return out, nil
}

// buildAttributeStatement creates the attribute statement from the configured attributes
func (b *SAMLResponseBuilder) buildAttributeStatement() IdPAttributeStatement {
	attrs := make([]IdPAttribute, 0, len(b.attributes))

	for _, attr := range b.attributes {
		values := make([]IdPAttributeValue, len(attr.Values))
		for i, v := range attr.Values {
			values[i] = IdPAttributeValue{
				Type:  "xs:string",
				Value: v,
			}
		}

		nameFormat := attr.NameFormat
		if nameFormat == "" {
			nameFormat = "urn:oasis:names:tc:SAML:2.0:attrname-format:basic"
		}

		attrs = append(attrs, IdPAttribute{
			Name:       attr.Name,
			NameFormat: nameFormat,
			Values:     values,
		})
	}

	return IdPAttributeStatement{
		Attributes: attrs,
	}
}

// handleIdPSSO receives an AuthnRequest (HTTP-Redirect or HTTP-POST). It
// checks the request, keeps it, and sends the browser on to sign in
// (saml_sso.go). Every input here is the caller's.
func (s *Service) handleIdPSSO(c *gin.Context) {
	ctx := c.Request.Context()
	msg, err := readSAMLInbound(c, "SAMLRequest")
	if errors.Is(err, errSAMLMessageMissing) {
		s.samlRefuse(c, http.StatusBadRequest, "Missing SAMLRequest parameter")
		return
	}
	var authnReq *AuthnRequest
	if err == nil {
		authnReq, err = parseAuthnRequestXML(msg.xml)
	}
	if err == nil && !plainText(authnReq.Issuer, samlMaxEntityID) {
		err = fmt.Errorf("%w: the Issuer is too long or not plain text", ErrInvalidAuthnRequest)
	}
	if err == nil && (msg.root.Tag != "AuthnRequest" || msg.root.NamespaceURI() != SAMLProtocolNamespace) {
		err = fmt.Errorf("%w: not a SAML 2.0 AuthnRequest", ErrInvalidAuthnRequest)
	}
	if err != nil {
		s.logger.Warn("Failed to decode AuthnRequest", logsafe.String("error", err.Error()))
		s.logAuditEvent(ctx, "authentication", "saml_idp", "sso", "failure",
			"", c.ClientIP(), "", "service_provider", map[string]interface{}{"reason": "invalid_authn_request"})
		s.samlRefuse(c, http.StatusBadRequest, "Invalid SAMLRequest")
		return
	}
	s.logger.Info("Received SAML AuthnRequest",
		zap.String("request_id", logsafe.Clean(authnReq.ID)),
		zap.String("issuer", logsafe.Clean(authnReq.Issuer)),
		zap.String("acs_url", logsafe.Clean(authnReq.AssertionConsumerServiceURL)),
	)

	refuse := func(status int, entityID, reason, message string) {
		s.logAuditEvent(ctx, "authentication", "saml_idp", "sso", "failure",
			"", c.ClientIP(), entityID, "service_provider", map[string]interface{}{"reason": reason, "sp_entity_id": entityID})
		s.samlRefuse(c, status, message)
	}

	// Look up the Service Provider. The first lookup spans organizations; the
	// second holds it to the organization this request is for, so that one
	// organization's people are never asserted to another's provider.
	found, err := s.getSAMLServiceProviderByEntityID(ctx, authnReq.Issuer)
	var sp *SAMLServiceProvider
	if err == nil {
		sp, err = s.getSAMLServiceProviderByID(ctx, found.ID)
	}
	if err != nil {
		refuse(http.StatusBadRequest, authnReq.Issuer, "unknown_service_provider", "Unknown service provider")
		return
	}
	if !sp.Enabled {
		refuse(http.StatusForbidden, sp.EntityID, "sp_disabled", "Service provider is disabled")
		return
	}

	// Every signature the request carries -- the query signature of the
	// redirect binding, or an enveloped signature in the XML -- must verify
	// against the SP's registered certificate. A signed request whose
	// signature we cannot validate must never be trusted.
	signed, verr := verifyInboundSignature(msg, sp, s.config != nil && s.config.SAMLAllowSHA1)
	if verr != nil {
		s.logger.Warn("AuthnRequest signature verification failed",
			zap.String("sp_entity_id", sp.EntityID), zap.Error(verr))
		refuse(http.StatusBadRequest, sp.EntityID, "authn_request_signature_invalid", "AuthnRequest signature verification failed")
		return
	}
	// An SP registered as signing its requests (AuthnRequestsSigned in its
	// metadata, or set by an administrator) must sign every one. An unsigned
	// request in its name is exactly what a forged one looks like.
	if sp.RequireSignedAuthnRequests && signed != messageSigned {
		refuse(http.StatusBadRequest, sp.EntityID, "authn_request_unsigned", "AuthnRequest must be signed")
		return
	}

	// The Response goes to the registered ACS URL and nowhere else; a request
	// that names another one is refused.
	if authnReq.AssertionConsumerServiceURL != "" && authnReq.AssertionConsumerServiceURL != sp.ACSURL {
		refuse(http.StatusBadRequest, sp.EntityID, "acs_url_mismatch", "Invalid ACS URL")
		return
	}

	if !s.samlSignOnEnabled() {
		refuse(http.StatusNotFound, sp.EntityID, "saml_idp_disabled", "saml_idp_disabled")
		return
	}

	// A signed message says where it was sent (SAML Bindings 3.4.5.2 and
	// 3.5.5.2), so one signed for another IdP cannot be passed on to this one.
	if (authnReq.Destination == "" && signed == messageSigned) ||
		(authnReq.Destination != "" && !s.isOwnSSOEndpoint(c, authnReq.Destination)) {
		refuse(http.StatusBadRequest, sp.EntityID, "authn_request_wrong_destination", "AuthnRequest is addressed to another endpoint")
		return
	}
	var notOnOrAfter string
	if authnReq.Conditions != nil {
		notOnOrAfter = authnReq.Conditions.NotOnOrAfter
	}
	if ferr := checkAuthnRequestFreshness(authnReq.IssueInstant, notOnOrAfter, time.Now()); ferr != nil {
		refuse(http.StatusBadRequest, sp.EntityID, "authn_request_expired", "AuthnRequest has expired or is not yet valid")
		return
	}
	if !plainText(authnReq.ID, samlMaxRequestID) || strings.ContainsAny(authnReq.ID, " <>&\"'") {
		refuse(http.StatusBadRequest, sp.EntityID, "invalid_authn_request", "Invalid SAMLRequest")
		return
	}
	if !plainText(msg.relayState, samlMaxRelayState) {
		refuse(http.StatusBadRequest, sp.EntityID, "relay_state_invalid", "RelayState is too long or not plain text")
		return
	}
	// Last of the refusals that get a page, so a request refused above does
	// not use up its ID.
	if rerr := s.claimAuthnRequestID(ctx, sp.ID, authnReq.ID); rerr != nil {
		if errors.Is(rerr, errSAMLMessageReplayed) {
			refuse(http.StatusBadRequest, sp.EntityID, "authn_request_replayed", "AuthnRequest has already been used")
			return
		}
		s.logger.Error("Could not record the AuthnRequest ID; refusing rather than accept a possible replay", zap.Error(rerr))
		refuse(http.StatusServiceUnavailable, sp.EntityID, "replay_store_unavailable", "Sign-on is temporarily unavailable")
		return
	}

	// From here the request is genuine enough to answer: a refusal goes to
	// the provider as a SAML status.
	pending := &samlPendingSignOn{
		SPID: sp.ID, EntityID: sp.EntityID,
		RequestID: authnReq.ID, RelayState: msg.relayState,
		ForceAuthn: authnReq.ForceAuthn, IsPassive: authnReq.IsPassive,
	}
	if authnReq.NameIDPolicy != nil {
		pending.NameIDFormat = authnReq.NameIDPolicy.Format
	}
	unknownContext := false
	if rac := authnReq.RequestedAuthnContext; rac != nil {
		// One that names no class asks for something else (a declaration),
		// which is not the same as asking for nothing. The list is kept until
		// the person has signed in, so it is bounded.
		n := len(rac.AuthnContextClassRefs)
		unknownContext = n == 0 || n > samlMaxContextClasses || !plainText(rac.Comparison, samlMaxRequestID)
		for _, class := range rac.AuthnContextClassRefs {
			class = strings.TrimSpace(class)
			unknownContext = unknownContext || !plainText(class, samlMaxRequestID)
			pending.Classes = append(pending.Classes, class)
		}
		pending.Comparison = rac.Comparison
	}
	deny := func(reason, status, detail string) {
		s.denySAMLSignOn(c, sp, pending, "", reason, status, detail)
	}
	switch {
	case authnReq.ProtocolBinding != "" && authnReq.ProtocolBinding != SAMLBindingHTTPPost:
		deny("unsupported_binding", samlStatusRequester, samlStatusUnsupportedBinding)
	case authnReq.Subject != nil:
		// The provider asks about a particular person. Answering with
		// whoever signs in would not be an answer to that.
		deny("subject_not_supported", samlStatusRequester, samlStatusRequestUnsupported)
	case unknownContext:
		deny("authn_context_unsupported", samlStatusResponder, samlStatusNoAuthnContext)
	case !knownNameIDFormat(pending.NameIDFormat):
		deny("name_id_format_unsupported", samlStatusRequester, samlStatusInvalidNameIDPolicy)
	case authnReq.ForceAuthn && authnReq.IsPassive:
		// Sign in again, without showing anything: not possible.
		deny("no_passive", samlStatusResponder, samlStatusNoPassive)
	default:
		s.startSAMLSignOn(c, pending)
	}
}

func knownNameIDFormat(format string) bool {
	switch format {
	case "", NameIDFormatEmail, NameIDFormatPersistent, NameIDFormatTransient, NameIDFormatUnspecified:
		return true
	}
	return false
}

// handleIdPInitiatedSSO is IdP-initiated ("unsolicited") single sign-on:
//
//	GET /saml/idp/sso/unsolicited?sp_entity_id=<SP entity ID>&RelayState=<optional>
//
// There is no AuthnRequest, so there is nothing to answer: the Response
// carries no InResponseTo, which is how a service provider tells an
// unsolicited response from a solicited one. It goes to the ACS URL registered
// for the service provider and nowhere else, and RelayState is passed through
// for the service provider to interpret, as SAML Bindings 3.4.3 says. The
// sign-in is the one an AuthnRequest gets.
func (s *Service) handleIdPInitiatedSSO(c *gin.Context) {
	ctx := c.Request.Context()
	if !s.samlSignOnEnabled() {
		c.JSON(http.StatusNotFound, gin.H{
			"error":             "saml_idp_disabled",
			"error_description": "SAML sign-on is turned off (SAML_IDP_ENABLED).",
		})
		return
	}
	entityID := c.Query("sp_entity_id")
	if entityID == "" {
		s.samlRefuse(c, http.StatusBadRequest, "Missing sp_entity_id parameter")
		return
	}
	found, err := s.getSAMLServiceProviderByEntityID(ctx, entityID)
	var sp *SAMLServiceProvider
	if err == nil {
		sp, err = s.getSAMLServiceProviderByID(ctx, found.ID)
	}
	if err != nil {
		s.logAuditEvent(ctx, "authentication", "saml_idp", "sso_unsolicited", "failure",
			"", c.ClientIP(), entityID, "service_provider", map[string]interface{}{"reason": "unknown_service_provider", "entity_id": entityID})
		s.samlRefuse(c, http.StatusNotFound, "Unknown service provider")
		return
	}
	if !sp.Enabled {
		s.logAuditEvent(ctx, "authentication", "saml_idp", "sso_unsolicited", "failure",
			"", c.ClientIP(), sp.EntityID, "service_provider", map[string]interface{}{"reason": "sp_disabled", "sp_entity_id": sp.EntityID})
		s.samlRefuse(c, http.StatusForbidden, "Service provider is disabled")
		return
	}
	relayState := c.Query("RelayState")
	if !plainText(relayState, samlMaxRelayState) {
		s.samlRefuse(c, http.StatusBadRequest, "RelayState is too long or not plain text")
		return
	}
	s.startSAMLSignOn(c, &samlPendingSignOn{SPID: sp.ID, EntityID: sp.EntityID, RelayState: relayState})
}

// parseAuthnRequestXML parses and validates a decoded SAML AuthnRequest.
func parseAuthnRequestXML(decoded []byte) (*AuthnRequest, error) {
	var req AuthnRequest
	if err := xml.Unmarshal(decoded, &req); err != nil {
		return nil, fmt.Errorf("%w: failed to parse request XML", ErrInvalidAuthnRequest)
	}

	// Validate version
	if req.Version != "2.0" {
		return nil, fmt.Errorf("%w: unsupported SAML version: %s", ErrInvalidAuthnRequest, req.Version)
	}

	// Validate required fields
	if req.ID == "" {
		return nil, fmt.Errorf("%w: missing ID", ErrInvalidAuthnRequest)
	}
	if req.Issuer == "" {
		return nil, fmt.Errorf("%w: missing Issuer", ErrInvalidAuthnRequest)
	}

	return &req, nil
}

// getUserRoles fetches the names of the roles a user holds now: a role whose
// window has ended (v223) is not asserted, as it is not in an OAuth token.
func (s *Service) getUserRoles(ctx context.Context, userID string) []string {
	org, err := orgctx.From(ctx)
	if err != nil {
		return nil
	}
	rows, err := s.db.Pool.Query(ctx, `
		SELECT DISTINCT r.name
		FROM roles r
		INNER JOIN user_roles ur ON ur.role_id = r.id
		WHERE ur.user_id = $1 AND ur.org_id = $2
		AND (ur.expires_at IS NULL OR ur.expires_at > NOW())
	`, userID, org.ID)
	if err != nil {
		return nil
	}
	defer rows.Close()

	var roles []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err == nil {
			roles = append(roles, name)
		}
	}
	return roles
}

// getUserGroups fetches group names for a user
func (s *Service) getUserGroups(ctx context.Context, userID string) []string {
	org, err := orgctx.From(ctx)
	if err != nil {
		return nil
	}
	rows, err := s.db.Pool.Query(ctx, `
		SELECT DISTINCT g.name
		FROM groups g
		INNER JOIN group_memberships ug ON ug.group_id = g.id
		WHERE ug.user_id = $1 AND g.org_id = $2
		AND (ug.expires_at IS NULL OR ug.expires_at > NOW())
	`, userID, org.ID)
	if err != nil {
		return nil
	}
	defer rows.Close()

	var groups []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err == nil {
			groups = append(groups, name)
		}
	}
	return groups
}

// buildSAMLResponseForUser creates a SAML Response for a user. It also returns
// the resolved NameID and NameID format so the SSO success path can record the
// SAML session for SLO without duplicating the resolution logic.
func (s *Service) buildSAMLResponseForUser(user *SAMLUser, sp *SAMLServiceProvider, authnReq *AuthnRequest) (samlResponse, nameID, nameIDFormat string, err error) {
	// Determine NameID format and value
	nameIDFormat = getNameIDFormat(authnReq.NameIDPolicy)
	if sp.NameIDFormat != "" {
		nameIDFormat = sp.NameIDFormat
	}

	nameID = user.Email
	switch nameIDFormat {
	case NameIDFormatPersistent:
		nameID = user.ID
	case NameIDFormatTransient:
		// Generate a transient ID - should be stored and consistent for the SP-user pair
		nameID = generateTransientID()
	}

	// Build attributes with mappings
	attributes := s.buildUserAttributes(user, sp)

	// Build the response
	builder := s.NewSAMLResponseBuilder()
	builder.SetRequest(authnReq.ID, sp.ACSURL)
	builder.SetIssuer(s.issuer)
	builder.SetAudience(sp.EntityID)
	builder.SetSubject(nameID, nameIDFormat)
	builder.SetAttributes(attributes)
	if user.SessionIndex != "" {
		builder.SetSessionIndex(user.SessionIndex)
	}
	if !user.AuthnInstant.IsZero() {
		builder.authnInstant = user.AuthnInstant.UTC()
	}
	if user.AuthnContextClass != "" {
		builder.authnContext = user.AuthnContextClass
	}
	if sp.EncryptionEnabled {
		// Fail closed: an SP that asked for encrypted assertions must never
		// receive a plaintext one because its certificate could not be read.
		cert, cerr := sp.assertionEncryptionCert()
		if cerr != nil {
			err = cerr
			return
		}
		builder.SetEncryptionCertificate(cert)
	}

	samlResponse, err = builder.Build()
	return
}

// buildUserAttributes creates SAML attributes from user data with SP mappings
func (s *Service) buildUserAttributes(user *SAMLUser, sp *SAMLServiceProvider) []SAMLAttribute {
	baseAttributes := []struct {
		name   string
		values []string
	}{
		{"email", []string{user.Email}},
		{"firstName", []string{user.FirstName}},
		{"lastName", []string{user.LastName}},
		{"displayName", []string{user.DisplayName}},
	}

	// Add groups
	if len(user.Groups) > 0 {
		baseAttributes = append(baseAttributes, struct {
			name   string
			values []string
		}{"groups", user.Groups})
	}

	// Add roles
	if len(user.Roles) > 0 {
		baseAttributes = append(baseAttributes, struct {
			name   string
			values []string
		}{"roles", user.Roles})
	}

	// Apply attribute mappings
	attrs := make([]SAMLAttribute, 0, len(baseAttributes))
	for _, attr := range baseAttributes {
		name := attr.name
		// Check if SP has a custom mapping
		if sp.AttributeMappings != nil {
			if mappedName, ok := sp.AttributeMappings[attr.name]; ok {
				name = mappedName
			}
		}

		attrs = append(attrs, SAMLAttribute{
			Name:       name,
			NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:basic",
			Values:     attr.values,
		})
	}

	return attrs
}

// getNameIDFormat extracts the NameID format from a NameIDPolicy
func getNameIDFormat(policy *NameIDPolicy) string {
	if policy == nil || policy.Format == "" {
		return NameIDFormatEmail
	}
	return policy.Format
}

// generateTransientID creates a transient NameID.
//
// It must be unpredictable and unlinkable ACROSS assertions: that is what
// urn:oasis:names:tc:SAML:2.0:nameid-format:transient means, and an SP or a
// pair of colluding SPs relying on that property is the reason an
// administrator picks it. This used to return sha256(userID|spEntityID) —
// stable for the life of the account, so every assertion carried the same
// identifier and the format's one guarantee was false while the metadata
// advertised it. A stable pairwise identifier is what
// nameid-format:persistent is for; if that is what an SP wants, configure that
// format instead of this one.
//
// The user and SP are no longer inputs at all: taking them would invite the
// same mistake back.
func generateTransientID() string {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand failing is not recoverable into a weaker identifier:
		// a predictable "transient" NameID is the defect this replaced.
		panic("saml: transient NameID requires crypto/rand: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// generateRandomToken generates a cryptographically random token
func generateRandomToken(length int) string {
	b := make([]byte, length)
	if _, err := rand.Read(b); err != nil {
		// Fallback
		return uuid.New().String() + uuid.New().String()
	}
	return base64.RawURLEncoding.EncodeToString(b)[:length]
}

// deflateAndEncode compresses data with deflate and base64 encodes it
func deflateAndEncode(data []byte) (string, error) {
	var buf strings.Builder
	w, err := flate.NewWriter(&buf, flate.BestCompression)
	if err != nil {
		return "", err
	}

	if _, err := w.Write(data); err != nil {
		w.Close()
		return "", err
	}

	if err := w.Close(); err != nil {
		return "", err
	}

	return base64.StdEncoding.EncodeToString([]byte(buf.String())), nil
}

// inflateAndDecode decodes base64 and decompresses deflate data
func inflateAndDecode(data string) ([]byte, error) {
	decoded, err := base64.StdEncoding.DecodeString(data)
	if err != nil {
		return nil, err
	}

	reader := flate.NewReader(strings.NewReader(string(decoded)))
	defer reader.Close()

	out, err := io.ReadAll(io.LimitReader(reader, maxSAMLMessage+1))
	if err != nil {
		return nil, err
	}
	if len(out) > maxSAMLMessage {
		return nil, errSAMLMessageTooLarge
	}
	return out, nil
}

// maxSAMLMessage bounds a message once inflated. Deflate reaches about 1000:1,
// so the size of the request does not bound it; real messages are a few KB.
const maxSAMLMessage = 1 << 20

var errSAMLMessageTooLarge = errors.New("SAML message is larger than 1 MiB")

// getBaseURL returns the base URL from the request
func (s *Service) getBaseURL(c *gin.Context) string {
	scheme := "http"
	if c.Request.TLS != nil || c.GetHeader("X-Forwarded-Proto") == "https" {
		scheme = "https"
	}
	host := c.GetHeader("X-Forwarded-Host")
	if host == "" {
		host = c.Request.Host
	}
	return fmt.Sprintf("%s://%s", scheme, host)
}

// IdPSAMLResponse represents a SAML Response issued by the IdP
type IdPSAMLResponse struct {
	XMLName      xml.Name     `xml:"samlp:Response"`
	XMLNS        string       `xml:"xmlns:samlp,attr"`
	XMLNSSAML    string       `xml:"xmlns:saml,attr"`
	ID           string       `xml:"ID,attr"`
	Version      string       `xml:"Version,attr"`
	IssueInstant string       `xml:"IssueInstant,attr"`
	Destination  string       `xml:"Destination,attr"`
	InResponseTo string       `xml:"InResponseTo,attr,omitempty"`
	Issuer       IdPIssuer    `xml:"saml:Issuer"`
	Status       IdPStatus    `xml:"samlp:Status"`
	Assertion    IdPAssertion `xml:"saml:Assertion"`
}

// IdPIssuer is the Issuer element
type IdPIssuer struct {
	XMLName xml.Name `xml:"saml:Issuer"`
	Value   string   `xml:",chardata"`
}

// IdPStatus is the SAML response status
type IdPStatus struct {
	XMLName    xml.Name      `xml:"samlp:Status"`
	StatusCode IdPStatusCode `xml:"samlp:StatusCode"`
}

// IdPStatusCode is the status code element
type IdPStatusCode struct {
	XMLName xml.Name `xml:"samlp:StatusCode"`
	Value   string   `xml:"Value,attr"`
}

// IdPAssertion represents a SAML Assertion. It declares every namespace prefix
// it uses itself -- saml, and xs and xsi for the attribute value types -- so
// that it is well-formed on its own: it is canonicalized on its own when it is
// signed, and decrypted and parsed on its own when it is encrypted. The xsi
// declaration used to be missing, so every assertion that carried an
// attribute failed to sign.
type IdPAssertion struct {
	XMLName            xml.Name              `xml:"saml:Assertion"`
	XMLNS              string                `xml:"xmlns:saml,attr"`
	XMLNSXS            string                `xml:"xmlns:xs,attr"`
	XMLNSXSI           string                `xml:"xmlns:xsi,attr"`
	ID                 string                `xml:"ID,attr"`
	Version            string                `xml:"Version,attr"`
	IssueInstant       string                `xml:"IssueInstant,attr"`
	Issuer             IdPIssuer             `xml:"saml:Issuer"`
	Subject            IdPSubject            `xml:"saml:Subject"`
	Conditions         IdPConditions         `xml:"saml:Conditions"`
	AuthnStatement     IdPAuthnStatement     `xml:"saml:AuthnStatement"`
	AttributeStatement IdPAttributeStatement `xml:"saml:AttributeStatement"`
}

// IdPSubject contains subject details
type IdPSubject struct {
	XMLName             xml.Name               `xml:"saml:Subject"`
	NameID              IdPNameID              `xml:"saml:NameID"`
	SubjectConfirmation IdPSubjectConfirmation `xml:"saml:SubjectConfirmation"`
}

// IdPNameID is the NameID element
type IdPNameID struct {
	XMLName xml.Name `xml:"saml:NameID"`
	Format  string   `xml:"Format,attr"`
	Value   string   `xml:",chardata"`
}

// IdPSubjectConfirmation specifies confirmation method
type IdPSubjectConfirmation struct {
	XMLName                 xml.Name                   `xml:"saml:SubjectConfirmation"`
	Method                  string                     `xml:"Method,attr"`
	SubjectConfirmationData IdPSubjectConfirmationData `xml:"saml:SubjectConfirmationData"`
}

// IdPSubjectConfirmationData has confirmation data
type IdPSubjectConfirmationData struct {
	XMLName      xml.Name `xml:"saml:SubjectConfirmationData"`
	NotOnOrAfter string   `xml:"NotOnOrAfter,attr"`
	Recipient    string   `xml:"Recipient,attr"`
	InResponseTo string   `xml:"InResponseTo,attr,omitempty"`
}

// IdPConditions contains assertion conditions
type IdPConditions struct {
	XMLName             xml.Name               `xml:"saml:Conditions"`
	NotBefore           string                 `xml:"NotBefore,attr"`
	NotOnOrAfter        string                 `xml:"NotOnOrAfter,attr"`
	AudienceRestriction IdPAudienceRestriction `xml:"saml:AudienceRestriction"`
}

// IdPAudienceRestriction restricts audience
type IdPAudienceRestriction struct {
	XMLName  xml.Name `xml:"saml:AudienceRestriction"`
	Audience string   `xml:"saml:Audience"`
}

// IdPAuthnStatement describes authentication event
type IdPAuthnStatement struct {
	XMLName      xml.Name        `xml:"saml:AuthnStatement"`
	AuthnInstant string          `xml:"AuthnInstant,attr"`
	SessionIndex string          `xml:"SessionIndex,attr"`
	AuthnContext IdPAuthnContext `xml:"saml:AuthnContext"`
}

// IdPAuthnContext describes authn context class
type IdPAuthnContext struct {
	XMLName              xml.Name `xml:"saml:AuthnContext"`
	AuthnContextClassRef string   `xml:"saml:AuthnContextClassRef"`
}

// IdPAttributeStatement holds user attributes
type IdPAttributeStatement struct {
	XMLName    xml.Name       `xml:"saml:AttributeStatement"`
	Attributes []IdPAttribute `xml:"saml:Attribute"`
}

// IdPAttribute is a single SAML attribute
type IdPAttribute struct {
	XMLName    xml.Name            `xml:"saml:Attribute"`
	Name       string              `xml:"Name,attr"`
	NameFormat string              `xml:"NameFormat,attr"`
	Values     []IdPAttributeValue `xml:"saml:AttributeValue"`
}

// IdPAttributeValue is an attribute value
type IdPAttributeValue struct {
	XMLName xml.Name `xml:"saml:AttributeValue"`
	Type    string   `xml:"xsi:type,attr,omitempty"`
	Value   string   `xml:",chardata"`
}

// IdPSignatureXML represents an XML Signature (for SAML signature validation)
type IdPSignatureXML struct {
	XMLName        xml.Name      `xml:"ds:Signature"`
	XMLNS          string        `xml:"xmlns:ds,attr"`
	ID             string        `xml:"ID,attr,omitempty"`
	SignedInfo     IdPSignedInfo `xml:"ds:SignedInfo"`
	SignatureValue string        `xml:"ds:SignatureValue"`
	KeyInfo        *IdPKeyInfo   `xml:"ds:KeyInfo,omitempty"`
}

// IdPSignedInfo contains the signed information
type IdPSignedInfo struct {
	XMLName                xml.Name     `xml:"ds:SignedInfo"`
	CanonicalizationMethod IdPAlgorithm `xml:"ds:CanonicalizationMethod"`
	SignatureMethod        IdPAlgorithm `xml:"ds:SignatureMethod"`
	Reference              IdPReference `xml:"ds:Reference"`
}

// IdPAlgorithm represents a SAML signature algorithm element. This type is
// embedded as CanonicalizationMethod, SignatureMethod, and DigestMethod
// fields — the element name comes from the parent field's xml tag, so the
// type intentionally has no XMLName (an XMLName would override every use
// site and produce three identical <ds:CanonicalizationMethod> elements,
// invalidating the signed XML).
type IdPAlgorithm struct {
	Algorithm string `xml:"Algorithm,attr"`
}

// IdPReference represents a signature reference
type IdPReference struct {
	XMLName      xml.Name      `xml:"ds:Reference"`
	URI          string        `xml:"URI,attr"`
	Transforms   IdPTransforms `xml:"ds:Transforms"`
	DigestMethod IdPAlgorithm  `xml:"ds:DigestMethod"`
	DigestValue  string        `xml:"ds:DigestValue"`
}

// IdPTransforms contains transformation steps
type IdPTransforms struct {
	XMLName   xml.Name       `xml:"ds:Transforms"`
	Transform []IdPTransform `xml:"ds:Transform"`
}

// IdPTransform represents a single transform
type IdPTransform struct {
	XMLName   xml.Name `xml:"ds:Transform"`
	Algorithm string   `xml:"Algorithm,attr"`
}

// logAuditEvent records an audit event: it emits a structured application log AND
// persists a row to the audit_events table (async, org-scoped, best-effort) so
// SSO/OAuth/SAML activity is queryable via the audit API and compliance reports.
//
// Call it with the request's context and without a goroutine: the write is
// already in the background, and the context says whose record it is. Without an
// organization the record goes to the default one.
func (s *Service) logAuditEvent(ctx context.Context, eventType, category, action, status string,
	userID, ipAddress, resourceID, resourceType string, metadata map[string]interface{}) {

	if method, outcome, ok := signInMetric(category, action, status); ok {
		metrics.RecordAuthAttempt(method, outcome)
	}

	s.logger.Info("SAML audit event",
		zap.String("event_type", eventType),
		zap.String("category", category),
		zap.String("action", action),
		zap.String("status", status),
		zap.String("user_id", userID),
		zap.String("ip_address", ipAddress),
		zap.String("resource_id", resourceID),
		zap.String("resource_type", resourceType),
		any("metadata", metadata),
	)

	// Persist to audit_events so SSO/OAuth/SAML activity is queryable via the audit
	// API and compliance reports — not just the application log. Best-effort: the org
	// is read synchronously (the write runs on a detached context), and a failure is
	// logged, never surfaced to the caller. Mirrors internal/identity's proven pattern.
	if s.db == nil || s.db.Pool == nil {
		return
	}
	orgID := auditOrgID(ctx)
	args := buildAuditInsertArgs(ctx, eventType, category, action, status, userID, ipAddress, resourceID, resourceType, metadata)
	go func() {
		// The org has to travel on the CONTEXT, not just in the row.
		// audit_events is behind the FORCE-RLS belt, and the pool sets
		// app.org_id at checkout from orgctx -- so on a bare
		// context.Background the setting is empty, the policy's WITH CHECK
		// evaluates to NULL, and Postgres refuses the insert. Every one of
		// these writes was being rejected and the only trace was a WARN,
		// which is why audit_events had taken almost no rows while
		// unified_audit_events (no org_id, no policy) took them all.
		bg, cancel := context.WithTimeout(
			orgctx.With(context.Background(), orgctx.Org{ID: orgID}), 5*time.Second)
		defer cancel()
		if _, err := s.db.Pool.Exec(bg, `
			INSERT INTO audit_events (id, timestamp, event_type, category, action, outcome,
			                          actor_id, actor_type, actor_ip, target_id, target_type,
			                          resource_id, details, org_id)
			VALUES (gen_random_uuid(), NOW(), $1, $2, $3, $4, $5, 'user', $6, $7, $8, $7, $9, $10)
		`, args...); err != nil {
			s.logger.Warn("failed to persist oauth audit event",
				zap.String("event_type", eventType),
				zap.String("action", action),
				zap.Error(err))
		}
	}()
}

// buildAuditInsertArgs resolves the org (default-org fallback when none is on the
// context) and marshals the metadata, returning the positional args for the
// audit_events INSERT in logAuditEvent. Extracted for unit testing the org fallback
// and field mapping without a database.
// auditOrgID resolves the tenant for an audit write. Shared by the row's org_id
// column and by the detached context the write runs on, so the two can never
// disagree -- a row whose org_id differs from app.org_id is refused by the RLS
// policy. The fallback lives in orgctx now, because the unified audit stream
// (v142) needs exactly the same rule and two copies of a default org id is how
// they drift apart.
func auditOrgID(ctx context.Context) string {
	id, _ := orgctx.AuditOrgID(ctx)
	return id
}

func buildAuditInsertArgs(ctx context.Context, eventType, category, action, status,
	userID, ipAddress, resourceID, resourceType string, metadata map[string]interface{}) []interface{} {
	orgID := auditOrgID(ctx)
	detailsJSON, _ := json.Marshal(metadata)
	return []interface{}{eventType, category, action, status, userID, ipAddress, resourceID, resourceType, string(detailsJSON), orgID}
}

// any is a helper for logging arbitrary data
func any(key string, value interface{}) zap.Field {
	return zap.Any(key, value)
}

// RegisterSAMLIdPRoutes registers all SAML IdP routes.
//
// mgmtAuth guards the /api/v1/saml/service-providers management API and is
// ALWAYS required — these endpoints create/modify SAML service providers, so
// they must never be reachable unauthenticated (a nil here is a programmer
// error and intentionally panics at request time). requireAdminRole follows
// it: registering a service provider, or replacing its certificate, decides
// whose requests this IdP answers with the organization's users' assertions,
// and managementStepUp asks for a fresh second factor on those writes.
// The public SAML protocol endpoints under /saml/idp (metadata, SSO, SLO) stay
// unauthenticated by design — they are consumed by relying parties and
// browsers.
func (s *Service) RegisterSAMLIdPRoutes(router *gin.Engine, mgmtAuth gin.HandlerFunc) {
	// IdP endpoints
	idp := router.Group("/saml/idp")
	{
		// IdP Metadata - returns the IdP's metadata XML
		idp.GET("/metadata", s.handleIdPMetadata)

		// Single Sign-On endpoint - receives AuthnRequest from SPs
		idp.GET("/sso", s.handleIdPSSO)
		idp.POST("/sso", s.handleIdPSSO)
		// The browser steps of a sign-on: answered from the session or sent
		// to sign in, and back from signing in (saml_sso.go).
		idp.GET("/sso/continue", s.handleIdPSSOContinue)
		idp.GET("/sso/resume", s.handleIdPSSOResume)

		// IdP-initiated (unsolicited) Single Sign-On to a registered SP
		idp.GET("/sso/unsolicited", s.handleIdPInitiatedSSO)

		// Single Logout endpoint - receives LogoutRequest from SPs
		idp.GET("/slo", s.handleIdPSLO)
		idp.POST("/slo", s.handleIdPSLO)
	}

	// SP management API endpoints — always authenticated, administrators only.
	spAPI := router.Group("/api/v1/saml/service-providers")
	spAPI.Use(mgmtAuth, requireAdminRole, s.managementStepUp())
	{
		// List all SPs with pagination
		spAPI.GET("", s.handleListSAMLServiceProviders)

		// Get a single SP by ID
		spAPI.GET("/:id", s.handleGetSAMLServiceProvider)

		// Create a new SP
		spAPI.POST("", s.handleCreateSAMLServiceProvider)

		// Update an existing SP
		spAPI.PUT("/:id", s.handleUpdateSAMLServiceProvider)

		// Delete an SP
		spAPI.DELETE("/:id", s.handleDeleteSAMLServiceProvider)

		// Rotate SP certificate
		spAPI.POST("/:id/rotate-certificate", s.handleRotateSPCertificate)

		// Import SP from metadata
		spAPI.POST("/import-metadata", s.handleImportSAMLMetadata)
	}
}
