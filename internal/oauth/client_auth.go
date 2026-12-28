package oauth

import (
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"
)

// Client authentication at the token endpoint.
//
// Discovery advertises both client_secret_post and client_secret_basic
// (token_endpoint_auth_methods_supported), but nothing ever parsed an
// Authorization: Basic header — every handler read client_id/client_secret from
// the form body only. A client following the advertised capability, or simply
// following RFC 6749 §2.3.1's "the authorization server MUST support the HTTP
// Basic authentication scheme", was rejected with invalid_client. That is the
// exact failure mode the codebase's own rule ("advertised = working") exists to
// prevent.

// clientCredentials extracts the client id and secret from a token-endpoint
// request, preferring the Authorization: Basic header over the form body.
//
// The second return value reports whether the request is well-formed. It is
// false only when the client used both mechanisms at once, which RFC 6749
// §2.3.1 forbids ("The client MUST NOT use more than one authentication method
// in each request") and which would otherwise leave the server silently
// choosing between two different credentials.
func clientCredentials(c *gin.Context) (id, secret string, ok bool) {
	basicID, basicSecret, hasBasic := basicClientAuth(c)
	formID, formSecret := c.PostForm("client_id"), c.PostForm("client_secret")

	if hasBasic {
		// A form client_id that merely repeats the Basic one is harmless and
		// common; a second *secret*, or a conflicting id, is the ambiguity the
		// RFC forbids.
		if formSecret != "" || (formID != "" && formID != basicID) {
			return "", "", false
		}
		return basicID, basicSecret, true
	}
	return formID, formSecret, true
}

// basicClientAuth decodes an Authorization: Basic header per RFC 6749 §2.3.1.
//
// The id and secret are form-urlencoded before base64 encoding, so they must be
// decoded on the way back out — a secret containing '+' or '%' is otherwise
// silently mangled into a mismatch that looks like a wrong password.
func basicClientAuth(c *gin.Context) (id, secret string, ok bool) {
	header := c.GetHeader("Authorization")
	const prefix = "Basic "
	if len(header) <= len(prefix) || !strings.EqualFold(header[:len(prefix)], prefix) {
		return "", "", false
	}

	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(header[len(prefix):]))
	if err != nil {
		return "", "", false
	}

	name, pass, found := strings.Cut(string(raw), ":")
	if !found {
		return "", "", false
	}

	decodedName, err := url.QueryUnescape(name)
	if err != nil {
		return "", "", false
	}
	decodedPass, err := url.QueryUnescape(pass)
	if err != nil {
		return "", "", false
	}
	if decodedName == "" {
		return "", "", false
	}
	return decodedName, decodedPass, true
}

// errTwoClientAuthMethods and errClientNotAuthenticated are the two ways
// authenticateConfidentialClient refuses a caller; writeClientAuthError maps
// them to their RFC 6749 §5.2 answers. Any other error is a lookup that could
// not be made.
var (
	errTwoClientAuthMethods   = errors.New("use only one client authentication method")
	errClientNotAuthenticated = errors.New("client authentication failed")
)

// isConfidential reports whether this client can authenticate at the token
// endpoint (RFC 6749 §2.1): it holds a secret, and it was not registered as a
// client that cannot keep one. Dynamic registration and the seeds name such a
// client "public"; the console's application types are web, native and
// service, and it describes native -- a mobile or desktop application -- as a
// public client with PKCE, although the management API mints it a secret like
// the others. A secret shipped inside an application proves nothing about who
// is calling.
func (c *OAuthClient) isConfidential() bool {
	if c == nil || c.ClientSecret == "" {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(c.Type)) {
	case "public", "native":
		return false
	}
	return true
}

// secretAccepted reports whether the presented secret lets the caller act as
// this client in a grant that public clients may use too. A client that must
// keep a secret has to present it; one that cannot keep a secret proves itself
// with PKCE instead.
func (c *OAuthClient) secretAccepted(presented string) bool {
	if !c.isConfidential() && c.Type != "confidential" {
		return true
	}
	return c.ClientSecret != "" && c.secretMatches(presented)
}

// mayRedeemCode is secretAccepted for an authorization code. The console mints
// a secret for every application, single-page ones registered as "web"
// included, and those redeem their codes with PKCE and no secret. That stays
// possible: the verifier proves the caller began this sign-in. A wrong secret
// is refused either way, and so is a code with neither secret nor PKCE.
func (c *OAuthClient) mayRedeemCode(presented string, pkce bool) bool {
	if pkce && presented == "" && c.Type != "confidential" {
		return true
	}
	return c.secretAccepted(presented)
}

// authenticateConfidentialClient authenticates the caller of a grant that only
// a confidential client may use: token exchange, which mints a user's token
// for an audience, and client credentials, which mints one for the client
// itself (RFC 6749 §4.4). The caller must name a confidential client of the
// request's organization and present its secret by exactly one method.
//
// Token exchange used to check the secret of a client whose type was the
// literal "confidential" and nothing else, and client credentials compared
// the stored secret with the presented one whatever the client was. Either
// way a public client, whose client_id is no secret, was authenticated by
// naming it.
func (s *Service) authenticateConfidentialClient(c *gin.Context) (*OAuthClient, error) {
	id, secret, ok := clientCredentials(c)
	if !ok {
		return nil, errTwoClientAuthMethods
	}
	if id == "" || secret == "" {
		return nil, errClientNotAuthenticated
	}
	client, err := s.GetClient(c.Request.Context(), id)
	if errors.Is(err, ErrOAuthClientNotFound) {
		return nil, errClientNotAuthenticated
	}
	if err != nil {
		return nil, err
	}
	if !client.isConfidential() || !client.secretMatches(secret) {
		return nil, errClientNotAuthenticated
	}
	return client, nil
}

// writeClientAuthError answers a caller authenticateConfidentialClient refused.
func (s *Service) writeClientAuthError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, errTwoClientAuthMethods):
		c.JSON(http.StatusBadRequest, gin.H{"error": ErrorInvalidRequest, "error_description": err.Error()})
	case errors.Is(err, errClientNotAuthenticated):
		s.auditClientAuthFailure(c)
		c.JSON(http.StatusUnauthorized, gin.H{"error": ErrorInvalidClient, "error_description": err.Error()})
	default:
		writeServerOrUnavailable(c, err)
	}
}

// auditClientAuthFailure records a client that could not prove who it is: a
// wrong secret here is a guess at one, as a wrong password is for a user.
func (s *Service) auditClientAuthFailure(c *gin.Context) {
	clientID, _, _ := clientCredentials(c)
	if len(clientID) > 255 {
		clientID = clientID[:255]
	}
	s.logAuditEvent(c.Request.Context(), "authentication", "security", "client_authentication", "failure",
		"", c.ClientIP(), clientID, "oauth_client", map[string]interface{}{"endpoint": c.FullPath()})
}
