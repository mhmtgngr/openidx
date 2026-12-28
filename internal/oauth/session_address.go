package oauth

import (
	"context"

	"github.com/gin-gonic/gin"

	"github.com/openidx/openidx/internal/common/orgctx"
)

// The "Bind sessions to IP address" setting: a browser session is good only at
// the address it was signed in from. It is asked wherever the browser presents
// something that lasts: the session cookie at /oauth/authorize, and a refresh
// token.
//
// Two kinds of client are not asked. A native client's session follows the
// device, which moves between networks (NativeSession). A confidential client
// refreshes from its own server, whose address says nothing about the person.

// addressAllowed reports whether a session signed in from signedInFrom may be
// used by this request. A session with no recorded address cannot be compared
// and is allowed.
func (s *Service) addressAllowed(c *gin.Context, clientID, sessionID, userID, signedInFrom string) bool {
	if signedInFrom == "" || signedInFrom == c.ClientIP() {
		return true
	}
	ctx := c.Request.Context()
	if !s.getEffectiveSessionPolicy(ctx, clientID).BindSessionToIP {
		return true
	}
	s.logAuditEvent(ctx, "authentication", "security", "session_address_changed", "failure",
		userID, c.ClientIP(), userID, "user",
		map[string]interface{}{"client_id": clientID, "session_id": sessionID, "signed_in_from": signedInFrom})
	return false
}

// refreshAddressAllowed asks addressAllowed about the session a refresh token
// belongs to.
func (s *Service) refreshAddressAllowed(c *gin.Context, client *OAuthClient, sessionID, userID string) (bool, error) {
	if client.Type != "public" || client.NativeSession() {
		return true, nil
	}
	signedInFrom, err := s.sessionAddress(c.Request.Context(), sessionID)
	if err != nil {
		return false, err
	}
	return s.addressAllowed(c, client.ClientID, sessionID, userID, signedInFrom), nil
}

func (s *Service) sessionAddress(ctx context.Context, sessionID string) (string, error) {
	org, err := orgctx.From(ctx)
	if err != nil {
		return "", err
	}
	var address string
	err = s.db.Pool.QueryRow(ctx,
		`SELECT COALESCE(ip_address, '') FROM sessions WHERE id = $1::uuid AND org_id = $2`,
		sessionID, org.ID).Scan(&address)
	return address, err
}
