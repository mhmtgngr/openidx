package oauth

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/openidx/openidx/internal/common/orgctx"
)

// stepUpKeyVerification runs before POST /oauth/stepup-verify. A session whose
// only factor was a security key steps up with that kind of key only when the
// authenticator verified the person (PIN or biometric): another touch of the
// same key is not a second factor. A session whose only factor was a phone does
// not step up by push, which that phone answers.
//
// The flag read here is inside the signed authenticator data, so the handler's
// signature check is what makes it true.
func (s *Service) stepUpKeyVerification() gin.HandlerFunc {
	return func(c *gin.Context) {
		raw, err := io.ReadAll(c.Request.Body)
		if err != nil {
			c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "error_description": "invalid request body"})
			return
		}
		c.Request.Body = io.NopCloser(bytes.NewReader(raw))

		var req struct {
			ChallengeID string `json:"challenge_id"`
			Method      string `json:"method"`
			Code        string `json:"code"`
		}
		// Decoded as the handler's binding decodes it: the first JSON value.
		if json.NewDecoder(bytes.NewReader(raw)).Decode(&req) != nil ||
			(req.Method != "webauthn" && req.Method != "push") {
			c.Next()
			return
		}

		ctx := c.Request.Context()
		org, err := orgctx.From(ctx)
		if err != nil {
			c.Next() // the handler refuses a request with no organization
			return
		}
		var methods []string
		err = s.db.Pool.QueryRow(ctx, `
			SELECT COALESCE(s.auth_methods, '{}')
			  FROM stepup_challenges ch
			  JOIN sessions s ON s.id::text = ch.session_id AND s.org_id = ch.org_id
			 WHERE ch.id = $1 AND ch.org_id = $2 AND ch.user_id = $3`,
			req.ChallengeID, org.ID, c.GetString("user_id")).Scan(&methods)
		var pgErr *pgconn.PgError
		switch {
		case errors.Is(err, pgx.ErrNoRows), errors.As(err, &pgErr) && pgErr.Code == "22P02":
			c.Next() // no such challenge: the handler says so
			return
		case err != nil:
			writeServerOrUnavailable(c, err)
			c.Abort()
			return
		}
		factor := keyOnlyFactor(methods)
		if req.Method == "push" && factor == "swk" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"error":             "invalid_mfa_code",
				"error_description": "Your phone is how you signed in. Use another method.",
			})
			return
		}
		if req.Method != "webauthn" || factor != "hwk" {
			c.Next()
			return
		}
		parsed, err := protocol.ParseCredentialRequestResponseBody(strings.NewReader(req.Code))
		if err != nil || !parsed.Response.AuthenticatorData.Flags.HasUserVerified() {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"error":             "invalid_mfa_code",
				"error_description": "This key did not check your PIN or biometric, and it is how you signed in. Use another method.",
			})
			return
		}
		c.Next()
	}
}
