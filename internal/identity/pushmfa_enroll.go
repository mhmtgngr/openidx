// Package identity - QR-based self-enrollment for the push authenticator.
//
// This is the "scan a QR and register this phone" flow, the way Microsoft /
// Google Authenticator bind a device. The signed-in user (admin console or the
// mobile app's account screen) asks the server for a short-lived enrollment
// ticket; the server returns a QR payload. The authenticator app scans it and
// posts its own push token back with the ticket, and the server binds that
// device to the user — no separate mobile login required, because possession of
// the freshly-minted, single-use, short-TTL ticket (shown only on the already-
// authenticated user's screen) is the proof.
//
// The access-service mints the same kind of ticket at agent-enrollment time (see
// internal/common/pushenroll), so a freshly-enrolled device auto-registers as a
// push approver without a second login. Both paths converge on
// CompletePushEnrollment below.
package identity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/common/pushenroll"

	"go.uber.org/zap"
)

// PushEnrollmentTicket is what StartPushEnrollment returns. QRPayload is the
// string the console renders as a QR code; the authenticator scans it, reads the
// enrollment_token, and calls CompletePushEnrollment.
type PushEnrollmentTicket struct {
	EnrollmentToken string `json:"enrollment_token"`
	ExpiresInSecond int    `json:"expires_in"`
	QRPayload       string `json:"qr_payload"`
}

// errPushEnrollNoIssuer is returned when there is no public issuer URL to put
// in the enrollment QR.
var errPushEnrollNoIssuer = errors.New("push enrollment needs OAUTH_ISSUER, the public URL phones call back to")

// pushEnrollQRPayload is the JSON encoded into the QR the phone scans. The app
// recognizes type "openidx-push-enroll", connects to api_base, and completes
// enrollment with token. account is a human label for the confirmation screen.
type pushEnrollQRPayload struct {
	Type    string `json:"type"`
	APIBase string `json:"api_base"`
	Token   string `json:"token"`
	Account string `json:"account"`
	Issuer  string `json:"issuer"`
}

// StartPushEnrollment mints a single-use, short-lived enrollment ticket for the
// authenticated user and returns the QR payload the authenticator app scans.
func (s *Service) StartPushEnrollment(ctx context.Context, userID string) (*PushEnrollmentTicket, error) {
	// The phone calls back to this deployment's public issuer. Without one there
	// is nowhere safe to send it: a built-in fallback would hand the enrollment
	// token and the account name to some other deployment. Checked first, so no
	// ticket is minted for a QR that could never be used.
	if s.cfg == nil || s.cfg.OAuthIssuer == "" {
		return nil, errPushEnrollNoIssuer
	}
	if s.redis == nil {
		return nil, fmt.Errorf("enrollment temporarily unavailable")
	}
	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, err
	}

	// Resolve a friendly account label (email/username) for the QR/confirmation.
	var account string
	// $1 was used both as a text fallback inside COALESCE and compared with
	// the uuid id, so it resolved to text and `id = $1` had no operator. The
	// Go below already supplies the fallback.
	_ = s.db.Pool.QueryRow(ctx,
		`SELECT COALESCE(NULLIF(email,''), username, '') FROM users WHERE id = $1 AND org_id = $2`,
		userID, org.ID).Scan(&account)
	if account == "" {
		account = userID
	}

	token, err := pushenroll.Mint(ctx, s.redis.Client,
		pushenroll.TicketData{UserID: userID, OrgID: org.ID}, pushenroll.DefaultTTL)
	if err != nil {
		return nil, err
	}

	apiBase := s.cfg.OAuthIssuer
	payload, _ := json.Marshal(pushEnrollQRPayload{
		Type:    "openidx-push-enroll",
		APIBase: apiBase,
		Token:   token,
		Account: account,
		Issuer:  "OpenIDX",
	})

	return &PushEnrollmentTicket{
		EnrollmentToken: token,
		ExpiresInSecond: int(pushenroll.DefaultTTL.Seconds()),
		QRPayload:       string(payload),
	}, nil
}

// errAgentTicketAddsFactor refuses a device-enrollment ticket that would add a
// second factor to an account that already has one.
var errAgentTicketAddsFactor = errors.New("this account already has a second factor: add the phone from Push Devices, which asks for your password")

// CompletePushEnrollment validates an enrollment ticket and binds the presented
// device to the ticket's user. The ticket is consumed (single-use). The caller
// need not be authenticated as the user — the ticket is the authorization — but
// the org context must match the ticket's org so a ticket minted for one tenant
// cannot register a device under another.
//
// When the ticket came from a device enrollment it also carries the enrolled
// agent's identity and its server-verified auto-trust decision, so the resulting
// push device is linked to that agent and inherits its trust.
func (s *Service) CompletePushEnrollment(ctx context.Context, token string, enrollment *PushMFAEnrollment, ipAddress string) (*PushMFADevice, error) {
	if s.redis == nil {
		return nil, fmt.Errorf("enrollment temporarily unavailable")
	}
	if token == "" {
		return nil, fmt.Errorf("enrollment token is required")
	}

	ticket, err := pushenroll.Peek(ctx, s.redis.Client, token)
	if err != nil {
		return nil, err
	}

	// The request context must be scoped to the same org the ticket was minted
	// for; otherwise the RLS-scoped device insert would land in the wrong tenant
	// (or be blocked). This keeps enrollment tenant-safe.
	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, err
	}
	if ticket.OrgID != "" && ticket.OrgID != org.ID {
		return nil, fmt.Errorf("enrollment ticket does not match this organization")
	}

	// Consume the ticket first (single-use) so a replay can't double-register.
	if delErr := pushenroll.Consume(ctx, s.redis.Client, token); delErr != nil {
		s.logger.Warn("failed to delete consumed push enrollment ticket", zap.Error(delErr))
	}

	// A ticket from an agent enrollment was minted by the access service for a
	// bearer token alone: POST /agent/enroll/session asks the account holder
	// for nothing more. So it may bind the account's first factor, as the
	// self-service routes may without proof, or re-register a phone the account
	// already has, and no more. A phone joining an account that has a second
	// factor is added from the start route, which asks for the password
	// (factor_proof.go).
	// Such a ticket also gets a device secret only for the account's first
	// factor.
	noSecret := false
	if ticket.AgentID != "" || ticket.EnrollmentSessionID != "" {
		has, err := s.hasSecondFactor(ctx, ticket.UserID)
		if err != nil {
			return nil, fmt.Errorf("enrollment temporarily unavailable")
		}
		noSecret = has
		if has {
			existing, _ := s.getPushDeviceByToken(ctx, enrollment.DeviceToken)
			if existing == nil || existing.UserID != ticket.UserID {
				return nil, errAgentTicketAddsFactor
			}
		}
	}

	device, err := s.registerPushMFADevice(ctx, ticket.UserID, enrollment, ipAddress, PushDeviceLink{
		Trusted:             ticket.Trusted,
		AgentID:             ticket.AgentID,
		DeviceID:            ticket.DeviceID,
		EnrollmentSessionID: ticket.EnrollmentSessionID,
		NoSecret:            noSecret,
	})
	if err != nil {
		return nil, err
	}
	return device, nil
}
