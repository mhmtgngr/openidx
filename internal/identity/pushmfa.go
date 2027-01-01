// Package identity - Push Notification MFA implementation
package identity

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/orgctx"

	"github.com/openidx/openidx/internal/common/logsafe"
	"github.com/openidx/openidx/internal/common/netutil"
)

// pushClient calls Google's and Apple's push services. The person is waiting at
// the sign-in page while it does.
var pushClient = &http.Client{CheckRedirect: netutil.NoRedirect, Timeout: 10 * time.Second}

// ErrPushMFADisabled is returned when the push factor is exercised on an
// installation that has turned it off. Mirrors ErrSMSMFANotConfigured: refuse
// instead of pretend.
//
// PUSH_MFA_ENABLED (default true) had a struct field, a default and a line in a
// shipped config file, and no line of this codebase read it — so an operator who
// turned push MFA off could still enrol a phone and still be sent a challenge.
// Turning a factor off is a security decision (a compromised push transport, a
// vendor being retired), and it was one the product accepted and discarded.
var ErrPushMFADisabled = errors.New("push MFA is disabled on this installation")

// pushMFAEnabled reports whether the push factor is turned on. A service built
// without a config — the shape most unit tests use — is treated as enabled, so
// this gate refuses only where an operator has actually said to.
func (s *Service) pushMFAEnabled() bool {
	return s.cfg == nil || s.cfg.PushMFA.Enabled
}

// ntfyDeviceTokenPrefix marks a device token minted by the native client for
// the self-hosted ntfy transport rather than by a push provider. The client
// ships no Firebase/APNs SDK (see client/lib/mobile/push_token_service.dart),
// so its token is a stable synthetic id used only to identify the device row.
const ntfyDeviceTokenPrefix = "ntfy:"

// PushMFADevice represents a registered push notification device
type PushMFADevice struct {
	ID          string     `json:"id"`
	UserID      string     `json:"user_id"`
	DeviceToken string     `json:"-"`        // Never expose token in JSON
	Platform    string     `json:"platform"` // ios, android, web
	DeviceName  string     `json:"device_name"`
	DeviceModel string     `json:"device_model,omitempty"`
	OSVersion   string     `json:"os_version,omitempty"`
	AppVersion  string     `json:"app_version,omitempty"`
	Enabled     bool       `json:"enabled"`
	Trusted     bool       `json:"trusted"`
	LastIP      string     `json:"last_ip,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	LastUsedAt  *time.Time `json:"last_used_at,omitempty"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	// Agent linkage (migration v135): set when this push device was auto-
	// registered by a device enrollment, tying it to the enrolled agent so
	// "this approver == this enrolled network device" is queryable. AgentID is
	// also the de-dup key across FCM-token rotation.
	AgentID             string `json:"agent_id,omitempty"`
	DeviceID            string `json:"device_id,omitempty"`
	EnrollmentSessionID string `json:"enrollment_session_id,omitempty"`
	// Liveness (migration v233). LastSeenAt is the last time the device itself
	// proved it was alive: registering, answering a challenge, or a posture
	// report from its linked agent. It is never NULL when read: a row the
	// migration could not backfill reads its last approval, else its creation.
	LastSeenAt *time.Time `json:"last_seen_at,omitempty"`
	// DisabledAt/DisabledReason are set when the system disabled the device:
	// "stale" (the sweep) or "admin" (the console). A device switched off any
	// other way has neither.
	DisabledAt     *time.Time `json:"disabled_at,omitempty"`
	DisabledReason string     `json:"disabled_reason,omitempty"`
	// DeviceSecret is set only on the answer to the registration that issued
	// it (pushmfa_secret.go). No read returns it.
	DeviceSecret string `json:"device_secret,omitempty"`
	// HasDeviceSecret says whether the registration holds one. Its presence
	// also tells a client that this server issues them.
	HasDeviceSecret bool `json:"has_device_secret"`
}

// pushDeviceColumns is the column list every push device read scans, in
// scanPushDevice's order.
const pushDeviceColumns = `id, user_id, device_token, platform, COALESCE(device_name, ''), COALESCE(device_model, ''),
	       COALESCE(os_version, ''), COALESCE(app_version, ''), COALESCE(enabled, false), COALESCE(trusted, false), COALESCE(last_ip, ''),
	       created_at, last_used_at, expires_at,
	       COALESCE(agent_id, ''), COALESCE(device_id, ''),
	       COALESCE(enrollment_session_id::text, ''),
	       COALESCE(last_seen_at, last_used_at, created_at), disabled_at, COALESCE(disabled_reason, ''),
	       secret_hash IS NOT NULL`

// rowScanner is the Scan half of pgx.Row and pgx.Rows.
type rowScanner interface {
	Scan(dest ...interface{}) error
}

func scanPushDevice(row rowScanner) (*PushMFADevice, error) {
	var d PushMFADevice
	if err := row.Scan(
		&d.ID, &d.UserID, &d.DeviceToken, &d.Platform, &d.DeviceName, &d.DeviceModel,
		&d.OSVersion, &d.AppVersion, &d.Enabled, &d.Trusted, &d.LastIP,
		&d.CreatedAt, &d.LastUsedAt, &d.ExpiresAt,
		&d.AgentID, &d.DeviceID, &d.EnrollmentSessionID,
		&d.LastSeenAt, &d.DisabledAt, &d.DisabledReason,
		&d.HasDeviceSecret,
	); err != nil {
		return nil, err
	}
	return &d, nil
}

// PushMFAChallenge represents a push notification challenge
type PushMFAChallenge struct {
	ID            string                 `json:"id"`
	UserID        string                 `json:"user_id"`
	DeviceID      string                 `json:"device_id"`
	ChallengeCode string                 `json:"challenge_code"` // Number matching code
	Status        string                 `json:"status"`         // pending, approved, denied, expired
	SessionInfo   map[string]interface{} `json:"session_info,omitempty"`
	CreatedAt     time.Time              `json:"created_at"`
	ExpiresAt     time.Time              `json:"expires_at"`
	RespondedAt   *time.Time             `json:"responded_at,omitempty"`
	IPAddress     string                 `json:"ip_address,omitempty"`
	UserAgent     string                 `json:"user_agent,omitempty"`
	Location      string                 `json:"location,omitempty"`
	// DeviceProven: the approval presented the device's secret.
	DeviceProven bool `json:"-"`
}

// PushMFAEnrollment represents enrollment request
type PushMFAEnrollment struct {
	DeviceToken string `json:"device_token"`
	Platform    string `json:"platform"`
	DeviceName  string `json:"device_name"`
	DeviceModel string `json:"device_model,omitempty"`
	OSVersion   string `json:"os_version,omitempty"`
	AppVersion  string `json:"app_version,omitempty"`
	// DeviceSecretSupported: the client keeps the secret and presents it to
	// approve. Only then is one issued; an app that ignored it could never
	// approve again.
	DeviceSecretSupported bool `json:"device_secret_supported,omitempty"`
}

// PushMFAChallengeRequest represents challenge creation request
type PushMFAChallengeRequest struct {
	UserID    string `json:"user_id"`
	IPAddress string `json:"ip_address,omitempty"`
	UserAgent string `json:"user_agent,omitempty"`
	Location  string `json:"location,omitempty"`
	// AppName is the application requesting approval (e.g. "Admin Console",
	// "SecureTask"). Shown on the approve screen so the user knows what they're
	// approving — the anti-MFA-fatigue "additional context" pattern.
	AppName string `json:"app_name,omitempty"`
}

// PushMFAChallengeResponse represents challenge response from user
type PushMFAChallengeResponse struct {
	ChallengeID   string `json:"challenge_id"`
	ChallengeCode string `json:"challenge_code"` // User must enter the number they see
	Approved      bool   `json:"approved"`
	// Reported marks a deny as "this wasn't me" — a suspicious-activity signal.
	// Only meaningful when Approved is false.
	Reported bool `json:"reported,omitempty"`
	// DeviceSecret proves the approving device. A deny needs none.
	DeviceSecret string `json:"device_secret,omitempty"`
}

// PushDeviceLink optionally ties a registered push device to an enrolled agent
// and conveys the enrollment's server-verified auto-trust decision. The zero
// value is a plain self-enrolled device (untrusted, no agent linkage).
type PushDeviceLink struct {
	// Trusted marks the push device trusted. It must derive ONLY from a
	// server-verified device-enrollment session, never from client input.
	Trusted             bool
	AgentID             string
	DeviceID            string
	EnrollmentSessionID string
	// NoSecret: the registration rests on a bearer token alone, so it neither
	// issues a device secret nor replaces one.
	NoSecret bool
}

// RegisterPushMFADevice registers a new push notification device (self-enrolled,
// untrusted, no agent linkage).
func (s *Service) RegisterPushMFADevice(ctx context.Context, userID string, enrollment *PushMFAEnrollment, ipAddress string) (*PushMFADevice, error) {
	return s.registerPushMFADevice(ctx, userID, enrollment, ipAddress, PushDeviceLink{})
}

// registerPushMFADevice is the shared implementation. link carries optional
// device-enrollment provenance: when set, the push device is stamped with the
// enrolled agent's identity and may be marked trusted (FastPass convergence —
// the enrolled phone becomes an approver in one step). Re-registering the same
// token updates in place, and trust only ever upgrades (never downgrades).
func (s *Service) registerPushMFADevice(ctx context.Context, userID string, enrollment *PushMFAEnrollment, ipAddress string, link PushDeviceLink) (*PushMFADevice, error) {
	if !s.pushMFAEnabled() {
		return nil, ErrPushMFADisabled
	}

	// Validate platform
	if enrollment.Platform != "ios" && enrollment.Platform != "android" && enrollment.Platform != "web" {
		return nil, fmt.Errorf("invalid platform: must be ios, android, or web")
	}

	// Check if device already exists
	existingDevice, err := s.getPushDeviceByToken(ctx, enrollment.DeviceToken)
	if err == nil && existingDevice != nil {
		// Update existing device
		existingDevice.DeviceName = enrollment.DeviceName
		existingDevice.DeviceModel = enrollment.DeviceModel
		existingDevice.OSVersion = enrollment.OSVersion
		existingDevice.AppVersion = enrollment.AppVersion
		existingDevice.Enabled = true
		existingDevice.LastIP = ipAddress
		// Trust only upgrades; agent linkage is (re)applied when supplied.
		existingDevice.Trusted = existingDevice.Trusted || link.Trusted
		if link.AgentID != "" {
			existingDevice.AgentID = link.AgentID
		}
		if link.DeviceID != "" {
			existingDevice.DeviceID = link.DeviceID
		}
		if link.EnrollmentSessionID != "" {
			existingDevice.EnrollmentSessionID = link.EnrollmentSessionID
		}

		if err := s.updatePushDevice(ctx, existingDevice); err != nil {
			return nil, fmt.Errorf("failed to update device: %w", err)
		}
		// A new secret for the owner only: the lookup is by token, which
		// proves nothing about who is asking. Otherwise the stored one stays,
		// so no registration turns a proven device into an unproven one.
		if existingDevice.UserID == userID && !link.NoSecret && enrollment.DeviceSecretSupported {
			if err := s.issuePushDeviceSecret(ctx, existingDevice); err != nil {
				return nil, err
			}
		}

		s.logger.Info("Push MFA device updated",
			zap.String("user_id", userID),
			zap.String("device_id", existingDevice.ID),
			zap.String("platform", enrollment.Platform),
			zap.Bool("trusted", existingDevice.Trusted),
			zap.String("agent_id", existingDevice.AgentID))

		return existingDevice, nil
	}

	// Create new device
	device := &PushMFADevice{
		ID:                  uuid.New().String(),
		UserID:              userID,
		DeviceToken:         enrollment.DeviceToken,
		Platform:            enrollment.Platform,
		DeviceName:          enrollment.DeviceName,
		DeviceModel:         enrollment.DeviceModel,
		OSVersion:           enrollment.OSVersion,
		AppVersion:          enrollment.AppVersion,
		Enabled:             true,
		Trusted:             link.Trusted, // only ever true via a server-verified enrollment
		LastIP:              ipAddress,
		CreatedAt:           time.Now(),
		AgentID:             link.AgentID,
		DeviceID:            link.DeviceID,
		EnrollmentSessionID: link.EnrollmentSessionID,
	}

	if err := s.storePushDevice(ctx, device); err != nil {
		return nil, fmt.Errorf("failed to store device: %w", err)
	}
	if !link.NoSecret && enrollment.DeviceSecretSupported {
		if err := s.issuePushDeviceSecret(ctx, device); err != nil {
			return nil, err
		}
	}
	s.removeSupersededPushDevices(ctx, device)

	s.logger.Info("Push MFA device registered",
		zap.String("user_id", userID),
		zap.String("device_id", device.ID),
		zap.String("platform", enrollment.Platform),
		zap.Bool("trusted", device.Trusted),
		zap.String("agent_id", device.AgentID))

	return device, nil
}

// issuePushDeviceSecret gives the registration a new secret, replacing any.
func (s *Service) issuePushDeviceSecret(ctx context.Context, device *PushMFADevice) error {
	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}
	secret, hash, err := newPushDeviceSecret()
	if err != nil {
		return err
	}
	if _, err := s.db.Pool.Exec(ctx,
		`UPDATE mfa_push_devices SET secret_hash = $1 WHERE id = $2 AND org_id = $3`,
		hash, device.ID, org.ID); err != nil {
		return fmt.Errorf("failed to store device secret: %w", err)
	}
	device.DeviceSecret, device.HasDeviceSecret = secret, true
	return nil
}

// removeSupersededPushDevices deletes the user's earlier registrations on the
// same platform that never approved anything, once a new install registers.
//
// The native client mints its device token once per install, so a reinstalled
// app registers as a new device and the earlier installs' rows stay behind.
// Nothing can answer a challenge sent to them, yet they kept push on the
// user's list of factors and the newest of them took the challenge. A row that
// has approved a sign-in (last_used_at set) is a real phone and is kept, as is
// one an enrolled agent registered (it is replaced through its agent, not
// here). A new row without a secret does not remove one that has a secret.
// Failure is logged and ignored: the registration itself succeeded.
func (s *Service) removeSupersededPushDevices(ctx context.Context, device *PushMFADevice) {
	org, err := orgctx.From(ctx)
	if err != nil {
		return
	}
	tag, err := s.db.Pool.Exec(ctx, `
		DELETE FROM mfa_push_devices
		WHERE org_id = $1 AND user_id = $2 AND platform = $3 AND id <> $4
		  AND last_used_at IS NULL AND COALESCE(agent_id, '') = ''
		  AND ($5 OR secret_hash IS NULL)`,
		org.ID, device.UserID, device.Platform, device.ID, device.HasDeviceSecret)
	if err != nil {
		s.logger.Warn("could not remove superseded push devices",
			zap.String("user_id", device.UserID), zap.Error(err))
		return
	}
	if n := tag.RowsAffected(); n > 0 {
		s.logger.Info("removed push devices superseded by a new install",
			zap.String("user_id", device.UserID), zap.String("platform", device.Platform),
			zap.String("device_id", device.ID), zap.Int64("removed", n))
	}
}

// CreatePushMFAChallenge creates a new push notification challenge
func (s *Service) CreatePushMFAChallenge(ctx context.Context, request *PushMFAChallengeRequest) (*PushMFAChallenge, error) {
	// Refused before the devices are read, so a user with a phone already
	// enrolled from before the factor was turned off cannot be challenged
	// through it either.
	if !s.pushMFAEnabled() {
		return nil, ErrPushMFADisabled
	}

	// Get user's active devices
	devices, err := s.GetPushMFADevices(ctx, request.UserID)
	if err != nil {
		return nil, fmt.Errorf("failed to get devices: %w", err)
	}

	if len(devices) == 0 {
		return nil, fmt.Errorf("no push MFA devices registered")
	}

	// The challenge goes to the enabled device seen most recently: a phone
	// that answered yesterday rather than whichever install registered last.
	targetDevice := mostRecentlySeenEnabled(devices)

	if targetDevice == nil {
		return nil, fmt.Errorf("no enabled push MFA devices found")
	}

	// Generate random number matching code (2 digits)
	codeNum, err := rand.Int(rand.Reader, big.NewInt(90))
	if err != nil {
		return nil, fmt.Errorf("failed to generate challenge code: %w", err)
	}
	challengeCode := fmt.Sprintf("%02d", codeNum.Int64()+10) // Ensures 2 digits (10-99)

	// Rich approval context (anti-MFA-fatigue). Resolve a human-readable
	// location from the request IP if the risk service is wired and no explicit
	// location was supplied, and stash the requesting app name in session_info.
	location := request.Location
	if location == "" && s.risk != nil && request.IPAddress != "" {
		if geo, gerr := s.risk.GeoIPLookup(ctx, request.IPAddress); gerr == nil && geo != nil {
			switch {
			case geo.City != "" && geo.Country != "":
				location = geo.City + ", " + geo.Country
			case geo.Country != "":
				location = geo.Country
			}
		}
	}
	sessionInfo := map[string]interface{}{}
	if request.AppName != "" {
		sessionInfo["app_name"] = request.AppName
	}

	// Create challenge
	challenge := &PushMFAChallenge{
		ID:            uuid.New().String(),
		UserID:        request.UserID,
		DeviceID:      targetDevice.ID,
		ChallengeCode: challengeCode,
		Status:        "pending",
		SessionInfo:   sessionInfo,
		CreatedAt:     time.Now(),
		ExpiresAt:     time.Now().Add(time.Duration(s.cfg.PushMFA.ChallengeTimeout) * time.Second),
		IPAddress:     request.IPAddress,
		UserAgent:     request.UserAgent,
		Location:      location,
	}

	// Store challenge
	if err := s.storePushChallenge(ctx, challenge); err != nil {
		return nil, fmt.Errorf("failed to store challenge: %w", err)
	}

	// Send push notification via the registered provider (FCM/APNs).
	if err := s.sendPushNotification(ctx, targetDevice, challenge); err != nil {
		s.logger.Error("Failed to send push notification",
			zap.String("challenge_id", challenge.ID),
			zap.Error(err))
		// Don't fail the challenge creation, just log the error
	}

	// Also deliver over the self-hosted ntfy topic the app already subscribes
	// to. This is the always-on, no-FCM/APNs-credentials delivery path: the
	// phone gets a real-time, tappable prompt that deep-links into the approve
	// screen. Best-effort.
	if s.publishChallengeToNtfy(ctx, challenge) {
		s.logger.Info("Push MFA challenge delivered via ntfy",
			zap.String("challenge_id", challenge.ID))
	}

	s.logger.Info("Push MFA challenge created",
		zap.String("user_id", request.UserID),
		zap.String("challenge_id", challenge.ID),
		zap.String("device_id", targetDevice.ID))

	return challenge, nil
}

// VerifyPushMFAChallenge verifies a push MFA challenge response.
//
// callerUserID is the authenticated subject answering the prompt. It is checked
// against the challenge's own user, the device the challenge went to is checked
// for whether it may still approve, and wrong number-matches are counted — see
// pushmfa_approval_gate.go for what each of those three is for.
func (s *Service) VerifyPushMFAChallenge(ctx context.Context, callerUserID string, response *PushMFAChallengeResponse) (bool, error) {
	// Get challenge
	challenge, err := s.getPushChallenge(ctx, response.ChallengeID)
	if err != nil {
		return false, fmt.Errorf("challenge not found: %w", err)
	}

	// The prompt is this user's to answer. Checked before status and expiry so
	// that a stranger holding a challenge id learns nothing about it.
	if err := pushChallengeBelongsTo(challenge, callerUserID); err != nil {
		s.logger.Warn("SECURITY: push MFA challenge answered by another user",
			zap.String("challenge_id", logsafe.Clean(challenge.ID)),
			zap.String("challenge_user_id", logsafe.Clean(challenge.UserID)),
			zap.String("caller_user_id", logsafe.Clean(callerUserID)))
		return false, err
	}

	// Check if already responded
	if challenge.Status != "pending" {
		return false, fmt.Errorf("challenge already responded: %s", challenge.Status)
	}

	// Check expiry
	if time.Now().After(challenge.ExpiresAt) {
		challenge.Status = "expired"
		s.updatePushChallenge(ctx, challenge)
		return false, fmt.Errorf("challenge expired")
	}

	// Verify challenge code (number matching) — required only to APPROVE. A user
	// denying a prompt they don't recognize must not be forced to type a number
	// they were never shown (the GET response redacts it); requiring it would
	// make "deny suspicious" impossible and push users toward blind approval.
	if response.Approved && response.ChallengeCode != challenge.ChallengeCode {
		// Count it. A wrong code used to leave the challenge pending, so the
		// ninety possible two-digit codes could be walked through.
		exhausted := s.registerFailedPushAttempt(ctx, challenge)
		s.logger.Warn("Push MFA challenge code mismatch",
			zap.String("challenge_id", logsafe.Clean(challenge.ID)),
			zap.Bool("attempts_exhausted", exhausted))
		if exhausted {
			s.denyChallengeForFailedAttempts(ctx, challenge)
			return false, fmt.Errorf("invalid challenge code: too many attempts, this request was denied")
		}
		return false, fmt.Errorf("invalid challenge code")
	}

	// An approval is the device speaking for its user, so the device must still
	// be one that may. A deny is not: a revoked or disabled phone rejecting a
	// prompt is a signal to keep, never one to refuse.
	deviceID := challenge.DeviceID
	if response.Approved {
		if response.DeviceSecret != "" {
			proven, perr := s.pushDeviceBySecret(ctx, challenge.UserID, response.DeviceSecret)
			if perr != nil {
				s.logger.Error("push MFA: could not check the device secret; refusing the approval",
					zap.String("challenge_id", logsafe.Clean(challenge.ID)), zap.Error(perr))
				return false, fmt.Errorf("%w: device state unavailable", ErrPushDeviceNotApprovable)
			}
			if proven == "" {
				// Counted like a wrong number.
				exhausted := s.registerFailedPushAttempt(ctx, challenge)
				s.logger.Warn("SECURITY: push MFA approval with a wrong device secret",
					zap.String("challenge_id", logsafe.Clean(challenge.ID)),
					zap.Bool("attempts_exhausted", exhausted))
				if exhausted {
					s.denyChallengeForFailedAttempts(ctx, challenge)
				}
				return false, ErrPushDeviceSecret
			}
			deviceID, challenge.DeviceProven = proven, true
		} else {
			required, perr := s.pushDeviceHasSecret(ctx, challenge.DeviceID)
			if perr != nil {
				s.logger.Error("push MFA: could not check the device secret; refusing the approval",
					zap.String("challenge_id", logsafe.Clean(challenge.ID)), zap.Error(perr))
				return false, fmt.Errorf("%w: device state unavailable", ErrPushDeviceNotApprovable)
			}
			if required {
				s.logger.Warn("SECURITY: push MFA approval without the device secret",
					zap.String("challenge_id", logsafe.Clean(challenge.ID)))
				return false, ErrPushDeviceSecret
			}
		}
		usable, why, derr := s.approvingDeviceUsable(ctx, deviceID)
		if derr != nil {
			// The check could not run. Refusing is the only safe answer for an
			// MFA approval; the user can retry, and the operator sees why.
			s.logger.Error("push MFA: could not check the approving device's state; refusing the approval",
				zap.String("challenge_id", logsafe.Clean(challenge.ID)), zap.Error(derr))
			return false, fmt.Errorf("%w: device state unavailable", ErrPushDeviceNotApprovable)
		}
		if !usable {
			s.logger.Warn("SECURITY: push MFA approval refused — the approving device may no longer approve",
				zap.String("challenge_id", logsafe.Clean(challenge.ID)),
				zap.String("device_id", logsafe.Clean(deviceID)),
				zap.String("reason", why))
			return false, fmt.Errorf("%w: %s", ErrPushDeviceNotApprovable, why)
		}
	}

	// Update challenge status
	now := time.Now()
	challenge.RespondedAt = &now
	if response.Approved {
		challenge.Status = "approved"
	} else if response.Reported {
		challenge.Status = "reported"
	} else {
		challenge.Status = "denied"
	}

	if err := s.updatePushChallenge(ctx, challenge); err != nil {
		s.logger.Error("Failed to update challenge", zap.Error(err))
	}

	// A "reported" deny is a security signal: the user says this sign-in wasn't
	// them. Record it loudly so downstream alerting/risk can react.
	if response.Reported {
		s.logger.Warn("Push MFA challenge reported as suspicious by user",
			zap.String("challenge_id", challenge.ID),
			zap.String("user_id", challenge.UserID),
			zap.String("ip_address", logsafe.Clean(challenge.IPAddress)),
			zap.String("location", challenge.Location))
	}

	// Update device last used time
	s.updatePushDeviceLastUsed(ctx, deviceID)

	s.logger.Info("Push MFA challenge verified",
		zap.String("challenge_id", challenge.ID),
		zap.String("status", challenge.Status),
		zap.Bool("approved", response.Approved))

	return response.Approved, nil
}

// GetPushMFAChallenge retrieves a challenge by ID
func (s *Service) GetPushMFAChallenge(ctx context.Context, challengeID string) (*PushMFAChallenge, error) {
	return s.getPushChallenge(ctx, challengeID)
}

// GetPushMFADevices returns all push MFA devices for a user
func (s *Service) GetPushMFADevices(ctx context.Context, userID string) ([]PushMFADevice, error) {
	rows, err := s.db.Pool.Query(ctx, `SELECT `+pushDeviceColumns+`
		FROM mfa_push_devices
		WHERE user_id = $1
		ORDER BY created_at DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var devices []PushMFADevice
	for rows.Next() {
		device, err := scanPushDevice(rows)
		if err != nil {
			return nil, err
		}
		devices = append(devices, *device)
	}
	return devices, rows.Err()
}

// DeletePushMFADevice removes a push MFA device
func (s *Service) DeletePushMFADevice(ctx context.Context, userID, deviceID string) error {
	query := `DELETE FROM mfa_push_devices WHERE user_id = $1 AND id = $2`
	result, err := s.db.Pool.Exec(ctx, query, userID, deviceID)
	if err != nil {
		return fmt.Errorf("failed to delete device: %w", err)
	}

	if result.RowsAffected() == 0 {
		return fmt.Errorf("device not found")
	}

	s.logger.Info("Push MFA device deleted",
		zap.String("user_id", userID),
		zap.String("device_id", deviceID))

	return nil
}

// Helper functions

func (s *Service) getPushDeviceByToken(ctx context.Context, token string) (*PushMFADevice, error) {
	return scanPushDevice(s.db.Pool.QueryRow(ctx, `SELECT `+pushDeviceColumns+`
		FROM mfa_push_devices
		WHERE device_token = $1`, token))
}

func (s *Service) storePushDevice(ctx context.Context, device *PushMFADevice) error {
	// mfa_push_devices.org_id is NOT NULL (and the table is FORCE-RLS by org).
	// It carried a default of the seed org, so omitting org_id silently filed
	// every non-seed-org device under the wrong tenant. Set it explicitly from
	// context.
	org, err := orgctx.From(ctx)
	if err != nil {
		return fmt.Errorf("organization context required to store push device: %w", err)
	}

	query := `
		INSERT INTO mfa_push_devices
		(id, user_id, device_token, platform, device_name, device_model,
		 os_version, app_version, enabled, trusted, last_ip, created_at, org_id,
		 agent_id, device_id, enrollment_session_id, last_seen_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $12)
	`

	_, err = s.db.Pool.Exec(ctx, query,
		device.ID,
		device.UserID,
		device.DeviceToken,
		device.Platform,
		device.DeviceName,
		device.DeviceModel,
		device.OSVersion,
		device.AppVersion,
		device.Enabled,
		device.Trusted,
		device.LastIP,
		device.CreatedAt,
		org.ID,
		nullStr(device.AgentID),
		nullStr(device.DeviceID),
		nullStr(device.EnrollmentSessionID),
	)

	return err
}

// nullStr maps "" to a SQL NULL so nullable TEXT/UUID columns stay NULL rather
// than empty-string (important for the enrollment_session_id UUID column).
func nullStr(s string) interface{} {
	if s == "" {
		return nil
	}
	return s
}

func (s *Service) updatePushDevice(ctx context.Context, device *PushMFADevice) error {
	// Re-registering is the device proving it is alive, so it is seen now,
	// and a device the system disabled for going unseen (or an administrator
	// disabled) that registers again is enabled with its marks cleared.
	query := `
		UPDATE mfa_push_devices
		SET device_name = $1, device_model = $2, os_version = $3,
		    app_version = $4, enabled = $5, last_ip = $6, trusted = $7,
		    agent_id = COALESCE($8, agent_id),
		    device_id = COALESCE($9, device_id),
		    enrollment_session_id = COALESCE($10, enrollment_session_id),
		    last_seen_at = NOW(),
		    disabled_at = CASE WHEN $5 THEN NULL ELSE disabled_at END,
		    disabled_reason = CASE WHEN $5 THEN NULL ELSE disabled_reason END
		WHERE id = $11
	`

	_, err := s.db.Pool.Exec(ctx, query,
		device.DeviceName,
		device.DeviceModel,
		device.OSVersion,
		device.AppVersion,
		device.Enabled,
		device.LastIP,
		device.Trusted,
		nullStr(device.AgentID),
		nullStr(device.DeviceID),
		nullStr(device.EnrollmentSessionID),
		device.ID,
	)

	return err
}

// updatePushDeviceLastUsed records that the device answered a challenge. An
// answer, approve or deny, is the device proving it is alive, so it is also
// seen.
func (s *Service) updatePushDeviceLastUsed(ctx context.Context, deviceID string) error {
	query := `UPDATE mfa_push_devices SET last_used_at = $1, last_seen_at = $1 WHERE id = $2`
	_, err := s.db.Pool.Exec(ctx, query, time.Now(), deviceID)
	return err
}

func (s *Service) storePushChallenge(ctx context.Context, challenge *PushMFAChallenge) error {
	// Without org_id the row takes the column's default, the default
	// organization, and the row policy refuses it in every other one.
	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}
	sessionInfoJSON, _ := json.Marshal(challenge.SessionInfo)

	query := `
		INSERT INTO mfa_push_challenges
		(id, user_id, device_id, challenge_code, status, session_info,
		 created_at, expires_at, ip_address, user_agent, location, org_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
	`

	_, err = s.db.Pool.Exec(ctx, query,
		challenge.ID,
		challenge.UserID,
		challenge.DeviceID,
		challenge.ChallengeCode,
		challenge.Status,
		sessionInfoJSON,
		challenge.CreatedAt,
		challenge.ExpiresAt,
		challenge.IPAddress,
		challenge.UserAgent,
		challenge.Location,
		org.ID,
	)

	return err
}

func (s *Service) getPushChallenge(ctx context.Context, challengeID string) (*PushMFAChallenge, error) {
	query := `
		SELECT id, user_id, device_id, challenge_code, status, session_info,
		       created_at, expires_at, responded_at, ip_address, user_agent, location, device_proven
		FROM mfa_push_challenges
		WHERE id = $1
	`

	var challenge PushMFAChallenge
	var sessionInfoJSON []byte

	err := s.db.Pool.QueryRow(ctx, query, challengeID).Scan(
		&challenge.ID,
		&challenge.UserID,
		&challenge.DeviceID,
		&challenge.ChallengeCode,
		&challenge.Status,
		&sessionInfoJSON,
		&challenge.CreatedAt,
		&challenge.ExpiresAt,
		&challenge.RespondedAt,
		&challenge.IPAddress,
		&challenge.UserAgent,
		&challenge.Location,
		&challenge.DeviceProven,
	)

	if err != nil {
		return nil, err
	}

	if len(sessionInfoJSON) > 0 {
		json.Unmarshal(sessionInfoJSON, &challenge.SessionInfo)
	}

	return &challenge, nil
}

// SpendPushMFAChallenge takes the user's approval of a push challenge, once: a
// second request with the same challenge finds nothing to take.
func (s *Service) SpendPushMFAChallenge(ctx context.Context, challengeID, userID string) (bool, error) {
	org, err := orgctx.From(ctx)
	if err != nil {
		return false, err
	}
	tag, err := s.db.Pool.Exec(ctx, `
		UPDATE mfa_push_challenges SET status = 'used'
		 WHERE id = $1 AND user_id = $2 AND org_id = $4 AND status = 'approved' AND expires_at > $3`,
		challengeID, userID, time.Now(), org.ID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (s *Service) updatePushChallenge(ctx context.Context, challenge *PushMFAChallenge) error {
	query := `
		UPDATE mfa_push_challenges
		SET status = $1, responded_at = $2, device_proven = $4
		WHERE id = $3
	`

	_, err := s.db.Pool.Exec(ctx, query,
		challenge.Status,
		challenge.RespondedAt,
		challenge.ID,
		challenge.DeviceProven,
	)

	return err
}

func (s *Service) sendPushNotification(ctx context.Context, device *PushMFADevice, challenge *PushMFAChallenge) error {
	// push_mfa.auto_approve skips the provider hop for a development install
	// with no FCM/APNs credentials. It approves NOTHING: the challenge stays
	// pending, ntfy still carries the prompt, and the user still has to tap and
	// match the number. The log line here used to say "Auto-approving push
	// challenge", which is the only place anyone would have read that claim —
	// a switch whose name and log describe a bypass it does not perform.
	if s.cfg.PushMFA.AutoApprove {
		s.logger.Info("push_mfa.auto_approve is set: skipping the FCM/APNs send (the challenge still requires a tap)",
			zap.String("challenge_id", logsafe.Clean(challenge.ID)))
		return nil
	}

	// The native client registers a synthetic `ntfy:<id>` token: it does not ship
	// a Firebase/APNs SDK, so it has no provider token to give, and delivery for
	// that device happens over the per-user ntfy topic published below. Handing
	// the synthetic id to FCM/APNs would fail on every single challenge (an
	// INVALID_ARGUMENT that is not UNREGISTERED, so it is not even pruned) and
	// bury the real provider errors under noise. Skip the provider hop and let
	// ntfy carry it.
	if strings.HasPrefix(device.DeviceToken, ntfyDeviceTokenPrefix) {
		s.logger.Debug("push device uses the ntfy transport; skipping provider send",
			zap.String("device_id", device.ID),
			zap.String("platform", device.Platform))
		return nil
	}

	// Build notification payload
	payload := map[string]interface{}{
		"challenge_id":   challenge.ID,
		"challenge_code": challenge.ChallengeCode,
		"ip_address":     challenge.IPAddress,
		"location":       challenge.Location,
		"user_agent":     challenge.UserAgent,
		"expires_at":     challenge.ExpiresAt.Unix(),
	}

	// Send based on platform
	var sendErr error
	switch device.Platform {
	case "android", "web":
		sendErr = s.sendFCMNotification(ctx, device.DeviceToken, payload)
	case "ios":
		sendErr = s.sendAPNSNotification(ctx, device.DeviceToken, payload)
	default:
		return fmt.Errorf("unsupported platform: %s", device.Platform)
	}

	// If the provider reported the token is dead (app uninstalled / token
	// rotated), prune the stale registration so we stop retrying it every login
	// and the table doesn't accumulate garbage tokens.
	if errors.Is(sendErr, errDeadPushToken) {
		if delErr := s.DeletePushMFADevice(ctx, device.UserID, device.ID); delErr != nil {
			s.logger.Warn("failed to prune dead push device",
				zap.String("device_id", device.ID), zap.Error(delErr))
		} else {
			s.logger.Info("pruned dead push device (token no longer registered)",
				zap.String("device_id", device.ID), zap.String("platform", device.Platform))
		}
	}
	return sendErr
}

// Process-wide caches for the push provider credentials/tokens. Config is fixed
// per process, so a single cached token source (FCM) and provider token (APNS)
// serve every challenge.
var (
	defaultFCMProvider  = &fcmProvider{}
	defaultAPNSProvider = &apnsProvider{}
)

func (s *Service) sendFCMNotification(ctx context.Context, token string, payload map[string]interface{}) error {
	accessToken, projectID, err := defaultFCMProvider.getToken(ctx, s.cfg.PushMFA.FCMCredentialsFile, s.cfg.PushMFA.FCMProjectID)
	if err != nil {
		s.logger.Warn("FCM HTTP v1 not configured, skipping push notification", zap.Error(err))
		return fmt.Errorf("FCM not configured: %w", err)
	}

	s.logger.Info("Sending FCM notification",
		zap.String("token_prefix", token[:min(10, len(token))]))

	// FCM HTTP v1 requires all data values to be strings.
	var msg fcmMessage
	msg.Message.Token = token
	msg.Message.Notification = map[string]string{
		"title": "Authentication Request",
		"body":  "Approve or deny the login request",
	}
	msg.Message.Data = stringifyPayload(payload)

	jsonBody, err := json.Marshal(&msg)
	if err != nil {
		return fmt.Errorf("failed to marshal FCM payload: %w", err)
	}

	endpoint := fmt.Sprintf("https://fcm.googleapis.com/v1/projects/%s/messages:send", projectID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(jsonBody))
	if err != nil {
		return fmt.Errorf("failed to create FCM request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+accessToken)

	resp, err := pushClient.Do(req)
	if err != nil {
		s.logger.Error("FCM request failed", zap.Error(err))
		return fmt.Errorf("FCM request failed: %w", err)
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != http.StatusOK {
		s.logger.Error("FCM returned non-200 status",
			zap.Int("status", resp.StatusCode),
			zap.String("response", string(respBody)))
		// A 404, or an UNREGISTERED/INVALID_ARGUMENT FcmError, means the device
		// token is dead (app uninstalled / token rotated) — signal the caller to
		// prune the registration rather than retry it forever.
		if resp.StatusCode == http.StatusNotFound ||
			bytes.Contains(respBody, []byte("UNREGISTERED")) ||
			bytes.Contains(respBody, []byte("INVALID_ARGUMENT")) {
			return fmt.Errorf("FCM token unregistered (status %d): %w", resp.StatusCode, errDeadPushToken)
		}
		return fmt.Errorf("FCM returned status %d", resp.StatusCode)
	}

	s.logger.Info("FCM notification sent successfully",
		zap.String("token_prefix", token[:min(10, len(token))]))
	return nil
}

func (s *Service) sendAPNSNotification(ctx context.Context, token string, payload map[string]interface{}) error {
	bundleID := s.cfg.PushMFA.APNSBundleID
	if bundleID == "" {
		s.logger.Warn("APNS bundle ID not configured, skipping push notification")
		return fmt.Errorf("APNS bundle ID not configured")
	}

	providerToken, err := defaultAPNSProvider.getToken(s.cfg.PushMFA.APNSKeyPath, s.cfg.PushMFA.APNSKeyID, s.cfg.PushMFA.APNSTeamID)
	if err != nil {
		s.logger.Warn("APNS token auth not configured, skipping push notification", zap.Error(err))
		return fmt.Errorf("APNS not configured: %w", err)
	}

	s.logger.Info("Sending APNS notification",
		zap.String("token_prefix", token[:min(10, len(token))]))

	apnsPayload := map[string]interface{}{
		"aps": map[string]interface{}{
			"alert": map[string]string{
				"title": "Authentication Request",
				"body":  "Approve or deny the login request",
			},
			"sound":             "default",
			"content-available": 1,
			"category":          "AUTH_CHALLENGE",
		},
		"data": payload,
	}

	jsonBody, err := json.Marshal(apnsPayload)
	if err != nil {
		return fmt.Errorf("failed to marshal APNS payload: %w", err)
	}

	// Sandbox by default; production host only when explicitly enabled.
	host := "https://api.sandbox.push.apple.com"
	if s.cfg.PushMFA.APNSProduction {
		host = "https://api.push.apple.com"
	}
	endpoint := host + "/3/device/" + url.PathEscape(token)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(jsonBody))
	if err != nil {
		return fmt.Errorf("failed to create APNS request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "bearer "+providerToken)
	req.Header.Set("apns-topic", bundleID)
	req.Header.Set("apns-push-type", "alert")
	req.Header.Set("apns-priority", "10")

	resp, err := pushClient.Do(req)
	if err != nil {
		s.logger.Error("APNS request failed", zap.Error(err))
		return fmt.Errorf("APNS request failed: %w", err)
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != http.StatusOK {
		s.logger.Error("APNS returned non-200 status",
			zap.Int("status", resp.StatusCode),
			zap.String("response", string(respBody)))
		// 410 Gone, or a BadDeviceToken/Unregistered reason, means the token is
		// dead — signal the caller to prune the registration.
		if resp.StatusCode == http.StatusGone ||
			bytes.Contains(respBody, []byte("BadDeviceToken")) ||
			bytes.Contains(respBody, []byte("Unregistered")) {
			return fmt.Errorf("APNS token invalid (status %d): %w", resp.StatusCode, errDeadPushToken)
		}
		return fmt.Errorf("APNS returned status %d", resp.StatusCode)
	}

	s.logger.Info("APNS notification sent successfully",
		zap.String("token_prefix", token[:min(10, len(token))]))
	return nil
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
