// Package identity - Admin Device Trust Approval Workflow
package identity

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/notifications"
)

// DeviceTrustRequest represents a request for device trust approval
type DeviceTrustRequest struct {
	ID                string     `json:"id"`
	UserID            string     `json:"user_id"`
	UserEmail         string     `json:"user_email,omitempty"`
	UserName          string     `json:"user_name,omitempty"`
	DeviceID          string     `json:"device_id"`
	DeviceFingerprint string     `json:"device_fingerprint"`
	DeviceName        string     `json:"device_name"`
	DeviceType        string     `json:"device_type"`
	IPAddress         string     `json:"ip_address"`
	UserAgent         string     `json:"user_agent,omitempty"`
	Justification     string     `json:"justification"`
	Status            string     `json:"status"` // pending, approved, rejected, expired
	ReviewedBy        *string    `json:"reviewed_by,omitempty"`
	ReviewedAt        *time.Time `json:"reviewed_at,omitempty"`
	ReviewNotes       string     `json:"review_notes,omitempty"`
	AutoExpireAt      *time.Time `json:"auto_expire_at,omitempty"`
	CreatedAt         time.Time  `json:"created_at"`
}

// DeviceTrustSettings represents organization settings for device trust
type DeviceTrustSettings struct {
	ID                       string    `json:"id"`
	OrgID                    *string   `json:"org_id,omitempty"`
	RequireApproval          bool      `json:"require_approval"`
	AutoApproveKnownIPs      bool      `json:"auto_approve_known_ips"`
	AutoApproveCorporateDevs bool      `json:"auto_approve_corporate_devices"`
	RequestExpiryHours       int       `json:"request_expiry_hours"`
	NotifyAdmins             bool      `json:"notify_admins"`
	NotifyUserOnDecision     bool      `json:"notify_user_on_decision"`
	UpdatedAt                time.Time `json:"updated_at"`
}

// What RequestOwnDeviceTrust refuses.
var (
	ErrTrustRequestPending  = errors.New("a trust request for this device is already pending")
	ErrTrustDeviceNotFound  = errors.New("device not found")
	ErrDeviceAlreadyTrusted = errors.New("the device is already trusted")
	// ErrDeviceAccessEnded: the device's agent is revoked, quarantined, retired
	// or waiting to enrol again.
	ErrDeviceAccessEnded = errors.New("the device's access was ended; an administrator has to reinstate it first")
)

// ErrTrustRequestDecided: another decision, or the expiry, closed the request.
var ErrTrustRequestDecided = errors.New("request is not pending")

// deviceAccessEndedSQL is true for a known_devices row (kd) whose agent is not
// active. The agent is found by its link or by the fingerprint its enrolment
// gave the row, which outlives the link.
const deviceAccessEndedSQL = `EXISTS (SELECT 1 FROM enrolled_agents ea
	WHERE ea.org_id = kd.org_id AND ea.status <> 'active'
	  AND (ea.known_device_id = kd.id OR kd.fingerprint = 'agent:' || ea.device_id))`

// RequestOwnDeviceTrust files the request a signed-in user makes for one of
// their own devices, to be decided by an administrator (or by the
// organization's auto-approval settings, which read the address the device was
// seen at, not the one the request comes from).
func (s *Service) RequestOwnDeviceTrust(ctx context.Context, userID, deviceID, justification string) (*DeviceTrustRequest, error) {
	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := uuid.Parse(deviceID); err != nil {
		return nil, ErrTrustDeviceNotFound
	}
	var fingerprint, name, deviceType, ip, userAgent string
	var trusted, ended bool
	err = s.db.Pool.QueryRow(ctx, `
		SELECT kd.fingerprint, COALESCE(kd.name,''), COALESCE(kd.device_type,''),
		       COALESCE(kd.ip_address,''), COALESCE(kd.user_agent,''), COALESCE(kd.trusted, false),
		       `+deviceAccessEndedSQL+`
		  FROM known_devices kd
		 WHERE kd.id = $1 AND kd.user_id = $2 AND kd.org_id = $3`,
		deviceID, userID, org.ID).Scan(&fingerprint, &name, &deviceType, &ip, &userAgent, &trusted, &ended)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return nil, ErrTrustDeviceNotFound
	case err != nil:
		return nil, fmt.Errorf("read the device: %w", err)
	case trusted:
		return nil, ErrDeviceAlreadyTrusted
	case ended:
		return nil, ErrDeviceAccessEnded
	}
	return s.CreateDeviceTrustRequest(ctx, userID, deviceID, fingerprint, name, deviceType, ip, userAgent, justification)
}

// expireOverdueTrustRequests ends the organization's requests past their
// expiry, before anything lists, decides or replaces them.
func (s *Service) expireOverdueTrustRequests(ctx context.Context, orgID string) error {
	if _, err := s.db.Pool.Exec(ctx, `
		UPDATE device_trust_requests SET status = 'expired'
		 WHERE org_id = $1 AND status = 'pending' AND auto_expire_at < NOW()`, orgID); err != nil {
		return fmt.Errorf("expire overdue device trust requests: %w", err)
	}
	return nil
}

// CreateDeviceTrustRequest creates a new trust request
func (s *Service) CreateDeviceTrustRequest(ctx context.Context, userID, deviceID, deviceFingerprint, deviceName, deviceType, ipAddress, userAgent, justification string) (*DeviceTrustRequest, error) {
	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, err
	}

	if err := s.expireOverdueTrustRequests(ctx, org.ID); err != nil {
		return nil, err
	}

	// Check if there's already a pending request for this device
	var existing string
	err = s.db.Pool.QueryRow(ctx,
		`SELECT id FROM device_trust_requests
		WHERE user_id = $1 AND device_fingerprint = $2 AND status = 'pending' AND org_id = $3`,
		userID, deviceFingerprint, org.ID,
	).Scan(&existing)
	if err == nil {
		return nil, ErrTrustRequestPending
	}

	// Get settings
	settings, _ := s.GetDeviceTrustSettings(ctx)

	requestID := uuid.New().String()
	var autoExpireAt *time.Time
	if settings != nil && settings.RequestExpiryHours > 0 {
		exp := time.Now().Add(time.Duration(settings.RequestExpiryHours) * time.Hour)
		autoExpireAt = &exp
	}

	// Check for auto-approval conditions
	status := "pending"
	var reviewedAt *time.Time
	var reviewNotes string

	if settings != nil {
		if settings.AutoApproveKnownIPs && s.isKnownIP(ctx, userID, ipAddress) {
			status = "approved"
			now := time.Now()
			reviewedAt = &now
			reviewNotes = "Auto-approved: Known IP address"
		} else if settings.AutoApproveCorporateDevs && s.isCorporateDevice(ctx, deviceFingerprint) {
			status = "approved"
			now := time.Now()
			reviewedAt = &now
			reviewNotes = "Auto-approved: Corporate device"
		}
	}

	// Create request
	query := `
		INSERT INTO device_trust_requests (
			id, user_id, device_id, device_fingerprint, device_name, device_type,
			ip_address, user_agent, justification, status, reviewed_at, review_notes,
			auto_expire_at, org_id, created_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, NOW())
		RETURNING created_at
	`

	var createdAt time.Time
	err = s.db.Pool.QueryRow(ctx, query,
		requestID, userID, deviceID, deviceFingerprint, deviceName, deviceType,
		ipAddress, userAgent, justification, status, reviewedAt, reviewNotes,
		autoExpireAt, org.ID,
	).Scan(&createdAt)
	if err != nil {
		return nil, err
	}

	// If auto-approved, also trust the device. An approval that does not reach
	// known_devices is an approval in name only: the posture gate goes on
	// refusing the device while the request says approved.
	if status == "approved" {
		if err := s.trustDevice(ctx, userID, deviceFingerprint); err != nil {
			return nil, fmt.Errorf("the request was auto-approved but the device could not be trusted: %w", err)
		}
	}

	// Notify admins if configured
	if settings != nil && settings.NotifyAdmins && status == "pending" {
		s.notifyAdminsOfTrustRequest(ctx, userID, deviceName)
	}

	return &DeviceTrustRequest{
		ID:                requestID,
		UserID:            userID,
		DeviceID:          deviceID,
		DeviceFingerprint: deviceFingerprint,
		DeviceName:        deviceName,
		DeviceType:        deviceType,
		IPAddress:         ipAddress,
		UserAgent:         userAgent,
		Justification:     justification,
		Status:            status,
		ReviewedAt:        reviewedAt,
		ReviewNotes:       reviewNotes,
		AutoExpireAt:      autoExpireAt,
		CreatedAt:         createdAt,
	}, nil
}

// ListDeviceTrustRequests returns trust requests with optional filtering
func (s *Service) ListDeviceTrustRequests(ctx context.Context, status string, userID string, limit, offset int) ([]DeviceTrustRequest, int, error) {
	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, 0, err
	}
	if limit <= 0 {
		limit = 50
	}

	if err := s.expireOverdueTrustRequests(ctx, org.ID); err != nil {
		return nil, 0, err
	}

	// Count total
	countQuery := `
		SELECT COUNT(*) FROM device_trust_requests
		WHERE org_id = $3 AND ($1 = '' OR status = $1)
		  AND ($2 = '' OR user_id::text = $2)
	`
	var total int
	s.db.Pool.QueryRow(ctx, countQuery, status, userID, org.ID).Scan(&total)

	// Get requests with user info
	query := `
		SELECT
			dtr.id, dtr.user_id, COALESCE(u.email, ''), TRIM(CONCAT(u.first_name, ' ', u.last_name)),
			dtr.device_id, dtr.device_fingerprint, COALESCE(dtr.device_name, ''), COALESCE(dtr.device_type, ''),
			COALESCE(dtr.ip_address, ''), COALESCE(dtr.user_agent, ''), COALESCE(dtr.justification, ''), dtr.status,
			dtr.reviewed_by, dtr.reviewed_at, COALESCE(dtr.review_notes, ''), dtr.auto_expire_at, dtr.created_at
		FROM device_trust_requests dtr
		JOIN users u ON dtr.user_id = u.id
		WHERE dtr.org_id = $5 AND ($1 = '' OR dtr.status = $1)
		  AND ($2 = '' OR dtr.user_id::text = $2)
		ORDER BY dtr.created_at DESC
		LIMIT $3 OFFSET $4
	`

	rows, err := s.db.Pool.Query(ctx, query, status, userID, limit, offset, org.ID)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var requests []DeviceTrustRequest
	for rows.Next() {
		var r DeviceTrustRequest
		err := rows.Scan(
			&r.ID, &r.UserID, &r.UserEmail, &r.UserName,
			&r.DeviceID, &r.DeviceFingerprint, &r.DeviceName, &r.DeviceType,
			&r.IPAddress, &r.UserAgent, &r.Justification, &r.Status,
			&r.ReviewedBy, &r.ReviewedAt, &r.ReviewNotes, &r.AutoExpireAt, &r.CreatedAt,
		)
		if err != nil {
			continue
		}
		requests = append(requests, r)
	}

	return requests, total, nil
}

// ApproveDeviceTrustRequest approves a trust request
func (s *Service) ApproveDeviceTrustRequest(ctx context.Context, requestID, adminID, notes string) error {
	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}

	if err := s.expireOverdueTrustRequests(ctx, org.ID); err != nil {
		return err
	}

	// Get request details (scoped to the caller's org so an admin can't act on
	// another tenant's request by id).
	var userID, fingerprint, status string
	var ended bool
	err = s.db.Pool.QueryRow(ctx, `
		SELECT r.user_id, r.device_fingerprint, r.status,
		       EXISTS (SELECT 1 FROM known_devices kd
		                WHERE kd.user_id = r.user_id AND kd.fingerprint = r.device_fingerprint
		                  AND kd.org_id = r.org_id AND `+deviceAccessEndedSQL+`)
		  FROM device_trust_requests r WHERE r.id = $1 AND r.org_id = $2`,
		requestID, org.ID,
	).Scan(&userID, &fingerprint, &status, &ended)
	if err != nil {
		return errors.New("request not found")
	}

	if status != "pending" {
		return ErrTrustRequestDecided
	}
	if ended {
		return ErrDeviceAccessEnded
	}

	// Update request. The status is tested again: a revoke of the device or
	// another administrator may have closed the request since the read.
	tag, err := s.db.Pool.Exec(ctx,
		`UPDATE device_trust_requests
		SET status = 'approved', reviewed_by = $1, reviewed_at = NOW(), review_notes = $2
		WHERE id = $3 AND org_id = $4 AND status = 'pending'`,
		adminID, notes, requestID, org.ID,
	)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrTrustRequestDecided
	}

	// Trust the device. The request is already marked approved above; if this
	// fails the administrator is told so, rather than being shown an approval
	// the device never received.
	if err := s.trustDevice(ctx, userID, fingerprint); err != nil {
		return fmt.Errorf("the request was approved but the device could not be trusted: %w", err)
	}

	// Notify user
	settings, _ := s.GetDeviceTrustSettings(ctx)
	if settings != nil && settings.NotifyUserOnDecision {
		s.notifyUserOfTrustDecision(ctx, userID, "approved", notes)
	}

	return nil
}

// RejectDeviceTrustRequest rejects a trust request
func (s *Service) RejectDeviceTrustRequest(ctx context.Context, requestID, adminID, notes string) error {
	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}

	if err := s.expireOverdueTrustRequests(ctx, org.ID); err != nil {
		return err
	}

	if uuid.Validate(requestID) != nil {
		return errors.New("request not found")
	}

	// One conditional update, so a rejection cannot overwrite an approval that
	// is being recorded.
	var userID string
	err = s.db.Pool.QueryRow(ctx,
		`UPDATE device_trust_requests
		SET status = 'rejected', reviewed_by = $1, reviewed_at = NOW(), review_notes = $2
		WHERE id = $3 AND org_id = $4 AND status = 'pending'
		RETURNING user_id`,
		adminID, notes, requestID, org.ID,
	).Scan(&userID)
	if errors.Is(err, pgx.ErrNoRows) {
		var exists bool
		if err := s.db.Pool.QueryRow(ctx,
			`SELECT EXISTS (SELECT 1 FROM device_trust_requests WHERE id = $1 AND org_id = $2)`,
			requestID, org.ID).Scan(&exists); err != nil {
			return fmt.Errorf("look up the trust request: %w", err)
		}
		if exists {
			return ErrTrustRequestDecided
		}
		return errors.New("request not found")
	}
	if err != nil {
		return fmt.Errorf("reject the trust request: %w", err)
	}

	// Notify user
	settings, _ := s.GetDeviceTrustSettings(ctx)
	if settings != nil && settings.NotifyUserOnDecision {
		s.notifyUserOfTrustDecision(ctx, userID, "rejected", notes)
	}

	return nil
}

// BulkApproveDeviceTrustRequests approves multiple requests
func (s *Service) BulkApproveDeviceTrustRequests(ctx context.Context, requestIDs []string, adminID, notes string) (int, int, error) {
	approved := 0
	failed := 0

	for _, id := range requestIDs {
		err := s.ApproveDeviceTrustRequest(ctx, id, adminID, notes)
		if err != nil {
			failed++
		} else {
			approved++
		}
	}

	return approved, failed, nil
}

// BulkRejectDeviceTrustRequests rejects multiple requests
func (s *Service) BulkRejectDeviceTrustRequests(ctx context.Context, requestIDs []string, adminID, notes string) (int, int, error) {
	rejected := 0
	failed := 0

	for _, id := range requestIDs {
		err := s.RejectDeviceTrustRequest(ctx, id, adminID, notes)
		if err != nil {
			failed++
		} else {
			rejected++
		}
	}

	return rejected, failed, nil
}

// GetDeviceTrustSettings returns the current settings
func (s *Service) GetDeviceTrustSettings(ctx context.Context) (*DeviceTrustSettings, error) {
	query := `
		SELECT id, org_id, require_approval, auto_approve_known_ips, auto_approve_corporate_devices,
			request_expiry_hours, notify_admins, notify_user_on_decision, updated_at
		FROM device_trust_settings
		LIMIT 1
	`

	var settings DeviceTrustSettings
	err := s.db.Pool.QueryRow(ctx, query).Scan(
		&settings.ID, &settings.OrgID, &settings.RequireApproval, &settings.AutoApproveKnownIPs,
		&settings.AutoApproveCorporateDevs, &settings.RequestExpiryHours, &settings.NotifyAdmins,
		&settings.NotifyUserOnDecision, &settings.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		// No settings row configured yet — return sensible defaults rather than
		// 500ing the device-trust page on a fresh install.
		return &DeviceTrustSettings{
			RequireApproval:      false,
			RequestExpiryHours:   72,
			NotifyAdmins:         true,
			NotifyUserOnDecision: true,
			UpdatedAt:            time.Now(),
		}, nil
	}
	if err != nil {
		return nil, err
	}

	return &settings, nil
}

// UpdateDeviceTrustSettings upserts the org's device-trust settings. On a fresh
// install there is no row yet, so a plain UPDATE would silently affect zero rows
// and the admin's changes (e.g. enabling auto-approve for known IPs) would never
// persist. This inserts when absent and updates when present, scoped to the
// caller's org.
func (s *Service) UpdateDeviceTrustSettings(ctx context.Context, settings *DeviceTrustSettings) error {
	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}

	if settings.RequestExpiryHours <= 0 {
		settings.RequestExpiryHours = 72
	}

	// Upsert the single per-org settings row. Use the deterministic
	// (org_id) match so repeated saves update the same row.
	query := `
		INSERT INTO device_trust_settings (
			id, org_id, require_approval, auto_approve_known_ips, auto_approve_corporate_devices,
			request_expiry_hours, notify_admins, notify_user_on_decision, updated_at
		) VALUES (gen_random_uuid(), $1, $2, $3, $4, $5, $6, $7, NOW())
		ON CONFLICT (org_id) DO UPDATE SET
			require_approval = EXCLUDED.require_approval,
			auto_approve_known_ips = EXCLUDED.auto_approve_known_ips,
			auto_approve_corporate_devices = EXCLUDED.auto_approve_corporate_devices,
			request_expiry_hours = EXCLUDED.request_expiry_hours,
			notify_admins = EXCLUDED.notify_admins,
			notify_user_on_decision = EXCLUDED.notify_user_on_decision,
			updated_at = NOW()
	`

	_, err = s.db.Pool.Exec(ctx, query,
		org.ID, settings.RequireApproval, settings.AutoApproveKnownIPs, settings.AutoApproveCorporateDevs,
		settings.RequestExpiryHours, settings.NotifyAdmins, settings.NotifyUserOnDecision,
	)
	return err
}

// GetPendingRequestCount returns count of pending requests
func (s *Service) GetPendingRequestCount(ctx context.Context) (int, error) {
	org, err := orgctx.From(ctx)
	if err != nil {
		return 0, err
	}
	if err := s.expireOverdueTrustRequests(ctx, org.ID); err != nil {
		return 0, err
	}
	var count int
	err = s.db.Pool.QueryRow(ctx,
		"SELECT COUNT(*) FROM device_trust_requests WHERE status = 'pending' AND org_id = $1", org.ID,
	).Scan(&count)
	return count, err
}

// Helper functions

// trustDevice marks a device trusted. It reports failure, because the two
// callers each answer an administrator or a user that the device now is.
//
// This write used to be discarded -- while the Ziti nudge below it, which is
// belt and braces, was checked and logged. So the load-bearing statement was
// the unchecked one: a trust approval could be recorded, announced to the user,
// and leave the device untrusted, which the posture gate then keeps refusing
// for a reason nobody can see in the console.
//
// Nought rows is a failure too. It means no known_devices row matched this user
// and fingerprint in this org, so nothing was trusted and the caller must not
// say otherwise. That includes a device whose agent is not active: a revoke
// landing during an approval is not undone by it.
func (s *Service) trustDevice(ctx context.Context, userID, fingerprint string) error {
	org, err := orgctx.From(ctx)
	if err != nil {
		return fmt.Errorf("organization context required to trust a device: %w", err)
	}
	tag, err := s.db.Pool.Exec(ctx,
		`UPDATE known_devices kd SET trusted = true
		  WHERE kd.user_id = $1 AND kd.fingerprint = $2 AND kd.org_id = $3 AND NOT `+deviceAccessEndedSQL,
		userID, fingerprint, org.ID,
	)
	if err != nil {
		return fmt.Errorf("mark the device trusted: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("no known device with access matches this user and fingerprint; nothing was trusted")
	}
	// Nudge the Ziti mirror: identity-service has no controller access, but
	// marking the user's Ziti identity attributes stale makes the
	// access-service sync poller (30s tick; IS NULL qualifies immediately)
	// recompute #device-trusted on its next pass — instead of waiting for the
	// 5-minute staleness window or a console-driven manual sync. Same shared
	// Postgres, no cross-service call (IAM_PAM_ZITI_INTERRELATION: "one
	// store, JOINs not integrations").
	if _, err := s.db.Pool.Exec(ctx,
		"UPDATE ziti_identities SET group_attrs_synced_at = NULL WHERE user_id = $1 AND org_id = $2",
		userID, org.ID); err != nil {
		// A warning and not a failure: the poller recomputes the attribute
		// within its staleness window anyway, so this only costs promptness.
		// The trust itself is already recorded.
		s.logger.Warn("device trust: failed to mark ziti identity attrs stale", zap.Error(err))
	}
	return nil
}

func (s *Service) isKnownIP(ctx context.Context, userID, ipAddress string) bool {
	org, err := orgctx.From(ctx)
	if err != nil {
		return false
	}
	// Fail-closed, and said out loud: a failed count reads as "not a known IP",
	// which makes the sign-in look less familiar and the decision stricter.
	// That is the safe direction, but a check that silently stops working is
	// one nobody knows has stopped.
	var count int
	if err := s.db.Pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM known_devices
		WHERE user_id = $1 AND ip_address = $2 AND trusted = true AND org_id = $3`,
		userID, ipAddress, org.ID,
	).Scan(&count); err != nil {
		s.logger.Warn("known-IP check failed; reading the address as unfamiliar", zap.Error(err))
		return false
	}
	return count > 0
}

func (s *Service) isCorporateDevice(ctx context.Context, fingerprint string) bool {
	// device_type is what MDM or admin tooling writes. The name does not count:
	// people name their own devices, and would approve their own request by it.
	org, err := orgctx.From(ctx)
	if err != nil {
		return false
	}
	var count int
	if err := s.db.Pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM known_devices
		WHERE fingerprint = $1 AND device_type = 'corporate' AND org_id = $2`,
		fingerprint, org.ID,
	).Scan(&count); err != nil {
		// Degrade to "not corporate", but say so: a silently swallowed scan
		// error is exactly what kept this check returning false while the
		// device_type column was missing (pre-v75).
		s.logger.Warn("corporate-device check failed", zap.Error(err))
		return false
	}
	return count > 0
}

// notifyAdminsOfTrustRequest notifies org admins (the well-known "admin" role)
// that a device is awaiting trust approval. Best-effort.
func (s *Service) notifyAdminsOfTrustRequest(ctx context.Context, userID, deviceName string) {
	org, err := orgctx.From(ctx)
	if err != nil {
		s.logger.Warn("device-trust admin notify: no org in context", zap.Error(err))
		return
	}
	// NOT EXISTS is the administrator's own preference, applied in the same
	// statement: this fan-out never went through CreateNotification, so the
	// switch on the preferences page was read by nothing on this path.
	if _, err := s.db.Pool.Exec(ctx, `
		INSERT INTO notifications (user_id, channel, type, title, body, link, metadata, org_id)
		SELECT DISTINCT ur.user_id, 'in_app', $4::varchar,
			'New device trust request',
			'A device ("' || $1 || '") is awaiting trust approval.',
			'/device-trust-approval',
			jsonb_build_object('requesting_user', $2::text), r.org_id
		FROM user_roles ur JOIN roles r ON r.id = ur.role_id
		WHERE r.name = 'admin' AND r.org_id = $3
		  AND NOT EXISTS (SELECT 1 FROM notification_preferences p
		      WHERE p.user_id = ur.user_id AND p.channel = 'in_app' AND p.event_type = $4::varchar AND p.enabled = false)`,
		deviceName, userID, org.ID, notifications.TypeDeviceTrust); err != nil {
		s.logger.Warn("failed to notify admins of device-trust request", zap.Error(err))
	}
}

// notifyUserOfTrustDecision notifies the requesting user that their device-trust
// request was approved or rejected. Best-effort.
func (s *Service) notifyUserOfTrustDecision(ctx context.Context, userID, decision, notes string) {
	org, err := orgctx.From(ctx)
	if err != nil {
		s.logger.Warn("device-trust decision notify: no org in context", zap.Error(err))
		return
	}
	body := "Your device trust request was " + decision + "."
	if notes != "" {
		body += " Note: " + notes
	}
	notif := notifications.NewService(s.db, s.logger)
	if err := notif.CreateMultiChannelNotification(ctx, userID, org.ID, notifications.TypeDeviceTrust,
		"Device trust "+decision, body, "/my-devices", nil); err != nil {
		s.logger.Warn("failed to notify user of device-trust decision", zap.String("user_id", userID), zap.Error(err))
	}
}
