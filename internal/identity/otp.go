// Package identity - SMS and Email OTP MFA implementation
package identity

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/sms"
)

// TENANCY IN THIS FILE.
//
// Since v146 mfa_sms, mfa_email_otp and mfa_otp_challenges sit behind the
// FORCE RLS belt, and every query below lifts it deliberately. The reason is
// not convenience: internal/oauth/mfa_policy.go asks these tables whether the
// user has a second factor, on the sign-in path, on a connection that has not
// always resolved an organization — and it discards the error and reads an
// empty result as "not enrolled". A belt that returns nothing there does not
// lock the user out; it signs them in WITHOUT the factor they enrolled.
//
// What makes the bypass safe is the same fact throughout: every handler in
// handlers_otp.go takes `user_id` from the authenticated session
// (c.GetString("user_id")), never from a path parameter, so no caller can name
// another tenant's user. The org term in each predicate ties the row to that
// user's own organization, so the tenancy lives in the SQL where it can be
// read, rather than on a connection setting that may or may not be set.

// SMSEnrollment represents SMS MFA enrollment data
type SMSEnrollment struct {
	ID          string     `json:"id"`
	UserID      string     `json:"user_id"`
	PhoneNumber string     `json:"phone_number"`
	CountryCode string     `json:"country_code"`
	Verified    bool       `json:"verified"`
	Enabled     bool       `json:"enabled"`
	CreatedAt   time.Time  `json:"created_at"`
	VerifiedAt  *time.Time `json:"verified_at,omitempty"`
	LastUsedAt  *time.Time `json:"last_used_at,omitempty"`
}

// EmailOTPEnrollment represents Email OTP MFA enrollment data
type EmailOTPEnrollment struct {
	ID           string     `json:"id"`
	UserID       string     `json:"user_id"`
	EmailAddress string     `json:"email_address"`
	Enabled      bool       `json:"enabled"`
	CreatedAt    time.Time  `json:"created_at"`
	LastUsedAt   *time.Time `json:"last_used_at,omitempty"`
}

// OTPChallenge represents an active OTP challenge
type OTPChallenge struct {
	ID          string     `json:"id"`
	UserID      string     `json:"user_id"`
	Method      string     `json:"method"` // "sms" or "email"
	Recipient   string     `json:"recipient"`
	CodeHash    string     `json:"-"`
	Attempts    int        `json:"attempts"`
	MaxAttempts int        `json:"max_attempts"`
	Status      string     `json:"status"` // pending, verified, expired, failed
	IPAddress   string     `json:"ip_address,omitempty"`
	UserAgent   string     `json:"user_agent,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	ExpiresAt   time.Time  `json:"expires_at"`
	VerifiedAt  *time.Time `json:"verified_at,omitempty"`
}

// OTPConfig holds configuration for OTP generation
type OTPConfig struct {
	CodeLength      int           // Length of OTP code (default: 6)
	ExpirationTime  time.Duration // How long the OTP is valid (default: 5 minutes)
	MaxAttempts     int           // Maximum verification attempts (default: 3)
	RateLimitWindow time.Duration // Window for rate limiting (default: 1 hour)
	MaxCodesPerHour int           // Max codes per window (default: 5)
}

// DefaultOTPConfig returns the default OTP configuration. It is the shape an
// installation gets before an administrator has said otherwise, and the floor
// SetOTPSettings applies each of its values against.
func DefaultOTPConfig() OTPConfig {
	return OTPConfig{
		CodeLength:      6,
		ExpirationTime:  5 * time.Minute,
		MaxAttempts:     3,
		RateLimitWindow: 1 * time.Hour,
		MaxCodesPerHour: 5,
	}
}

// SetOTPSettings applies the installation's OTP settings — the ones an
// administrator edits under Settings → SMS — to every challenge minted from here
// on. Safe for the config watcher to call while requests are in flight.
//
// THE SHAPE THIS FIXES. createOTPChallenge called DefaultOTPConfig() and nothing
// else ever supplied an OTPConfig, so three settings the console stores,
// validates and clamps (sms.ValidateOTPSettings) reached nothing: an
// administrator could set eight-digit codes valid for a minute, see the value
// saved and read back, and every code the product sent was still six digits
// valid for five minutes. The same three were also duplicated as environment
// variables read by nothing; those are retired.
//
// Only the three the console offers move. The rate-limit window and the
// codes-per-hour ceiling are not administrator-settable and stay at their
// defaults, so a settings row cannot widen them.
func (s *Service) SetOTPSettings(codeLength, expirySeconds, maxAttempts int) {
	cfg := DefaultOTPConfig()
	if codeLength > 0 {
		cfg.CodeLength = codeLength
	}
	if expirySeconds > 0 {
		cfg.ExpirationTime = time.Duration(expirySeconds) * time.Second
	}
	if maxAttempts > 0 {
		cfg.MaxAttempts = maxAttempts
	}

	s.otpConfigMu.Lock()
	defer s.otpConfigMu.Unlock()
	s.otpSettings = &cfg
}

// otpConfig returns the settings in force, which are the defaults until an
// administrator has stored something else.
func (s *Service) otpConfig() OTPConfig {
	s.otpConfigMu.RLock()
	defer s.otpConfigMu.RUnlock()
	if s.otpSettings == nil {
		return DefaultOTPConfig()
	}
	return *s.otpSettings
}

// --- SMS MFA Methods ---

// ErrSMSMFANotConfigured is returned when the SMS OTP factor is exercised on
// an installation with no SMS provider wired (SetSMSProvider / the config
// watcher). Mirrors ErrPhoneCallMFANotConfigured: refuse instead of pretend.
var ErrSMSMFANotConfigured = fmt.Errorf("SMS MFA is not configured on this installation")

// ErrEmailOTPMFANotConfigured is the same gate for the email OTP factor when
// no email service is wired.
var ErrEmailOTPMFANotConfigured = fmt.Errorf("email OTP MFA is not configured on this installation")

// EnrollSMS starts SMS MFA enrollment for a user
func (s *Service) EnrollSMS(ctx context.Context, userID, phoneNumber, countryCode string) (*SMSEnrollment, string, error) {
	// Refuse up front, before any DB use: enrolling into a factor whose
	// delivery channel doesn't exist would strand the user at verification.
	if s.getSMSProvider() == nil {
		return nil, "", ErrSMSMFANotConfigured
	}

	// Validate phone number format (basic validation)
	if len(phoneNumber) < 7 || len(phoneNumber) > 15 {
		return nil, "", fmt.Errorf("invalid phone number length")
	}

	// Check if already enrolled
	existing, _ := s.GetSMSEnrollment(ctx, userID)
	if existing != nil && existing.Verified {
		return nil, "", fmt.Errorf("SMS MFA already enrolled")
	}

	// If existing but not verified, update it
	enrollment := &SMSEnrollment{
		ID:          uuid.New().String(),
		UserID:      userID,
		PhoneNumber: phoneNumber,
		CountryCode: countryCode,
		Verified:    false,
		Enabled:     true,
		CreatedAt:   time.Now(),
	}

	if existing != nil {
		// Update existing enrollment
		enrollment.ID = existing.ID
		if err := s.updateSMSEnrollment(ctx, enrollment); err != nil {
			return nil, "", fmt.Errorf("failed to update SMS enrollment: %w", err)
		}
	} else {
		// Create new enrollment
		if err := s.storeSMSEnrollment(ctx, enrollment); err != nil {
			return nil, "", fmt.Errorf("failed to store SMS enrollment: %w", err)
		}
	}

	// Generate and send verification code
	code, err := s.createOTPChallenge(ctx, userID, "sms", countryCode+phoneNumber)
	if err != nil {
		return nil, "", fmt.Errorf("failed to create verification challenge: %w", err)
	}

	// A send failure fails the call: reporting success while nothing was
	// sent tells the user "code sent" when it wasn't. The unverified
	// enrollment row remains, so a later attempt can still complete.
	if err := s.sendSMSOTP(ctx, countryCode+phoneNumber, code); err != nil {
		s.logger.Error("Failed to send SMS OTP", zap.Error(err))
		return nil, "", fmt.Errorf("failed to send verification code: %w", err)
	}

	s.logger.Info("SMS MFA enrollment started",
		zap.String("user_id", userID),
		zap.String("phone", maskPhone(phoneNumber)))

	return enrollment, code, nil
}

// VerifySMSEnrollment verifies the SMS enrollment with the provided code
func (s *Service) VerifySMSEnrollment(ctx context.Context, userID, code string) error {
	enrollment, err := s.GetSMSEnrollment(ctx, userID)
	if err != nil {
		return fmt.Errorf("SMS enrollment not found: %w", err)
	}

	if enrollment.Verified {
		return fmt.Errorf("SMS MFA already verified")
	}

	// Verify the OTP challenge
	challenge, err := s.verifyOTPCode(ctx, userID, "sms", code)
	if err != nil {
		return err
	}

	// Mark enrollment as verified
	now := time.Now()
	enrollment.Verified = true
	enrollment.VerifiedAt = &now

	if err := s.updateSMSEnrollment(ctx, enrollment); err != nil {
		return fmt.Errorf("failed to update enrollment: %w", err)
	}

	s.logger.Info("SMS MFA enrollment verified",
		zap.String("user_id", userID),
		zap.String("challenge_id", challenge.ID))

	return nil
}

// GetSMSEnrollment returns the SMS enrollment for a user
func (s *Service) GetSMSEnrollment(ctx context.Context, userID string) (*SMSEnrollment, error) {
	query := `
		SELECT id, user_id, phone_number, country_code, verified, enabled,
		       created_at, verified_at, last_used_at
		FROM mfa_sms
		WHERE user_id = $1 AND org_id = (SELECT org_id FROM users WHERE id = $1)
	`

	var enrollment SMSEnrollment
	err := s.db.Pool.QueryRow(orgctx.WithBypassRLS(ctx), query, userID).Scan(
		&enrollment.ID,
		&enrollment.UserID,
		&enrollment.PhoneNumber,
		&enrollment.CountryCode,
		&enrollment.Verified,
		&enrollment.Enabled,
		&enrollment.CreatedAt,
		&enrollment.VerifiedAt,
		&enrollment.LastUsedAt,
	)
	if err != nil {
		return nil, err
	}

	return &enrollment, nil
}

// DeleteSMSEnrollment removes SMS MFA for a user
func (s *Service) DeleteSMSEnrollment(ctx context.Context, userID string) error {
	query := `DELETE FROM mfa_sms WHERE user_id = $1 AND org_id = (SELECT org_id FROM users WHERE id = $1)`
	result, err := s.db.Pool.Exec(orgctx.WithBypassRLS(ctx), query, userID)
	if err != nil {
		return fmt.Errorf("failed to delete SMS enrollment: %w", err)
	}

	if result.RowsAffected() == 0 {
		return fmt.Errorf("SMS enrollment not found")
	}

	s.logger.Info("SMS MFA enrollment deleted", zap.String("user_id", userID))
	return nil
}

// CreateSMSChallenge creates a new SMS OTP challenge for authentication
func (s *Service) CreateSMSChallenge(ctx context.Context, userID, ipAddress, userAgent string) (*OTPChallenge, error) {
	// Refuse up front, before any DB use (see EnrollSMS).
	if s.getSMSProvider() == nil {
		return nil, ErrSMSMFANotConfigured
	}

	enrollment, err := s.GetSMSEnrollment(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("SMS MFA not enrolled: %w", err)
	}

	if !enrollment.Verified || !enrollment.Enabled {
		return nil, fmt.Errorf("SMS MFA not verified or disabled")
	}

	// Generate and send code
	code, err := s.createOTPChallenge(ctx, userID, "sms", enrollment.CountryCode+enrollment.PhoneNumber)
	if err != nil {
		return nil, err
	}

	// Get the challenge we just created
	challenge, err := s.getLatestOTPChallenge(ctx, userID, "sms")
	if err != nil {
		return nil, err
	}

	challenge.IPAddress = ipAddress
	challenge.UserAgent = userAgent

	// Send SMS — a failure fails the challenge; the user can retry.
	if err := s.sendSMSOTP(ctx, enrollment.CountryCode+enrollment.PhoneNumber, code); err != nil {
		s.logger.Error("Failed to send SMS OTP", zap.Error(err))
		return nil, fmt.Errorf("failed to send SMS code: %w", err)
	}

	s.logger.Info("SMS OTP challenge created",
		zap.String("user_id", userID),
		zap.String("challenge_id", challenge.ID))

	return challenge, nil
}

// --- Email OTP MFA Methods ---

// EnrollEmailOTP starts Email OTP MFA enrollment for a user
func (s *Service) EnrollEmailOTP(ctx context.Context, userID, emailAddress string) (*EmailOTPEnrollment, string, error) {
	// Refuse up front, before any DB use (see EnrollSMS).
	if s.emailService == nil {
		return nil, "", ErrEmailOTPMFANotConfigured
	}

	// Check if already enrolled
	existing, _ := s.GetEmailOTPEnrollment(ctx, userID)
	if existing != nil {
		return nil, "", fmt.Errorf("Email OTP MFA already enrolled")
	}

	enrollment := &EmailOTPEnrollment{
		ID:           uuid.New().String(),
		UserID:       userID,
		EmailAddress: emailAddress,
		Enabled:      true,
		CreatedAt:    time.Now(),
	}

	if err := s.storeEmailOTPEnrollment(ctx, enrollment); err != nil {
		return nil, "", fmt.Errorf("failed to store Email OTP enrollment: %w", err)
	}

	// Generate and send verification code
	code, err := s.createOTPChallenge(ctx, userID, "email", emailAddress)
	if err != nil {
		return nil, "", fmt.Errorf("failed to create verification challenge: %w", err)
	}

	// A send failure fails the call (see EnrollSMS).
	if err := s.sendEmailOTP(ctx, emailAddress, code); err != nil {
		s.logger.Error("Failed to send Email OTP", zap.Error(err))
		return nil, "", fmt.Errorf("failed to send verification code: %w", err)
	}

	s.logger.Info("Email OTP MFA enrollment started",
		zap.String("user_id", userID),
		zap.String("email", maskEmail(emailAddress)))

	return enrollment, code, nil
}

// GetEmailOTPEnrollment returns the Email OTP enrollment for a user
func (s *Service) GetEmailOTPEnrollment(ctx context.Context, userID string) (*EmailOTPEnrollment, error) {
	query := `
		SELECT id, user_id, email_address, enabled, created_at, last_used_at
		FROM mfa_email_otp
		WHERE user_id = $1 AND org_id = (SELECT org_id FROM users WHERE id = $1)
	`

	var enrollment EmailOTPEnrollment
	err := s.db.Pool.QueryRow(orgctx.WithBypassRLS(ctx), query, userID).Scan(
		&enrollment.ID,
		&enrollment.UserID,
		&enrollment.EmailAddress,
		&enrollment.Enabled,
		&enrollment.CreatedAt,
		&enrollment.LastUsedAt,
	)
	if err != nil {
		return nil, err
	}

	return &enrollment, nil
}

// DeleteEmailOTPEnrollment removes Email OTP MFA for a user
func (s *Service) DeleteEmailOTPEnrollment(ctx context.Context, userID string) error {
	query := `DELETE FROM mfa_email_otp WHERE user_id = $1 AND org_id = (SELECT org_id FROM users WHERE id = $1)`
	result, err := s.db.Pool.Exec(orgctx.WithBypassRLS(ctx), query, userID)
	if err != nil {
		return fmt.Errorf("failed to delete Email OTP enrollment: %w", err)
	}

	if result.RowsAffected() == 0 {
		return fmt.Errorf("Email OTP enrollment not found")
	}

	s.logger.Info("Email OTP MFA enrollment deleted", zap.String("user_id", userID))
	return nil
}

// CreateEmailOTPChallenge creates a new Email OTP challenge for authentication
func (s *Service) CreateEmailOTPChallenge(ctx context.Context, userID, ipAddress, userAgent string) (*OTPChallenge, error) {
	// Refuse up front, before any DB use (see EnrollSMS).
	if s.emailService == nil {
		return nil, ErrEmailOTPMFANotConfigured
	}

	enrollment, err := s.GetEmailOTPEnrollment(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("Email OTP MFA not enrolled: %w", err)
	}

	if !enrollment.Enabled {
		return nil, fmt.Errorf("Email OTP MFA disabled")
	}

	// Generate and send code
	code, err := s.createOTPChallenge(ctx, userID, "email", enrollment.EmailAddress)
	if err != nil {
		return nil, err
	}

	// Get the challenge we just created
	challenge, err := s.getLatestOTPChallenge(ctx, userID, "email")
	if err != nil {
		return nil, err
	}

	challenge.IPAddress = ipAddress
	challenge.UserAgent = userAgent

	// Send email — a failure fails the challenge; the user can retry.
	if err := s.sendEmailOTP(ctx, enrollment.EmailAddress, code); err != nil {
		s.logger.Error("Failed to send Email OTP", zap.Error(err))
		return nil, fmt.Errorf("failed to send email code: %w", err)
	}

	s.logger.Info("Email OTP challenge created",
		zap.String("user_id", userID),
		zap.String("challenge_id", challenge.ID))

	return challenge, nil
}

// --- Common OTP Methods ---

// VerifyOTP verifies an OTP code for any method (sms or email)
func (s *Service) VerifyOTP(ctx context.Context, userID, method, code string) error {
	challenge, err := s.verifyOTPCode(ctx, userID, method, code)
	if err != nil {
		return err
	}

	// Update last used timestamp
	switch method {
	case "sms":
		s.updateSMSLastUsed(ctx, userID)
	case "email":
		s.updateEmailOTPLastUsed(ctx, userID)
	}

	s.logger.Info("OTP verified successfully",
		zap.String("user_id", userID),
		zap.String("method", method),
		zap.String("challenge_id", challenge.ID))

	return nil
}

// GetUserMFAMethods returns all enrolled MFA methods for a user
func (s *Service) GetUserMFAMethods(ctx context.Context, userID string) (map[string]bool, error) {
	methods := make(map[string]bool)

	// Check TOTP
	totpStatus, _ := s.GetTOTPStatus(ctx, userID)
	methods["totp"] = totpStatus != nil && totpStatus.Enabled

	// Check SMS
	sms, _ := s.GetSMSEnrollment(ctx, userID)
	methods["sms"] = sms != nil && sms.Verified && sms.Enabled

	// Check Email OTP
	email, _ := s.GetEmailOTPEnrollment(ctx, userID)
	methods["email"] = email != nil && email.Enabled

	// Check Push MFA
	pushDevices, _ := s.GetPushMFADevices(ctx, userID)
	methods["push"] = len(pushDevices) > 0

	// Check WebAuthn
	webauthnCreds, _ := s.GetWebAuthnCredentials(ctx, userID)
	methods["webauthn"] = len(webauthnCreds) > 0

	// Check backup codes
	backupCount, _ := s.GetRemainingBackupCodes(ctx, userID)
	methods["backup"] = backupCount > 0

	return methods, nil
}

// --- Helper Functions ---

func (s *Service) createOTPChallenge(ctx context.Context, userID, method, recipient string) (string, error) {
	cfg := s.otpConfig()

	// Rate limit check
	count, err := s.countRecentOTPChallenges(ctx, userID, method, cfg.RateLimitWindow)
	if err != nil {
		return "", fmt.Errorf("failed to check rate limit: %w", err)
	}
	if count >= cfg.MaxCodesPerHour {
		return "", fmt.Errorf("too many OTP requests, please try again later")
	}

	// Generate code
	code := generateOTPCode(cfg.CodeLength)
	challengeID := uuid.New().String()
	codeHash := s.hashOTPCode(challengeID, code)

	// One clock reading for both, so the stored lifetime is exactly the one the
	// administrator configured. Two calls to time.Now() put whatever elapsed
	// between them into the code's life — invisible at microseconds, and the
	// difference between a record that says what was asked for and one that
	// nearly does.
	now := time.Now()
	challenge := &OTPChallenge{
		ID:          challengeID,
		UserID:      userID,
		Method:      method,
		Recipient:   recipient,
		CodeHash:    codeHash,
		Attempts:    0,
		MaxAttempts: cfg.MaxAttempts,
		Status:      "pending",
		CreatedAt:   now,
		ExpiresAt:   now.Add(cfg.ExpirationTime),
	}

	if err := s.storeOTPChallenge(ctx, challenge); err != nil {
		return "", fmt.Errorf("failed to store challenge: %w", err)
	}

	return code, nil
}

func (s *Service) verifyOTPCode(ctx context.Context, userID, method, code string) (*OTPChallenge, error) {
	challenge, err := s.getLatestOTPChallenge(ctx, userID, method)
	if err != nil {
		return nil, fmt.Errorf("no pending challenge found")
	}

	if challenge.Status != "pending" {
		return nil, fmt.Errorf("challenge already %s", challenge.Status)
	}

	if time.Now().After(challenge.ExpiresAt) {
		challenge.Status = "expired"
		s.updateOTPChallengeStatus(ctx, challenge)
		return nil, fmt.Errorf("OTP code expired")
	}

	// Count this guess, and only while the challenge is under its limit, in
	// the statement that counts it.
	//
	// The limit was a read of attempts, a comparison in Go and a separate
	// increment whose error was discarded, so guesses sent together all read
	// the same count and all passed the comparison: one challenge took many
	// more guesses than max_attempts. The row lock serialises the increments
	// now, and a guess that finds the challenge spent, failed or at its limit
	// gets no row and is refused before the code is looked at.
	attempts, err := s.claimOTPAttempt(ctx, challenge.ID)
	if errors.Is(err, pgx.ErrNoRows) {
		s.failOTPChallenge(ctx, challenge.ID)
		return nil, fmt.Errorf("maximum attempts exceeded")
	}
	if err != nil {
		s.logger.Error("could not count an OTP verification attempt; refusing it", zap.Error(err))
		return nil, fmt.Errorf("could not record the verification attempt")
	}
	challenge.Attempts = attempts

	// Verify code
	if subtle.ConstantTimeCompare([]byte(s.hashOTPCode(challenge.ID, code)), []byte(challenge.CodeHash)) != 1 {
		if attempts >= challenge.MaxAttempts {
			s.failOTPChallenge(ctx, challenge.ID)
			return nil, fmt.Errorf("invalid OTP code, maximum attempts exceeded")
		}
		return nil, fmt.Errorf("invalid OTP code, %d attempts remaining", challenge.MaxAttempts-attempts)
	}

	// Spend the challenge. The status write decides it, so two requests
	// carrying the right code verify it once: it was an unconditional UPDATE
	// whose error was discarded, and both were told the code was good.
	verifiedAt, err := s.spendOTPChallenge(ctx, challenge.ID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("no pending challenge found")
	}
	if err != nil {
		s.logger.Error("could not spend an OTP challenge; refusing the verification", zap.Error(err))
		return nil, fmt.Errorf("could not record the verification")
	}
	challenge.Status = "verified"
	challenge.VerifiedAt = &verifiedAt

	return challenge, nil
}

func (s *Service) storeSMSEnrollment(ctx context.Context, enrollment *SMSEnrollment) error {
	query := `
		INSERT INTO mfa_sms (id, org_id, user_id, phone_number, country_code, verified, enabled, created_at)
		VALUES ($1, (SELECT org_id FROM users WHERE id = $2), $2, $3, $4, $5, $6, $7)
	`
	_, err := s.db.Pool.Exec(orgctx.WithBypassRLS(ctx), query,
		enrollment.ID,
		enrollment.UserID,
		enrollment.PhoneNumber,
		enrollment.CountryCode,
		enrollment.Verified,
		enrollment.Enabled,
		enrollment.CreatedAt,
	)
	return err
}

func (s *Service) updateSMSEnrollment(ctx context.Context, enrollment *SMSEnrollment) error {
	//orgscope:ignore enrolment id came from the caller's own GetSMSEnrollment read, which is scoped by the session user's org
	query := `
		UPDATE mfa_sms
		SET phone_number = $1, country_code = $2, verified = $3, enabled = $4, verified_at = $5
		WHERE id = $6
	`
	_, err := s.db.Pool.Exec(orgctx.WithBypassRLS(ctx), query,
		enrollment.PhoneNumber,
		enrollment.CountryCode,
		enrollment.Verified,
		enrollment.Enabled,
		enrollment.VerifiedAt,
		enrollment.ID,
	)
	return err
}

func (s *Service) updateSMSLastUsed(ctx context.Context, userID string) {
	query := `UPDATE mfa_sms SET last_used_at = $1 WHERE user_id = $2 AND org_id = (SELECT org_id FROM users WHERE id = $2)`
	s.db.Pool.Exec(orgctx.WithBypassRLS(ctx), query, time.Now(), userID)
}

func (s *Service) storeEmailOTPEnrollment(ctx context.Context, enrollment *EmailOTPEnrollment) error {
	query := `
		INSERT INTO mfa_email_otp (id, org_id, user_id, email_address, enabled, created_at)
		VALUES ($1, (SELECT org_id FROM users WHERE id = $2), $2, $3, $4, $5)
	`
	_, err := s.db.Pool.Exec(orgctx.WithBypassRLS(ctx), query,
		enrollment.ID,
		enrollment.UserID,
		enrollment.EmailAddress,
		enrollment.Enabled,
		enrollment.CreatedAt,
	)
	return err
}

func (s *Service) updateEmailOTPLastUsed(ctx context.Context, userID string) {
	query := `UPDATE mfa_email_otp SET last_used_at = $1 WHERE user_id = $2 AND org_id = (SELECT org_id FROM users WHERE id = $2)`
	s.db.Pool.Exec(orgctx.WithBypassRLS(ctx), query, time.Now(), userID)
}

func (s *Service) storeOTPChallenge(ctx context.Context, challenge *OTPChallenge) error {
	query := `
		INSERT INTO mfa_otp_challenges
		(id, org_id, user_id, method, recipient, code_hash, attempts, max_attempts, status, ip_address, user_agent, created_at, expires_at)
		VALUES ($1, (SELECT org_id FROM users WHERE id = $2), $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
	`
	_, err := s.db.Pool.Exec(orgctx.WithBypassRLS(ctx), query,
		challenge.ID,
		challenge.UserID,
		challenge.Method,
		challenge.Recipient,
		challenge.CodeHash,
		challenge.Attempts,
		challenge.MaxAttempts,
		challenge.Status,
		challenge.IPAddress,
		challenge.UserAgent,
		challenge.CreatedAt,
		challenge.ExpiresAt,
	)
	return err
}

func (s *Service) getLatestOTPChallenge(ctx context.Context, userID, method string) (*OTPChallenge, error) {
	query := `
		SELECT id, user_id, method, recipient, code_hash, attempts, max_attempts,
		       status, ip_address, user_agent, created_at, expires_at, verified_at
		FROM mfa_otp_challenges
		WHERE user_id = $1 AND method = $2 AND status = 'pending'
		  AND org_id = (SELECT org_id FROM users WHERE id = $1)
		ORDER BY created_at DESC
		LIMIT 1
	`

	var challenge OTPChallenge
	err := s.db.Pool.QueryRow(orgctx.WithBypassRLS(ctx), query, userID, method).Scan(
		&challenge.ID,
		&challenge.UserID,
		&challenge.Method,
		&challenge.Recipient,
		&challenge.CodeHash,
		&challenge.Attempts,
		&challenge.MaxAttempts,
		&challenge.Status,
		&challenge.IPAddress,
		&challenge.UserAgent,
		&challenge.CreatedAt,
		&challenge.ExpiresAt,
		&challenge.VerifiedAt,
	)
	if err != nil {
		return nil, err
	}

	return &challenge, nil
}

func (s *Service) updateOTPChallengeStatus(ctx context.Context, challenge *OTPChallenge) error {
	//orgscope:ignore challenge id came from getLatestOTPChallenge, which is scoped by the session user's org
	query := `UPDATE mfa_otp_challenges SET status = $1, verified_at = $2 WHERE id = $3`
	_, err := s.db.Pool.Exec(orgctx.WithBypassRLS(ctx), query, challenge.Status, challenge.VerifiedAt, challenge.ID)
	return err
}

// claimOTPAttempt counts one guess against a pending challenge that is under
// its limit, and returns the count including it. pgx.ErrNoRows means the
// challenge is not pending or its guesses are used up.
func (s *Service) claimOTPAttempt(ctx context.Context, challengeID string) (int, error) {
	//orgscope:ignore challenge id came from getLatestOTPChallenge, which is scoped by the session user's org
	query := `UPDATE mfa_otp_challenges SET attempts = attempts + 1
	          WHERE id = $1 AND status = 'pending' AND attempts < max_attempts
	          RETURNING attempts`
	var attempts int
	err := s.db.Pool.QueryRow(orgctx.WithBypassRLS(ctx), query, challengeID).Scan(&attempts)
	return attempts, err
}

// failOTPChallenge closes a pending challenge whose guesses are used up. It is
// bookkeeping: claimOTPAttempt refuses such a challenge whatever its status.
func (s *Service) failOTPChallenge(ctx context.Context, challengeID string) {
	//orgscope:ignore challenge id came from getLatestOTPChallenge, which is scoped by the session user's org
	query := `UPDATE mfa_otp_challenges SET status = 'failed'
	          WHERE id = $1 AND status = 'pending' AND attempts >= max_attempts`
	//silentwrite:ok the refusal is claimOTPAttempt's, which counts against max_attempts on every guess; this row only labels a challenge already refused for good
	s.db.Pool.Exec(orgctx.WithBypassRLS(ctx), query, challengeID)
}

// spendOTPChallenge marks a pending, unexpired challenge verified and returns
// when. pgx.ErrNoRows means another request spent it first, or it expired.
func (s *Service) spendOTPChallenge(ctx context.Context, challengeID string) (time.Time, error) {
	//orgscope:ignore challenge id came from getLatestOTPChallenge, which is scoped by the session user's org
	query := `UPDATE mfa_otp_challenges SET status = 'verified', verified_at = NOW()
	          WHERE id = $1 AND status = 'pending' AND expires_at > NOW()
	          RETURNING verified_at`
	var at time.Time
	err := s.db.Pool.QueryRow(orgctx.WithBypassRLS(ctx), query, challengeID).Scan(&at)
	return at, err
}

func (s *Service) countRecentOTPChallenges(ctx context.Context, userID, method string, window time.Duration) (int, error) {
	query := `
		SELECT COUNT(*) FROM mfa_otp_challenges
		WHERE user_id = $1 AND method = $2 AND created_at > $3
		  AND org_id = (SELECT org_id FROM users WHERE id = $1)
	`
	var count int
	err := s.db.Pool.QueryRow(orgctx.WithBypassRLS(ctx), query, userID, method, time.Now().Add(-window)).Scan(&count)
	return count, err
}

func (s *Service) sendSMSOTP(ctx context.Context, phoneNumber, code string) error {
	// Fail closed with no provider: returning nil here used to make callers
	// report "code sent" for a code that went nowhere — while writing the
	// plaintext OTP into the logs. Codes are credentials; never log them.
	provider := s.getSMSProvider()
	if provider == nil {
		return ErrSMSMFANotConfigured
	}

	if err := provider.SendOTP(ctx, phoneNumber, code); err != nil {
		// A provider that exists but refuses (sending disabled in config)
		// is the same "factor unavailable" state as no provider at all.
		if errors.Is(err, sms.ErrSMSSendingDisabled) {
			return ErrSMSMFANotConfigured
		}
		return err
	}
	return nil
}

func (s *Service) sendEmailOTP(ctx context.Context, email, code string) error {
	// Fail closed with no email service (see sendSMSOTP).
	if s.emailService == nil {
		return ErrEmailOTPMFANotConfigured
	}

	return s.emailService.SendAsync(ctx, email, "Your verification code", "otp", map[string]interface{}{
		"Code":      code,
		"ExpiresIn": "5 minutes",
	})
}

// generateOTPCode generates a random numeric OTP code of specified length
func generateOTPCode(length int) string {
	if length <= 0 {
		length = 6
	}

	max := new(big.Int)
	max.SetString(repeatString("9", length), 10)
	max.Add(max, big.NewInt(1))

	n, err := rand.Int(rand.Reader, max)
	if err != nil {
		// Fallback to less secure but functional method
		n = big.NewInt(123456)
	}

	return fmt.Sprintf("%0*d", length, n.Int64())
}

func repeatString(s string, count int) string {
	result := ""
	for i := 0; i < count; i++ {
		result += s
	}
	return result
}

// hashOTPCode is an HMAC of the code under ENCRYPTION_KEY, bound to its
// challenge. A plain digest of six digits is undone by trying them all.
func (s *Service) hashOTPCode(challengeID, code string) string {
	var key string
	if s.cfg != nil {
		key = s.cfg.EncryptionKey
	}
	h := hmac.New(sha256.New, []byte("otp-code:"+key))
	h.Write([]byte(challengeID + ":" + code))
	return hex.EncodeToString(h.Sum(nil))
}

// maskPhone masks a phone number for logging (e.g., ***1234)
func maskPhone(phone string) string {
	if len(phone) <= 4 {
		return "****"
	}
	return "***" + phone[len(phone)-4:]
}

// maskEmail masks an email address for logging (e.g., j***@example.com)
func maskEmail(email string) string {
	at := 0
	for i, c := range email {
		if c == '@' {
			at = i
			break
		}
	}
	if at <= 1 {
		return "***@***"
	}
	return string(email[0]) + "***" + email[at:]
}

// SMSFactorAvailable reports whether the SMS factor can really be used: a
// provider is wired and, when it can say so (sms.Service.Ready), sending is
// enabled with a non-mock provider. Surfaces that offer SMS enrolment check
// this so they never offer a factor that would answer ErrSMSMFANotConfigured.
func (s *Service) SMSFactorAvailable() bool {
	p := s.getSMSProvider()
	if p == nil {
		return false
	}
	if r, ok := p.(interface{ Ready() bool }); ok {
		return r.Ready()
	}
	return true
}
