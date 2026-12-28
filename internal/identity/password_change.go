package identity

import (
	"context"
	"errors"
	"fmt"

	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/logsafe"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/common/pwhash"
)

// PasswordChangeError is a refusal the person can act on. Message is shown to
// them.
type PasswordChangeError struct{ Message string }

func (e *PasswordChangeError) Error() string { return e.Message }

// MustChangePassword reports whether a sign-in with the user's password has to
// end in a new one: an administrator set it, or asked for a change. Entra ID
// holds its own accounts' passwords, and one of those never signs in with a
// password here.
func (s *Service) MustChangePassword(ctx context.Context, userID string) (must bool, err error) {
	org, err := orgctx.From(ctx)
	if err != nil {
		return false, err
	}
	err = s.db.Pool.QueryRow(ctx, `
		SELECT password_must_change AND COALESCE(source, '') <> 'azure_ad'
		FROM users WHERE id = $1 AND org_id = $2`, userID, org.ID).Scan(&must)
	return must, err
}

// ChangeOwnPassword replaces the password of a person who proves the current
// one, here or in their directory, and ends their sessions but keepSessionID.
// A *PasswordChangeError is a refusal. The warnings are for a directory
// account: its directory took the new password, which cannot be undone, and
// something here did not follow.
func (s *Service) ChangeOwnPassword(ctx context.Context, userID, current, next, keepSessionID string) (warnings []string, err error) {
	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, err
	}
	var source, directoryID, passwordHash *string
	var username, address string
	if err := s.db.Pool.QueryRow(ctx, `
		SELECT username, COALESCE(email, ''), source, directory_id, password_hash FROM users WHERE id = $1 AND org_id = $2
	`, userID, org.ID).Scan(&username, &address, &source, &directoryID, &passwordHash); err != nil {
		return nil, fmt.Errorf("read the account: %w", err)
	}

	if source != nil && *source == "azure_ad" {
		return nil, &PasswordChangeError{"Password is managed by Azure Active Directory. Use the Azure AD portal or your organization's self-service password reset."}
	}

	if source != nil && (*source == "ldap" || *source == "active_directory") && directoryID != nil && s.directoryService != nil {
		if err := s.CheckNewDirectoryPassword(ctx, next, username, address); err != nil {
			return nil, &PasswordChangeError{err.Error()}
		}
		if err := s.directoryService.ChangePassword(ctx, *directoryID, username, current, next); err != nil {
			s.logger.Warn("Directory password change failed", zap.String("user_id", logsafe.Clean(userID)), zap.Error(err))
			return nil, &PasswordChangeError{err.Error()}
		}
		// The directory has the new password, and that cannot be undone from
		// here, so a failed write below must not turn into a failed request:
		// it would send the person back to a form that wants the OLD password,
		// which no longer works. Nor is it a bare success: each half that did
		// not happen is a warning.
		//
		// The other sessions end whether or not the record below is written.
		if err := s.RevokeUserSessionsOnPasswordChange(ctx, userID, keepSessionID); err != nil {
			s.logger.Error("directory password changed, but the user's other sessions were not ended",
				logsafe.String("user_id", userID), zap.Error(err))
			warnings = append(warnings, "Your other sessions could not be signed out; sign them out from your Sessions page, or contact your administrator.")
		}
		if _, err := s.db.Pool.Exec(ctx,
			`UPDATE users SET password_changed_at = NOW(), password_must_change = false WHERE id = $1 AND org_id = $2`,
			userID, org.ID,
		); err != nil {
			s.logger.Error("directory password changed but the local record was not updated; "+
				"password_must_change is still set and the user will be prompted again",
				logsafe.String("user_id", userID), zap.Error(err))
			warnings = append([]string{"Your account record could not be updated, so you may be asked to change it again at your next sign-in — contact your administrator if that happens."}, warnings...)
		}
		return warnings, nil
	}

	// Local user: Argon2id, or bcrypt for a credential not yet upgraded.
	stored := ""
	if passwordHash != nil {
		stored = *passwordHash
	}
	if ok, _, verr := pwhash.Verify(stored, current); verr != nil || !ok {
		if verr != nil {
			s.logger.Error("Stored password hash is unreadable",
				zap.String("user_id", logsafe.Clean(userID)), zap.Error(verr))
		}
		return nil, &PasswordChangeError{"current password is incorrect"}
	}
	err = s.UpdatePassword(ctx, userID, next, keepSessionID)
	var refused *PasswordPolicyError
	if errors.As(err, &refused) {
		return nil, &PasswordChangeError{refused.Error()}
	}
	return nil, err
}
