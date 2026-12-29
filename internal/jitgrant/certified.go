package jitgrant

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// AdministratorsSQL lists the organization's ($1) administrators who can sign
// in: enabled, not external, holding admin or super_admin now.
const AdministratorsSQL = `
	SELECT u.id::text FROM users u
	  JOIN user_roles ur ON ur.user_id = u.id AND ur.org_id = u.org_id
	       AND (ur.expires_at IS NULL OR ur.expires_at > NOW())
	  JOIN roles r ON r.id = ur.role_id AND r.org_id = u.org_id AND r.name IN ('admin', 'super_admin')
	 WHERE u.org_id = $1 AND u.enabled AND COALESCE(u.user_type, '') <> 'external'
	 ORDER BY r.name, u.created_at, u.id`

// ErrLastAdministrator is what RevokeKeepingAdministrator answers instead of
// leaving the organization with no administrator.
var ErrLastAdministrator = errors.New("this is the organization's last administrator role")

// RevokeKeepingAdministrator is RevokeCertified, refused with
// ErrLastAdministrator when it would leave the organization with no
// administrator who can sign in. The caller then rolls tx back. The
// administrator roles stay locked until tx ends, so of two revocations the
// second sees what the first removed.
func RevokeKeepingAdministrator(ctx context.Context, tx pgx.Tx, resourceType string, userID, resourceID *string, orgID string) error {
	if _, err := tx.Exec(ctx,
		`SELECT id FROM roles WHERE org_id = $1 AND name IN ('admin', 'super_admin') ORDER BY id FOR NO KEY UPDATE`, orgID); err != nil {
		return err
	}
	hasAdministrator := func() (ok bool, err error) {
		err = tx.QueryRow(ctx, `SELECT EXISTS (`+AdministratorsSQL+`)`, orgID).Scan(&ok)
		return ok, err
	}
	before, err := hasAdministrator()
	if err != nil {
		return err
	}
	if err := RevokeCertified(ctx, tx, resourceType, userID, resourceID, orgID); err != nil {
		return err
	}
	after, err := hasAdministrator()
	if err != nil {
		return err
	}
	if before && !after {
		return ErrLastAdministrator
	}
	return nil
}

// RevokeCertified removes the access an attestation item names, for a
// reviewer's revocation and for the one a campaign's due date makes. userID is
// nil for access that is no user's: a vault grant is removed by its own id and
// a rotation policy is disabled. An entitlement item names a role.
func RevokeCertified(ctx context.Context, q Execer, resourceType string, userID, resourceID *string, orgID string) error {
	if resourceID == nil {
		return nil
	}
	var sql string
	args := []any{*resourceID, orgID}
	switch resourceType {
	case "vault_access":
		sql = "DELETE FROM vault_access_grants WHERE id = $1 AND org_id = $2"
	case "rotation_policy":
		sql = "UPDATE credential_rotation_policies SET enabled = false, updated_at = NOW() WHERE id = $1 AND org_id = $2"
	case "role", "entitlement":
		sql = "DELETE FROM user_roles WHERE role_id = $1 AND org_id = $2 AND user_id = $3"
	case "application":
		sql = "DELETE FROM user_application_assignments WHERE application_id = $1 AND org_id = $2 AND user_id = $3"
	case "group":
		sql = "DELETE FROM group_memberships WHERE group_id = $1 AND org_id = $2 AND user_id = $3"
	default:
		return nil
	}
	if resourceType != "vault_access" && resourceType != "rotation_policy" {
		if userID == nil {
			return nil
		}
		args = append(args, *userID)
	}
	_, err := q.Exec(ctx, sql, args...)
	return err
}
