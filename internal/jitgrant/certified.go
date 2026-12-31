package jitgrant

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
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

// ErrLastAdministrator is what a change answers instead of leaving the
// organization with no administrator who can sign in.
var ErrLastAdministrator = errors.New("this would leave the organization without an administrator: make someone else an administrator first")

// KeepAdministrator runs change, a write to who holds a role or which account
// is enabled, and answers ErrLastAdministrator when it took the organization's
// last administrator who can sign in. The caller then rolls tx back. The
// administrator roles stay locked until tx ends, so of two changes the second
// sees what the first removed. An organization that had no administrator before
// the change is not held to it.
//
// It is for administration: a role, an account or a review decision. What cuts
// a compromised account (the kill switch, quarantine, risk and SSF responses),
// what a time window ends, and a data-subject request do not go through it.
func KeepAdministrator(ctx context.Context, tx pgx.Tx, orgID string, change func() error) error {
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
	if err := change(); err != nil {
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

// Beginner starts a transaction: the pool.
type Beginner interface {
	Begin(ctx context.Context) (pgx.Tx, error)
}

// InTxKeepingAdministrator is KeepAdministrator in a transaction of its own,
// committed when change is kept and rolled back otherwise.
func InTxKeepingAdministrator(ctx context.Context, db Beginner, orgID string, change func(pgx.Tx) error) error {
	tx, err := db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := KeepAdministrator(ctx, tx, orgID, func() error { return change(tx) }); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ExecKeepingAdministrator runs one statement through InTxKeepingAdministrator.
func ExecKeepingAdministrator(ctx context.Context, db Beginner, orgID, sql string, args ...any) (pgconn.CommandTag, error) {
	var tag pgconn.CommandTag
	err := InTxKeepingAdministrator(ctx, db, orgID, func(tx pgx.Tx) (err error) {
		tag, err = tx.Exec(ctx, sql, args...)
		return err
	})
	return tag, err
}

// RevokeKeepingAdministrator is RevokeCertified through KeepAdministrator.
func RevokeKeepingAdministrator(ctx context.Context, tx pgx.Tx, resourceType string, userID, resourceID *string, orgID string) error {
	return KeepAdministrator(ctx, tx, orgID, func() error {
		return RevokeCertified(ctx, tx, resourceType, userID, resourceID, orgID)
	})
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
