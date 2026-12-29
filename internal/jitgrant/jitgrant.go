// Package jitgrant is the one place that knows what a time-bound elevation is
// and how to end one.
//
// THE SHAPE IT REPLACES. The product had two representations of a JIT
// elevation. The live one is an access_requests row: resource_type 'role',
// 'group' or 'application', status 'fulfilled', expires_at set -- created by
// governance's approval workflow, which inserts the assignment
// (user_roles / group_memberships / user_application_assignments), and ended by
// its expiry sweep, which removes it again. The other was the jit_grants table,
// written only by internal/governance/jit.go, which no binary could reach.
//
// So jit_grants has been empty on every install ever run, and five live paths
// aimed at it:
//
//   - internal/access/kill_switch.go revoked jit_grants when an account is
//     compromised, and reported pam_jit_grants_revoked. Zero, every time,
//     while the user kept every time-bound role the product had actually
//     granted them. The emergency control did not sever the elevation, and
//     said "0" in a way that reads as "there were none".
//   - internal/access/lifecycle_sweep.go revoked the elevations of disabled
//     users. Nothing.
//   - internal/identity deprovisioning revoked a leaver's elevations. Nothing.
//   - internal/access/user_access_map.go listed a user's active elevations on
//     User Access 360. Always empty.
//   - internal/portal/service.go counted them on the end user's dashboard.
//     Always 0.
//
// Every one of those now goes through this package, against the rows the
// product has. jit_grants and its unreachable service are deleted in the same
// commit (migration v183).
//
// WHY A LEAF PACKAGE. internal/access, internal/identity, internal/portal and
// internal/governance all need this and none should import another: the shared
// revocation used to live unexported in internal/governance, which is exactly
// why the other three wrote their own SQL against the wrong table. A resource
// type wired in here is wired in everywhere, and there is no second place for
// the next one to be forgotten.
package jitgrant

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Execer is satisfied by both *pgxpool.Pool and pgx.Tx, so a caller can run
// this standalone (a background sweep with no surrounding transaction) or
// inside their own transaction (the reviewer decision path, where recording the
// decision and enforcing it must commit together).
type Execer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// Querier adds the read half, for the calls that have to find the elevations
// before ending them.
type Querier interface {
	Execer
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// Elevation is one time-bound grant a principal currently holds.
type Elevation struct {
	RequestID    string
	ResourceType string
	ResourceID   string
	ResourceName string
	OrgID        string
}

// Revoke removes a single (user, resource) grant from the underlying access
// table. This is the one place role / group / application revocations live --
// shared by the access-review decision path, the certification reviewer path,
// the auto-revoke-after-deadline sweep, the JIT expiry sweep, the kill switch,
// the lifecycle sweep and deprovisioning -- so "revoke" removes the same access
// everywhere and a new resource type is wired in exactly one spot.
//
// An empty orgID skips the org filter (used by background sweeps that run
// without request org context); user_id is globally unique to one org so the
// (user_id, resource_id) key stays org-bounded either way.
//
// An unknown resource type returns an error rather than silently succeeding: a
// review item marked "revoked" while the access survives is precisely the
// silent hole access reviews exist to close, so callers must fail loudly and
// (in the transactional paths) roll the decision back.
func Revoke(ctx context.Context, q Execer, resourceType, userID, resourceID, orgID string) error {
	filter := ""
	args := []any{userID, resourceID}
	if orgID != "" {
		filter = " AND org_id = $3"
		args = append(args, orgID)
	}

	switch resourceType {
	case "role", "privileged_role", "role_assignment":
		// privileged_role and role_assignment review items point at a plain
		// user_roles assignment; the flavor only reflects which review surfaced
		// the row (and, for role_assignment, that its name carries the reach
		// through composite roles). Removing the row is the one lever either has.
		if _, err := q.Exec(ctx,
			`DELETE FROM user_roles WHERE user_id = $1 AND role_id = $2`+filter, args...); err != nil {
			return fmt.Errorf("revoke role: %w", err)
		}
	case "group":
		if _, err := q.Exec(ctx,
			`DELETE FROM group_memberships WHERE user_id = $1 AND group_id = $2`+filter, args...); err != nil {
			return fmt.Errorf("revoke group: %w", err)
		}
	case "application":
		if _, err := q.Exec(ctx,
			`DELETE FROM user_application_assignments WHERE user_id = $1 AND application_id = $2`+filter, args...); err != nil {
			return fmt.Errorf("revoke application: %w", err)
		}
	case "pam_entry":
		// Ended, not deleted: the row stays as the record of what was held
		// and until when, the way internal/pamgrant ends it at the kill
		// switch. Every one of the user's own live grants on the entry ends,
		// standing or request-made, which is what a review's "revoke this
		// access" means. A request's own end goes through RevokeRequest,
		// which ends that request's grant and nothing else.
		if _, err := q.Exec(ctx,
			`UPDATE pam_entry_grants SET expires_at = NOW()
			  WHERE principal_type = 'user' AND principal_id = $1 AND entry_id = $2`+filter+`
			    AND (expires_at IS NULL OR expires_at > NOW())`, args...); err != nil {
			return fmt.Errorf("revoke pam entry grant: %w", err)
		}
	case "vault_access":
		// Ended, not deleted, as at the kill switch: a grant's authorization
		// is its own expiry, read at each reveal.
		if _, err := q.Exec(ctx,
			`UPDATE vault_access_grants SET expires_at = NOW()
			  WHERE principal_type = 'user' AND principal_id = $1 AND secret_id = $2`+filter+`
			    AND (expires_at IS NULL OR expires_at > NOW())`, args...); err != nil {
			return fmt.Errorf("revoke vault grant: %w", err)
		}
	default:
		return fmt.Errorf("unsupported revocation resource type %q", resourceType)
	}
	return nil
}

// RevokeRequest ends the access one fulfilled request granted. A PAM entry
// grant a request wrote carries the request's id (migration v216), so only that
// grant ends, and a standing grant the user holds on the same entry is left
// alone: a request that expires must not take an administrator's grant with
// it. An application assignment, a role assignment and a group membership
// carry their window instead (migrations v222, v223 and v224): the request
// removes the row when its window is the row's, and leaves a standing row and
// one a later request carried past this request's end. For every other type it
// is Revoke, because the assignment row is keyed by the (user, resource) pair
// and nothing else.
func RevokeRequest(ctx context.Context, q Execer, requestID, resourceType, userID, resourceID, orgID string) error {
	if resourceType == "role" {
		filter := ""
		args := []any{requestID, userID, resourceID}
		if orgID != "" {
			filter = " AND ur.org_id = $4"
			args = append(args, orgID)
		}
		if _, err := q.Exec(ctx,
			`DELETE FROM user_roles ur
			  USING access_requests r
			  WHERE r.id = $1 AND ur.user_id = $2 AND ur.role_id = $3`+filter+`
			    AND ur.expires_at IS NOT NULL AND ur.expires_at <= r.expires_at`, args...); err != nil {
			return fmt.Errorf("revoke role assignment of request %s: %w", requestID, err)
		}
		return nil
	}
	if resourceType == "group" {
		filter := ""
		args := []any{requestID, userID, resourceID}
		if orgID != "" {
			filter = " AND gm.org_id = $4"
			args = append(args, orgID)
		}
		if _, err := q.Exec(ctx,
			`DELETE FROM group_memberships gm
			  USING access_requests r
			  WHERE r.id = $1 AND gm.user_id = $2 AND gm.group_id = $3`+filter+`
			    AND gm.expires_at IS NOT NULL AND gm.expires_at <= r.expires_at`, args...); err != nil {
			return fmt.Errorf("revoke group membership of request %s: %w", requestID, err)
		}
		return nil
	}
	if resourceType == "application" {
		filter := ""
		args := []any{requestID, userID, resourceID}
		if orgID != "" {
			filter = " AND uaa.org_id = $4"
			args = append(args, orgID)
		}
		if _, err := q.Exec(ctx,
			`DELETE FROM user_application_assignments uaa
			  USING access_requests r
			  WHERE r.id = $1 AND uaa.user_id = $2 AND uaa.application_id = $3`+filter+`
			    AND uaa.expires_at IS NOT NULL AND uaa.expires_at <= r.expires_at`, args...); err != nil {
			return fmt.Errorf("revoke application assignment of request %s: %w", requestID, err)
		}
		return nil
	}
	if resourceType != "pam_entry" {
		return Revoke(ctx, q, resourceType, userID, resourceID, orgID)
	}
	filter := ""
	args := []any{requestID}
	if orgID != "" {
		filter = " AND org_id = $2"
		args = append(args, orgID)
	}
	if _, err := q.Exec(ctx,
		`UPDATE pam_entry_grants SET expires_at = NOW()
		  WHERE request_id = $1`+filter+`
		    AND (expires_at IS NULL OR expires_at > NOW())`, args...); err != nil {
		return fmt.Errorf("revoke pam entry grant of request %s: %w", requestID, err)
	}
	return nil
}

// TokenCarries reports whether ending a grant of this resource type leaves a
// live credential in an already-issued access token -- which is what decides
// whether the caller must also cut the user's tokens after the row is gone.
//
// The answer is a property of the token, so it is read off what the issuer
// puts in one (internal/oauth builds "roles", "groups" and "permissions" from
// the database at issuance) and what the enforcement point then reads back:
//
//   - role, privileged_role: YES. The enforcement point takes the role list
//     from the token's "roles" claim and resolves that set's permissions
//     itself, so a token issued before the DELETE still names the role and
//     still resolves everything the role grants. This is the whole hole.
//   - group: YES. "groups" is a claim on the token for the same reason, so a
//     token issued before the membership ended still asserts it.
//   - application: NO, and this is a decision, not an oversight.
//     user_application_assignments appears in no claim; access to an
//     application is read from the table at the moment it is used, so the row
//     being gone IS the enforcement. Cutting the token here would force a
//     re-login that changes no decision.
//   - vault_access, vault_credential: NO, for the same reason and one more.
//     A vault grant's authorization IS its own expires_at, read live from
//     vault_access_grants on every reveal, and no claim mirrors it.
//   - rotation_policy: NO. Disabling a credential rotation policy is not a
//     removal of anyone's access; there is no user principal involved.
//   - pam_entry: NO. A PAM entry grant is read from pam_entry_grants at the
//     moment of every connect and reveal (internal/pamgrant.Holds), and no
//     claim mirrors it.
//
// It answers for every resource-type name a sever path in this product uses,
// not only the ones Revoke maps, because the question is about the token
// rather than about which table the row lives in -- and the census test that
// checks every sever path needs one place to ask.
//
// An unknown type answers YES. A type nobody has classified is more likely to
// be a claim someone forgot than a table read live, and the cost of being
// wrong in that direction is one re-authentication rather than access that
// outlives its own expiry.
func TokenCarries(resourceType string) bool {
	switch resourceType {
	case "application", "vault_access", "vault_credential", "rotation_policy", "pam_entry":
		return false
	default:
		return true
	}
}

// activeForUser is the definition of "a time-bound elevation this user holds":
// a fulfilled access request with an expiry that has not passed. vault
// credentials are deliberately excluded -- their authorization is the vault
// grant's own expires_at, there is no assignment row to delete, and the callers
// that care about them (the kill switch, deprovisioning) already expire
// vault_access_grants directly.
const activeForUser = `SELECT id, resource_type, resource_id, COALESCE(resource_name, ''), org_id
	  FROM access_requests
	 WHERE requester_id = $1 AND org_id = $2
	   AND status = 'fulfilled'
	   AND expires_at IS NOT NULL AND expires_at > NOW()
	   AND resource_type <> 'vault_credential'`

// ListActiveForUser returns the elevations a user currently holds, soonest
// expiry first.
func ListActiveForUser(ctx context.Context, q Querier, userID, orgID string) ([]Elevation, error) {
	rows, err := q.Query(ctx, activeForUser+` ORDER BY expires_at`, userID, orgID)
	if err != nil {
		return nil, fmt.Errorf("list active elevations: %w", err)
	}
	defer rows.Close()
	var out []Elevation
	for rows.Next() {
		var e Elevation
		if err := rows.Scan(&e.RequestID, &e.ResourceType, &e.ResourceID, &e.ResourceName, &e.OrgID); err != nil {
			return nil, fmt.Errorf("scan elevation: %w", err)
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list active elevations: %w", err)
	}
	return out, nil
}

// EndAllForUser removes every time-bound elevation a user holds and marks the
// requests that granted them expired. It returns how many it ended.
//
// The count is the number of elevations actually ended, and it is what callers
// report. That matters: the kill switch published this number as
// pam_jit_grants_revoked against a table nothing wrote, so it was always 0 --
// and 0 on that response reads as "this user held none", which is the opposite
// of what an incident responder needs to know.
//
// A failure to remove one assignment stops the run rather than continuing: the
// request must not be marked expired while the access it granted survives,
// which is the same rule the expiry sweep and the review decision path hold to.
func EndAllForUser(ctx context.Context, q Querier, userID, orgID string) (int64, error) {
	elevations, err := ListActiveForUser(ctx, q, userID, orgID)
	if err != nil {
		return 0, err
	}
	var ended int64
	for _, e := range elevations {
		if err := RevokeRequest(ctx, q, e.RequestID, e.ResourceType, userID, e.ResourceID, e.OrgID); err != nil {
			return ended, fmt.Errorf("end elevation %s: %w", e.RequestID, err)
		}
		if _, err := q.Exec(ctx,
			`UPDATE access_requests SET status = 'expired', updated_at = NOW()
			  WHERE id = $1 AND org_id = $2`, e.RequestID, e.OrgID); err != nil {
			return ended, fmt.Errorf("mark elevation %s expired: %w", e.RequestID, err)
		}
		ended++
	}
	return ended, nil
}

// EndAllForDisabledUsers is the install-wide reconcile: every time-bound
// elevation still held by a disabled user, ended. It runs under bypass-RLS from
// the lifecycle sweep, so it takes no org and derives each write's org from the
// row it came from.
//
// It returns the users whose tokens the caller must then cut, deduplicated and
// filtered by TokenCarries, because a count cannot be revoked. This is the
// asymmetry that made the gap easy to miss: EndAllForUser is handed the user,
// so its callers already had the identity they needed, while this one FINDS its
// users and reported only how many it had found. The identities were in hand
// the whole time -- the SELECT above reads requester_id -- and simply were not
// passed back, so the sweep ended the elevation in the database and left every
// token that named it working.
//
// The list is returned alongside the error, not instead of it: a failure part
// way through has already removed real access, and those users must still be
// cut. Dropping them on the error path would make a partial sweep the one case
// that severs access without severing the credential.
//
// The rows are ordered for that same reason. An abort part way through leaves a
// prefix done and a suffix not; with no ORDER BY the next tick would retry a
// differently-ordered set and could keep failing on a different row each time,
// making progress invisible. Soonest expiry first also means the most overdue
// elevation is the one that gets ended before any failure can stop the pass.
func EndAllForDisabledUsers(ctx context.Context, q Querier) (int64, []string, error) {
	rows, err := q.Query(ctx,
		//orgscope:ignore install-wide lifecycle reconcile sweep; each write below is scoped to the org of the row it came from
		`SELECT r.id, r.requester_id, r.resource_type, r.resource_id, r.org_id
		   FROM access_requests r
		   JOIN users u ON u.id = r.requester_id
		  WHERE r.status = 'fulfilled'
		    AND r.expires_at IS NOT NULL AND r.expires_at > NOW()
		    AND r.resource_type <> 'vault_credential'
		    AND u.enabled = false
		  ORDER BY r.expires_at, r.id`)
	if err != nil {
		return 0, nil, fmt.Errorf("list elevations of disabled users: %w", err)
	}
	type row struct{ id, user, rtype, rid, org string }
	var pending []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.user, &r.rtype, &r.rid, &r.org); err != nil {
			rows.Close()
			return 0, nil, fmt.Errorf("scan elevation: %w", err)
		}
		pending = append(pending, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, nil, fmt.Errorf("list elevations of disabled users: %w", err)
	}

	var ended int64
	var cutTokensFor []string
	seen := map[string]bool{}
	for _, r := range pending {
		if err := RevokeRequest(ctx, q, r.id, r.rtype, r.user, r.rid, r.org); err != nil {
			return ended, cutTokensFor, fmt.Errorf("end elevation %s: %w", r.id, err)
		}
		// Collected after the access is actually gone, and only for a type the
		// token carries: one user holding three elevations is cut once, and an
		// elevation that no claim asserts is not a re-login.
		if TokenCarries(r.rtype) && !seen[r.user] {
			seen[r.user] = true
			cutTokensFor = append(cutTokensFor, r.user)
		}
		if _, err := q.Exec(ctx,
			`UPDATE access_requests SET status = 'expired', updated_at = NOW()
			  WHERE id = $1 AND org_id = $2`, r.id, r.org); err != nil {
			return ended, cutTokensFor, fmt.Errorf("mark elevation %s expired: %w", r.id, err)
		}
		ended++
	}
	return ended, cutTokensFor, nil
}

// ActiveForUserPredicate is the WHERE clause that identifies a user's live
// elevations, for the one caller that has to embed it in a larger query: the
// portal dashboard reads six privileged-access counters in a single round trip
// and a Go-side helper would cost five more. It carries no parameters, so the
// caller supplies its own `requester_id = $n AND org_id = $m` alongside it --
// and it is a constant here so the definition of "active elevation" cannot
// drift between the dashboard and the controls that end one.
const ActiveForUserPredicate = `status = 'fulfilled'
	   AND expires_at IS NOT NULL AND expires_at > NOW()
	   AND resource_type <> 'vault_credential'`
