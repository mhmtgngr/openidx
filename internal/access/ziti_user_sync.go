package access

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/logsafe"

	"github.com/openidx/openidx/internal/appaccess"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/common/zitisyncq"
)

// SyncResult represents the result of syncing a single user to Ziti.
type SyncResult struct {
	UserID     string   `json:"user_id"`
	ZitiID     string   `json:"ziti_id"`
	Created    bool     `json:"created"`
	Attributes []string `json:"attributes"`
	Error      string   `json:"error,omitempty"`
}

// BatchSyncResult represents the result of a batch sync operation.
type BatchSyncResult struct {
	UsersSynced  int `json:"users_synced"`
	UsersFailed  int `json:"users_failed"`
	GroupsSynced int `json:"groups_synced"`
}

// SyncStatus represents the current state of user-to-Ziti sync.
type SyncStatus struct {
	Status          string     `json:"status"`
	LastFullSyncAt  *time.Time `json:"last_full_sync_at,omitempty"`
	LastAutoSyncAt  *time.Time `json:"last_auto_sync_at,omitempty"`
	UsersSynced     int        `json:"users_synced"`
	UsersFailed     int        `json:"users_failed"`
	GroupsSynced    int        `json:"groups_synced"`
	UnsyncedUsers   int        `json:"unsynced_users"`
	TotalUsers      int        `json:"total_users"`
	TotalIdentities int        `json:"total_identities"`
}

// getUserGroupNames returns the names of all groups a user belongs to.
func (zm *ZitiManager) getUserGroupNames(ctx context.Context, userID string) ([]string, error) {
	rows, err := zm.db.Pool.Query(ctx,
		//orgscope:ignore Ziti user-sync engine; keyed by globally-unique user_id (a user belongs to exactly one org), so the membership set is org-bounded
		`SELECT g.name, g.org_id FROM groups g
		 JOIN group_memberships gm ON gm.group_id = g.id
		 WHERE gm.user_id = $1
		   AND (gm.expires_at IS NULL OR gm.expires_at > NOW())
		 ORDER BY g.name`, userID)
	if err != nil {
		return nil, fmt.Errorf("query group memberships: %w", err)
	}
	defer rows.Close()

	perOrg := zm.cfg != nil && zm.cfg.ZitiPerOrgAttributes
	var names []string
	for rows.Next() {
		var name string
		var orgID *string
		if err := rows.Scan(&name, &orgID); err != nil {
			continue
		}
		if perOrg {
			name = orgScopedAttr(orgID, name)
		}
		names = append(names, name)
	}
	return names, nil
}

// orgScopedAttr namespaces a Ziti role attribute by its owning org so that two
// tenants' identically named groups (e.g. "engineers") map to distinct overlay
// attributes and cannot dial each other's services. The result is sanitized to
// the Ziti-legal attribute charset (alphanumerics, '-', '.', '_'). A nil/empty
// org falls back to the bare name so global groups keep their existing policies.
func orgScopedAttr(orgID *string, name string) string {
	if orgID == nil || *orgID == "" {
		return sanitizeAttr(name)
	}
	return "org-" + sanitizeAttr(*orgID) + "-" + sanitizeAttr(name)
}

// sanitizeAttr coerces an arbitrary string into the Ziti role-attribute charset.
// Any character outside [A-Za-z0-9._-] becomes '-'; runs are not collapsed so the
// mapping is deterministic and reversible enough for auditing.
func sanitizeAttr(s string) string {
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			c == '.', c == '_', c == '-':
			b = append(b, c)
		default:
			b = append(b, '-')
		}
	}
	return string(b)
}

// SyncUserToZiti creates a Ziti identity for a user if one doesn't exist,
// and syncs their group memberships as role attributes.
func (zm *ZitiManager) SyncUserToZiti(ctx context.Context, userID string) (*SyncResult, error) {
	// Check if the user already has an identity of their own; their devices'
	// rows carry user_id too.
	var existingID string
	err := zm.db.Pool.QueryRow(ctx,
		//orgscope:ignore Ziti user-sync engine; one identity per globally-unique user_id, so the lookup is org-bounded
		`SELECT id FROM ziti_identities WHERE user_id = $1 AND agent_id IS NULL`, userID).Scan(&existingID)
	if err == nil {
		// Already has identity — just sync group attributes
		if syncErr := zm.SyncGroupAttributesForUser(ctx, userID); syncErr != nil {
			return &SyncResult{UserID: userID, Created: false, Error: syncErr.Error()}, syncErr
		}
		return &SyncResult{UserID: userID, Created: false}, nil
	}

	// Fetch user info to verify user exists; capture the user's org so the Ziti
	// identity row is tagged with it (org is derived from the user, since this
	// runs from the background poller without a request context).
	var username, userOrgID string
	err = zm.db.Pool.QueryRow(ctx,
		//orgscope:ignore Ziti user-sync engine; keyed by globally-unique user_id, org_id is selected and propagated to the identity row below
		`SELECT username, org_id FROM users WHERE id = $1 AND enabled = true`, userID).Scan(&username, &userOrgID)
	if err != nil {
		return nil, fmt.Errorf("user %s not found or disabled: %w", userID, err)
	}

	// Get group names + device trust for initial role attributes
	attrs, err := zm.buildUserAttributes(ctx, userID)
	if err != nil {
		zm.logger.Warn("Failed to build attributes for user", zap.String("user_id", userID), zap.Error(err))
		attrs = []string{}
	}

	// Create Ziti identity (name = userID for unique linking). If the controller
	// already has an identity with this name — e.g. seeded out-of-band, or a DB
	// reset left the controller ahead of the ziti_identities table — adopt it
	// rather than failing on the duplicate-name unique constraint. This keeps the
	// sync convergent when the controller and DB drift apart.
	zitiID, enrollmentJWT, err := zm.CreateIdentity(ctx, userID, "User", attrs)
	if err != nil {
		existing := zm.findResourceByName("identities", userID)
		if existing == "" {
			return nil, fmt.Errorf("create ziti identity for user %s: %w", userID, err)
		}
		zm.logger.Info("Adopting pre-existing Ziti identity for user",
			zap.String("user_id", userID), zap.String("ziti_id", existing))
		zitiID = existing
		if perr := zm.PatchIdentityRoleAttributes(ctx, zitiID, attrs); perr != nil {
			zm.logger.Warn("Failed to patch attributes on adopted identity",
				zap.String("user_id", userID), zap.Error(perr))
		}
	}

	// Persist to DB. The insert is a CLAIM, and losing it is not a failure --
	// see persistZitiIdentity.
	attrsJSON, _ := json.Marshal(attrs)
	created, err := zm.persistZitiIdentity(ctx, zitiID, userID, enrollmentJWT, attrsJSON, userOrgID)
	if err != nil {
		return nil, fmt.Errorf("persist ziti identity for user %s: %w", userID, err)
	}
	if !created {
		// Another replica synced this user between our lookup and our insert.
		// Its row carries the identity and the enrolment token; ours would be
		// a duplicate of a name the database keys on. Reporting this as a sync
		// FAILURE is what the poller used to do, once per replica per tick,
		// for a user that had in fact been synced.
		// logsafe: both values reached this process from outside -- the user id
		// travels in from the request that created the user, and the Ziti id
		// comes back from the controller -- and CodeQL flagged exactly this
		// line on the pull request that introduced it.
		zm.logger.Debug("Ziti identity for this user was created by another replica",
			logsafe.String("user_id", userID), logsafe.String("ziti_id", zitiID))
		return &SyncResult{UserID: userID, ZitiID: zitiID, Created: false, Attributes: attrs}, nil
	}

	// When BrowZer is enabled, wire the fresh identity for external-JWT (OIDC)
	// auth so the user can reach BrowZer-enabled services immediately, rather
	// than waiting for the next group-attribute reconcile.
	zm.applyBrowZerAuth(ctx, zitiID, userID)

	zm.logger.Info("Auto-synced user to Ziti identity",
		zap.String("user_id", userID),
		zap.String("username", username),
		zap.String("ziti_id", zitiID),
		zap.Strings("attributes", attrs))

	return &SyncResult{
		UserID:     userID,
		ZitiID:     zitiID,
		Created:    true,
		Attributes: attrs,
	}, nil
}

// persistZitiIdentity writes the identity row and reports whether THIS caller
// created it.
//
// THE POLLER IS CHECK-THEN-ACT ACROSS TWO SYSTEMS, and nothing claimed the
// user. runAutoSync selects up to ten users that have no ziti_identities row,
// and every replica selects the same ten: at the 30-second tick, two replicas
// both find the user unsynced, both ask the controller to create an identity,
// and both try to persist it.
//
// What keeps that from corrupting anything is two unique constraints on the
// same name, one in each system: the Ziti controller rejects a duplicate
// identity name (the loser then adopts the winner's identity, which the create
// path already handles), and ziti_identities.name is UNIQUE with name = the
// user id. So the outcome converges on one identity and one row however many
// replicas run -- READ from the schema and the controller's contract, not
// measured against a controller, because there is none in reach; the DATABASE
// half is measured (ziti_user_sync_claim_testdb_test.go).
//
// What did not converge was the REPORT. The insert raised a unique violation
// and the poller logged "Auto-sync failed for user" -- once per losing replica,
// per tick, for a user that had just been synced successfully. An operator
// watching for sync failures saw one every thirty seconds and it meant nothing,
// which is the kind of alarm that teaches people to ignore the channel.
//
// ON CONFLICT DO NOTHING makes the insert the claim: the caller that writes the
// row is the one that reports a creation, and the one that loses says so
// quietly instead of raising a failure that did not happen.
func (zm *ZitiManager) persistZitiIdentity(ctx context.Context, zitiID, userID, enrollmentJWT string, attrsJSON []byte, userOrgID string) (bool, error) {
	tag, err := zm.db.Pool.Exec(ctx,
		`INSERT INTO ziti_identities (ziti_id, name, identity_type, user_id, enrollment_jwt, attributes, group_attrs_synced_at, org_id)
		 VALUES ($1, $2, 'User', $3, $4, $5, NOW(), $6)
		 ON CONFLICT (name) DO NOTHING`,
		zitiID, userID, userID, enrollmentJWT, attrsJSON, userOrgID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// recordSyncState writes the ziti_user_sync row -- the single row behind the
// console's "Ziti user sync" panel.
//
// It is created 'running' and only these writes ever move it on, so a lost
// 'completed' leaves a finished sync showing as in progress for ever, and a
// lost 'failed' leaves a sync that died looking like one still going. Neither
// changes what was synced, which is why all four were written unchecked; both
// leave an operator watching a panel that will never change again.
func (zm *ZitiManager) recordSyncState(ctx context.Context, what, sql string, args ...any) {
	if _, err := zm.db.Pool.Exec(ctx, sql, args...); err != nil {
		zm.logger.Error("could not record the state of a Ziti user sync; the sync panel is now stuck "+
			"on whatever it last showed", zap.String("stage", what), zap.Error(err))
	}
}

// SyncAllUsersToZiti creates Ziti identities for all users that don't have one,
// and refreshes group attributes for all linked identities.
func (zm *ZitiManager) SyncAllUsersToZiti(ctx context.Context) (*BatchSyncResult, error) {
	// Mark sync as running
	zm.recordSyncState(ctx, "running",
		`UPDATE ziti_user_sync SET status='running', updated_at=NOW()
		 WHERE id = (SELECT id FROM ziti_user_sync LIMIT 1)`)

	// Find all enabled users without Ziti identities
	rows, err := zm.db.Pool.Query(ctx,
		//orgscope:ignore Ziti user-sync background sweep across all orgs (install-wide users -> Ziti mirror)
		`SELECT u.id FROM users u
		 LEFT JOIN ziti_identities zi ON zi.user_id = u.id AND zi.agent_id IS NULL
		 WHERE zi.id IS NULL AND u.enabled = true`)
	if err != nil {
		zm.recordSyncState(ctx, "failed",
			`UPDATE ziti_user_sync SET status='failed', updated_at=NOW()
			 WHERE id = (SELECT id FROM ziti_user_sync LIMIT 1)`)
		return nil, fmt.Errorf("query unsynced users: %w", err)
	}
	defer rows.Close()

	var userIDs []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err == nil {
			userIDs = append(userIDs, id)
		}
	}

	var synced, failed int
	for _, userID := range userIDs {
		if _, err := zm.SyncUserToZiti(ctx, userID); err != nil {
			failed++
			zm.logger.Warn("Failed to sync user to Ziti", zap.String("user_id", userID), zap.Error(err))
		} else {
			synced++
		}
	}

	// Also refresh group attributes for all existing linked identities
	groupResult, _ := zm.SyncAllGroupAttributes(ctx)
	groupsSynced := 0
	if groupResult != nil {
		groupsSynced = groupResult.GroupsSynced
	}

	// Update sync status
	zm.recordSyncState(ctx, "completed",
		`UPDATE ziti_user_sync SET status='completed', last_full_sync_at=NOW(),
		 users_synced=$1, users_failed=$2, groups_synced=$3, updated_at=NOW()
		 WHERE id = (SELECT id FROM ziti_user_sync LIMIT 1)`,
		synced, failed, groupsSynced)

	zm.logger.Info("Batch user sync completed",
		zap.Int("synced", synced), zap.Int("failed", failed), zap.Int("groups_synced", groupsSynced))

	return &BatchSyncResult{
		UsersSynced:  synced,
		UsersFailed:  failed,
		GroupsSynced: groupsSynced,
	}, nil
}

// buildUserAttributes combines group names with device trust attribute.
func (zm *ZitiManager) buildUserAttributes(ctx context.Context, userID string) ([]string, error) {
	groups, err := zm.getUserGroupNames(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("get groups for user %s: %w", userID, err)
	}

	// #device-trusted iff the user has any trusted device.
	// The user identity never carries #device-trusted: trust is a device's
	// own attribute, from its own posture (device_identity.go).
	hasTrusted := false

	// #browzer-users when BrowZer is enabled.
	_, browzer := zm.browzerAuthPolicy(ctx)

	// Per-app markers: one attribute per route-linked application the user is
	// assigned, so the reconciler can fold #app-<uuid> into the service's Dial
	// policy identity roles alongside the blanket #access-proxy-clients/
	// #browzer-users grant (see dialIdentityRoles in ziti_reconciler.go) — added
	// beside the blanket grant while ACCESS_ASSIGNMENT_ENFORCE is off, replacing
	// it once enforcement is on. Applications with no route are gated at
	// /oauth/authorize instead and get no attribute.
	var appAttrs []string
	if orgID := zm.userOrgID(ctx, userID); orgID != "" {
		refs, aerr := appaccess.AppsForUser(ctx, zm.db, userID, orgID)
		if aerr != nil {
			zm.logger.Warn("failed to load app assignments for ziti attributes",
				zap.String("user_id", userID), zap.Error(aerr))
		}
		// Network resources have no route and are reached only over the
		// overlay, so their assignment has to travel as a marker too: the
		// device identity carries it and the network service's Dial policy
		// names it (networkDialPolicy).
		network := zm.networkAppIDs(ctx, orgID, refs)
		for _, r := range refs {
			if r.RouteID != "" || network[r.ID] {
				appAttrs = append(appAttrs, appMarkerAttr(r.ID))
			}
		}
		// A live JIT network grant: a fulfilled network_service request whose
		// window is open carries its jit-<request-id> attribute, which its own
		// Dial policy names (network_grant_worker.go). The sync rewrites the
		// whole set, so it keeps that attribute while the window lasts, and
		// leaves it out once the window has ended.
		jit, jerr := zm.liveJITAttributes(ctx, userID, orgID)
		if jerr != nil {
			zm.logger.Warn("failed to load JIT network grants for ziti attributes",
				zap.String("user_id", userID), zap.Error(jerr))
		}
		appAttrs = append(appAttrs, jit...)
	}

	attrs := assembleAttributes(groups, hasTrusted, browzer, appAttrs)

	// Per-org overlay scoping (Wave A2): when the flag is on, tag the identity
	// with a bare org marker (org-<id>) so the reconciler's per-org Dial policy
	// (openidx-orgdial-*) grants this identity only its OWN org's services. Off
	// by default → no extra attribute, install-wide behavior unchanged.
	if zm.cfg != nil && zm.cfg.ZitiPerOrgAttributes {
		if orgID := zm.userOrgID(ctx, userID); orgID != "" {
			attrs = append(attrs, orgMarkerAttr(orgID))
		}
	}
	return attrs, nil
}

// networkAppIDs reports which of refs are network resources (kind 'network').
// A failure to read leaves them out, which is the narrower answer.
func (zm *ZitiManager) networkAppIDs(ctx context.Context, orgID string, refs []appaccess.AppRef) map[string]bool {
	out := map[string]bool{}
	var ids []string
	for _, r := range refs {
		if r.RouteID == "" {
			ids = append(ids, r.ID)
		}
	}
	if len(ids) == 0 {
		return out
	}
	rows, err := zm.db.Pool.Query(ctx,
		`SELECT id::text FROM applications WHERE org_id = $1 AND id::text = ANY($2) AND kind = 'network'`, orgID, ids)
	if err != nil {
		zm.logger.Debug("network app markers unavailable", zap.Error(err))
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			out[id] = true
		}
	}
	return out
}

// liveJITAttributes returns the jit-<request-id> attributes of the user's
// network_service requests whose window is open.
func (zm *ZitiManager) liveJITAttributes(ctx context.Context, userID, orgID string) ([]string, error) {
	rows, err := zm.db.Pool.Query(ctx,
		`SELECT 'jit-' || id::text FROM access_requests
		  WHERE requester_id = $1 AND org_id = $2 AND resource_type = 'network_service'
		    AND status = 'fulfilled' AND expires_at > NOW()
		  ORDER BY id`, userID, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var attr string
		if err := rows.Scan(&attr); err != nil {
			return nil, err
		}
		out = append(out, attr)
	}
	return out, rows.Err()
}

// userOrgID returns the user's org_id (or "" on miss). Small helper so
// buildUserAttributes can stamp the per-org marker without widening
// getUserGroupNames' contract.
func (zm *ZitiManager) userOrgID(ctx context.Context, userID string) string {
	var orgID *string
	err := zm.db.Pool.QueryRow(ctx,
		//orgscope:ignore Ziti user-sync engine; keyed by globally-unique user_id, selects that user's own org_id
		`SELECT org_id FROM users WHERE id = $1`, userID).Scan(&orgID)
	if err != nil || orgID == nil {
		return ""
	}
	return *orgID
}

// appMarkerAttr is the identity role attribute that carries an application
// assignment onto the overlay. It is keyed on the application UUID, never its
// name: buildUserAttributes replaces the whole attribute set on every sync, so
// a rename would silently drop the user's reach.
func appMarkerAttr(appID string) string { return "app-" + appID }

// assembleAttributes is the pure attribute-assembly for a synced Ziti identity,
// factored out of buildUserAttributes so the policy can be unit-tested without a
// database. The canonical set is:
//   - the user's group names,
//   - #enrolled-users on EVERY identity (Tier 1 dial gate: any enrolled user),
//   - #device-trusted iff the user has a trusted device (Tier 2 dial gate),
//   - #browzer-users iff BrowZer is enabled,
//   - one #app-<uuid> per route-linked application the user is assigned, and
//     one #jit-<request-id> per network_service request whose window is open.
//
// This is the whole roleAttributes set; the periodic group-attribute reconcile
// replaces roleAttributes wholesale, so anything omitted here is stripped off.
func assembleAttributes(groups []string, deviceTrusted, browzer bool, appAttrs []string) []string {
	attrs := make([]string, 0, len(groups)+len(appAttrs)+3)
	attrs = append(attrs, groups...)
	// Every enrolled identity carries #enrolled-users so the Tier-1 dial policy
	// (#enrolled-users -> Tier-1 services) applies to any logged-in user.
	attrs = append(attrs, "enrolled-users")
	if deviceTrusted {
		attrs = append(attrs, "device-trusted")
	}
	if browzer {
		attrs = append(attrs, "browzer-users")
	}
	attrs = append(attrs, appAttrs...)
	return attrs
}

// browzerAuthPolicy returns the BrowZer auth-policy id when BrowZer is enabled,
// otherwise ("", false). Cheap single-row lookup; returns false (no error) when
// the ziti_browzer_config table is absent or BrowZer is off, so callers can use
// it as a fast feature gate without incurring any Ziti API calls.
func (zm *ZitiManager) browzerAuthPolicy(ctx context.Context) (string, bool) {
	var authPolicyID string
	var enabled bool
	err := zm.db.Pool.QueryRow(ctx,
		`SELECT COALESCE(auth_policy_id,''), COALESCE(enabled,false) FROM ziti_browzer_config LIMIT 1`).
		Scan(&authPolicyID, &enabled)
	if err != nil || !enabled || authPolicyID == "" {
		return "", false
	}
	return authPolicyID, true
}

// applyBrowZerAuth wires a synced identity for BrowZer external-JWT auth: it sets
// externalId = userID (which must equal the OIDC `sub` claim OpenIDX issues) and
// assigns the BrowZer auth policy, so the controller will accept the user's OIDC
// token when the clientless SDK creates an API session. No-op (after one cheap
// DB read) when BrowZer is disabled; idempotent, so it both provisions new
// identities and retrofits ones synced before BrowZer was turned on.
func (zm *ZitiManager) applyBrowZerAuth(ctx context.Context, zitiID, userID string) {
	authPolicyID, ok := zm.browzerAuthPolicy(ctx)
	if !ok {
		return
	}
	body, _ := json.Marshal(map[string]interface{}{
		"externalId":   userID,
		"authPolicyId": authPolicyID,
	})
	_, statusCode, err := zm.mgmtRequest("PATCH",
		fmt.Sprintf("/edge/management/v1/identities/%s", zitiID), body)
	if err != nil || statusCode != http.StatusOK {
		zm.logger.Warn("Failed to apply BrowZer auth to identity",
			zap.String("user_id", userID), zap.String("ziti_id", zitiID),
			zap.Int("status", statusCode), zap.Error(err))
		return
	}
	zm.logger.Debug("Applied BrowZer auth to identity",
		zap.String("user_id", userID), zap.String("ziti_id", zitiID))
}

// SyncGroupAttributesForUser fetches the user's current group memberships
// and device trust status, then patches their Ziti identity's role attributes
// and those of the devices they enrolled.
func (zm *ZitiManager) SyncGroupAttributesForUser(ctx context.Context, userID string) error {
	// Without an identity of their own there is only the devices' to patch; the
	// poller creates the missing one.
	if err := zm.syncUserIdentity(ctx, userID); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	// The user's devices carry the same groups and applications.
	zm.syncDeviceIdentitiesForUser(ctx, userID)
	return nil
}

// resyncAfterRevocation brings the user's own identity and every enrolled
// device to what the database grants now, and reports what could not be
// patched. An identity the controller no longer has is not a failure.
func (zm *ZitiManager) resyncAfterRevocation(ctx context.Context, userID string) error {
	var own bool
	if err := zm.db.Pool.QueryRow(ctx,
		//orgscope:ignore revocation worker; the subject's own identity by their globally-unique user_id
		`SELECT EXISTS (SELECT 1 FROM ziti_identities WHERE user_id = $1 AND agent_id IS NULL)`, userID).Scan(&own); err != nil {
		return fmt.Errorf("look for the ziti identity of user %s: %w", userID, err)
	}
	var failed []error
	if own {
		if err := zm.syncUserIdentity(ctx, userID); err != nil && !errors.Is(err, errZitiIdentityGone) {
			failed = append(failed, err)
		}
	}
	rows, err := zm.db.Pool.Query(ctx,
		//orgscope:ignore revocation worker; the subject's own enrolled devices by their user id
		`SELECT agent_id FROM enrolled_agents
		  WHERE enrolled_by_user_id = $1 AND COALESCE(ziti_identity_id,'') <> ''`, userID)
	if err != nil {
		return fmt.Errorf("list the devices of user %s: %w", userID, err)
	}
	agents, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("list the devices of user %s: %w", userID, err)
	}
	for _, a := range agents {
		if err := zm.SyncDeviceIdentity(ctx, a); err != nil && !errors.Is(err, errZitiIdentityGone) {
			failed = append(failed, err)
		}
	}
	return errors.Join(failed...)
}

// syncUserIdentity patches the user's own identity, and no device's.
func (zm *ZitiManager) syncUserIdentity(ctx context.Context, userID string) error {
	// Get the user's Ziti identity. Device rows carry user_id too, and a
	// quarantined device must not be given the user's attributes back.
	var zitiIdentityID, zitiID string
	err := zm.db.Pool.QueryRow(ctx,
		//orgscope:ignore Ziti user-sync engine; one identity per globally-unique user_id, so the lookup is org-bounded
		`SELECT id, ziti_id FROM ziti_identities WHERE user_id = $1 AND agent_id IS NULL LIMIT 1`,
		userID).Scan(&zitiIdentityID, &zitiID)
	if err != nil {
		return fmt.Errorf("no ziti identity for user %s: %w", userID, err)
	}

	// Build attributes: groups + device trust
	attrs, err := zm.buildUserAttributes(ctx, userID)
	if err != nil {
		return err
	}

	// Patch Ziti controller
	if err := zm.PatchIdentityRoleAttributes(ctx, zitiID, attrs); err != nil {
		return fmt.Errorf("patch ziti identity attributes: %w", err)
	}

	// Update local DB.
	//
	// The controller already has these attributes -- the patch above is
	// checked -- so access is correct either way. What is lost is the local
	// copy the console shows and, more usefully, group_attrs_synced_at: the
	// staleness poller re-syncs identities whose stamp is older than five
	// minutes, so an identity that cannot be stamped is re-patched on every
	// poll, for ever. Self-healing in effect, but only because it never stops
	// trying, and nothing said so.
	attrsJSON, _ := json.Marshal(attrs)
	if _, err := zm.db.Pool.Exec(ctx,
		//orgscope:ignore Ziti user-sync engine; updates the identity by its primary key resolved from the org-bounded user_id lookup above
		`UPDATE ziti_identities SET attributes=$1, group_attrs_synced_at=NOW(), updated_at=NOW()
		 WHERE id=$2`, attrsJSON, zitiIdentityID); err != nil {
		zm.logger.Warn("patched an identity's attributes on the controller but could not record it; "+
			"the console shows the old attributes and the staleness poller will re-patch every cycle",
			zap.String("ziti_identity", logsafe.Clean(zitiIdentityID)), zap.Error(err))
	}

	// Reconcile BrowZer external-JWT auth on every attribute sync. This is the
	// choke point that runs for all linked identities (including ones synced
	// before BrowZer was enabled), so it retrofits externalId + auth policy on
	// existing identities, not just freshly created ones.
	zm.applyBrowZerAuth(ctx, zitiID, userID)

	return nil
}

// SyncDeviceTrustForUser re-syncs a user's Ziti identity attributes
// after a device trust change (trust granted or revoked).
func (zm *ZitiManager) SyncDeviceTrustForUser(ctx context.Context, userID string) error {
	err := zm.SyncGroupAttributesForUser(ctx, userID)
	if err != nil {
		zm.logger.Warn("Failed to sync device trust attribute",
			zap.String("user_id", userID), zap.Error(err))
		return err
	}

	zm.logger.Info("Synced device trust attribute for user", zap.String("user_id", userID))
	return nil
}

// SyncAllGroupAttributes updates role attributes for all identities linked to users.
func (zm *ZitiManager) SyncAllGroupAttributes(ctx context.Context) (*BatchSyncResult, error) {
	rows, err := zm.db.Pool.Query(ctx,
		//orgscope:ignore Ziti user-sync background sweep across all orgs; refreshes attributes for every linked identity
		`SELECT user_id FROM ziti_identities WHERE user_id IS NOT NULL`)
	if err != nil {
		return nil, fmt.Errorf("query linked identities: %w", err)
	}
	defer rows.Close()

	var synced, failed int
	for rows.Next() {
		var userID string
		if err := rows.Scan(&userID); err != nil {
			continue
		}
		if err := zm.SyncGroupAttributesForUser(ctx, userID); err != nil {
			failed++
			zm.logger.Warn("Failed to sync group attributes", zap.String("user_id", userID), zap.Error(err))
		} else {
			synced++
		}
	}

	return &BatchSyncResult{GroupsSynced: synced, UsersFailed: failed}, nil
}

// GetSyncStatus returns the current sync state with live counts.
func (zm *ZitiManager) GetSyncStatus(ctx context.Context) (*SyncStatus, error) {
	var status SyncStatus
	var lastFull, lastAuto *time.Time

	err := zm.db.Pool.QueryRow(ctx,
		//orgscope:ignore install-wide Ziti sync status; counts the whole users->Ziti mirror across all orgs
		`SELECT zus.status, zus.last_full_sync_at, zus.last_auto_sync_at,
		        zus.users_synced, zus.users_failed, zus.groups_synced,
		        (SELECT COUNT(*) FROM users u LEFT JOIN ziti_identities zi ON zi.user_id = u.id AND zi.agent_id IS NULL
		         WHERE zi.id IS NULL AND u.enabled = true),
		        (SELECT COUNT(*) FROM users WHERE enabled = true),
		        (SELECT COUNT(*) FROM ziti_identities)
		 FROM ziti_user_sync zus LIMIT 1`).Scan(
		&status.Status, &lastFull, &lastAuto,
		&status.UsersSynced, &status.UsersFailed, &status.GroupsSynced,
		&status.UnsyncedUsers, &status.TotalUsers, &status.TotalIdentities)
	if err != nil {
		// Table may not exist yet or be empty — return defaults
		return &SyncStatus{Status: "idle"}, nil
	}

	status.LastFullSyncAt = lastFull
	status.LastAutoSyncAt = lastAuto
	return &status, nil
}

// userSyncBatch / userSyncInterval are the poller knobs (B7.6), clamped so a
// zero or absurd setting cannot stop the sweep or hammer the controller.
func (zm *ZitiManager) userSyncBatch() int {
	n := 100
	if zm.cfg != nil && zm.cfg.ZitiUserSyncBatch > 0 {
		n = zm.cfg.ZitiUserSyncBatch
	}
	if n > 1000 {
		n = 1000
	}
	return n
}

func (zm *ZitiManager) userSyncInterval() time.Duration {
	d := 30 * time.Second
	if zm.cfg != nil && zm.cfg.ZitiUserSyncInterval > 0 {
		d = zm.cfg.ZitiUserSyncInterval
	}
	if d < 5*time.Second {
		d = 5 * time.Second
	}
	return d
}

// onDemandDrainInterval is how often queued BrowZer sign-in sync requests
// are drained, independently of the (longer) sweep interval.
const onDemandDrainInterval = 3 * time.Second

// StartUserSyncPoller starts a background goroutine that periodically checks
// for users without Ziti identities and creates them, and drains on-demand
// sync requests queued by BrowZer sign-ins (internal/common/zitisyncq).
func (zm *ZitiManager) StartUserSyncPoller(ctx context.Context) {
	ctx = orgctx.WithBypassRLS(ctx)
	interval := zm.userSyncInterval()
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		drain := time.NewTicker(onDemandDrainInterval)
		defer drain.Stop()

		zm.logger.Info("Ziti user sync poller started",
			zap.Duration("interval", interval), zap.Int("batch", zm.userSyncBatch()),
			zap.Bool("on_demand", zm.syncQueue != nil))

		// Initial delay to let services stabilize
		select {
		case <-ctx.Done():
			return
		case <-time.After(20 * time.Second):
		}

		for {
			select {
			case <-ctx.Done():
				zm.logger.Info("Ziti user sync poller stopped")
				return
			case <-drain.C:
				zm.runOnDemandSync(ctx)
			case <-ticker.C:
				zm.runAutoSync(ctx)
			}
		}
	}()
}

// runOnDemandSync syncs the users a BrowZer sign-in asked for. SyncUserToZiti
// is idempotent (an existing identity only has its attributes refreshed), so
// racing the periodic sweep is harmless.
func (zm *ZitiManager) runOnDemandSync(ctx context.Context) {
	for _, userID := range zitisyncq.Drain(ctx, zm.syncQueue, zm.userSyncBatch()) {
		if _, err := zm.SyncUserToZiti(ctx, userID); err != nil {
			zm.logger.Warn("On-demand Ziti sync failed for user", zap.String("user_id", userID), zap.Error(err))
		}
	}
}

// runAutoSync is called each tick to sync new users, re-sync the identities whose
// application assignments changed, and refresh stale group attributes.
func (zm *ZitiManager) runAutoSync(ctx context.Context) {
	batch := zm.userSyncBatch()
	// Find up to `batch` users without Ziti identities
	rows, err := zm.db.Pool.Query(ctx,
		//orgscope:ignore Ziti user-sync background poller sweep across all orgs (install-wide users -> Ziti mirror)
		`SELECT u.id FROM users u
		 LEFT JOIN ziti_identities zi ON zi.user_id = u.id AND zi.agent_id IS NULL
		 WHERE zi.id IS NULL AND u.enabled = true
		 LIMIT $1`, batch)
	if err != nil {
		zm.logger.Warn("Auto-sync query failed", zap.Error(err))
		return
	}
	defer rows.Close()

	var synced int
	for rows.Next() {
		var userID string
		if err := rows.Scan(&userID); err != nil {
			continue
		}
		if _, err := zm.SyncUserToZiti(ctx, userID); err != nil {
			zm.logger.Warn("Auto-sync failed for user", zap.String("user_id", userID), zap.Error(err))
		} else {
			synced++
		}
	}

	if synced > 0 {
		zm.logger.Info("Auto-synced users to Ziti", zap.Int("count", synced))
		zm.recordSyncState(ctx, "auto-sync",
			`UPDATE ziti_user_sync SET last_auto_sync_at=NOW(), updated_at=NOW()
			 WHERE id = (SELECT id FROM ziti_user_sync LIMIT 1)`)
	}

	zm.resyncChangedAssignments(ctx)

	// Re-sync stale group attributes (older than 5 minutes)
	staleRows, err := zm.db.Pool.Query(ctx,
		//orgscope:ignore Ziti user-sync background poller sweep across all orgs; refreshes stale identity attributes
		`SELECT zi.user_id FROM ziti_identities zi
		 WHERE zi.user_id IS NOT NULL AND zi.agent_id IS NULL
		 AND (zi.group_attrs_synced_at IS NULL OR zi.group_attrs_synced_at < NOW() - INTERVAL '5 minutes')
		 LIMIT $1`, batch)
	if err != nil {
		return
	}
	defer staleRows.Close()

	for staleRows.Next() {
		var userID string
		if err := staleRows.Scan(&userID); err != nil {
			continue
		}
		zm.SyncGroupAttributesForUser(ctx, userID)
	}

	zm.syncStaleDeviceIdentities(ctx)
	zm.runDeprovisionSweep(ctx)
}

// resyncChangedAssignments re-syncs the identities whose grants changed since
// their last sync: an application assignment started, or its window ended
// (migration v222 gives an assignment its window), or a network_service
// request's window ended. Their #app-<id> and #jit-<request-id> attributes are
// wrong until then, and the staleness pass below would correct them only five
// minutes after the last sync; this corrects them on the poll.
func (zm *ZitiManager) resyncChangedAssignments(ctx context.Context) {
	rows, err := zm.db.Pool.Query(ctx,
		//orgscope:ignore Ziti user-sync background poller sweep across all orgs; re-syncs the identities whose application assignments changed since their last sync
		`SELECT zi.user_id FROM ziti_identities zi
		  WHERE zi.user_id IS NOT NULL AND zi.group_attrs_synced_at IS NOT NULL
		    AND (EXISTS (SELECT 1 FROM user_application_assignments uaa
		                  WHERE uaa.user_id = zi.user_id
		                    AND (uaa.assigned_at > zi.group_attrs_synced_at
		                         OR (uaa.expires_at > zi.group_attrs_synced_at AND uaa.expires_at <= NOW())))
		         OR EXISTS (SELECT 1 FROM access_requests r
		                     WHERE r.requester_id = zi.user_id AND r.resource_type = 'network_service'
		                       AND r.status = 'fulfilled'
		                       AND r.expires_at > zi.group_attrs_synced_at AND r.expires_at <= NOW()))
		  LIMIT 50`)
	if err != nil {
		zm.logger.Warn("auto-sync: changed assignments query failed", zap.Error(err))
		return
	}
	var users []string
	for rows.Next() {
		var userID string
		if err := rows.Scan(&userID); err == nil {
			users = append(users, userID)
		}
	}
	rows.Close()
	for _, userID := range users {
		if err := zm.SyncGroupAttributesForUser(ctx, userID); err != nil {
			zm.logger.Warn("auto-sync: re-sync after an assignment change failed",
				zap.String("user_id", userID), zap.Error(err))
		}
	}
}

// runDeprovisionSweep is the revocation half of the users→Ziti mirror: it
// deletes Ziti identities whose IAM user has been disabled or deleted, so a
// revoked user's enrolled tunneler stops dialing within one poll interval.
// Without this, disabling a user in OpenIDX left their Ziti identity (and
// network access) alive indefinitely. Only user-linked identities are swept —
// infrastructure identities (access-proxy, admin, routers) have no user_id.
func (zm *ZitiManager) runDeprovisionSweep(ctx context.Context) {
	// zi.user_id is a uuid column, so the previous `AND zi.user_id != ''` forced a
	// cast of the empty-string literal to uuid and failed the whole query with 22P02
	// every sweep — leaving the revocation sweep inert. IS NOT NULL alone is correct
	// (and sufficient) for a uuid column.
	rows, err := zm.db.Pool.Query(ctx,
		//orgscope:ignore Ziti user-sync background poller sweep across all orgs (install-wide users -> Ziti mirror)
		`SELECT zi.id, zi.ziti_id, zi.user_id
		 FROM ziti_identities zi
		 LEFT JOIN users u ON u.id = zi.user_id
		 WHERE zi.user_id IS NOT NULL
		   AND (u.id IS NULL OR u.enabled = false)
		 LIMIT 10`)
	if err != nil {
		zm.logger.Warn("Deprovision sweep query failed", zap.Error(err))
		return
	}
	defer rows.Close()

	type doomed struct{ rowID, zitiID, userID string }
	var targets []doomed
	for rows.Next() {
		var d doomed
		if err := rows.Scan(&d.rowID, &d.zitiID, &d.userID); err != nil {
			continue
		}
		targets = append(targets, d)
	}

	for _, d := range targets {
		if err := zm.DeleteIdentity(ctx, d.zitiID); err != nil {
			// Already gone on the controller (e.g. deleted out-of-band) is fine —
			// proceed to drop the DB row; anything else is retried next tick.
			if !strings.Contains(err.Error(), "status 404") {
				zm.logger.Warn("Deprovision: controller delete failed (will retry)",
					zap.String("user_id", d.userID), zap.String("ziti_id", d.zitiID), zap.Error(err))
				continue
			}
		}
		if _, err := zm.db.Pool.Exec(ctx,
			//orgscope:ignore keyed by primary key from the annotated install-wide sweep above (users -> Ziti mirror)
			`DELETE FROM ziti_identities WHERE id = $1`, d.rowID); err != nil {
			zm.logger.Warn("Deprovision: DB row delete failed",
				zap.String("user_id", d.userID), zap.Error(err))
			continue
		}
		zm.logger.Info("Deprovisioned Ziti identity for disabled/deleted user",
			zap.String("user_id", d.userID), zap.String("ziti_id", d.zitiID))
	}
}
