// Package access — per-user Guacamole broker identities (PAM hardening).
//
// Today every PAM session is brokered through the shared Guacamole admin account,
// and the token embedded in the browser connect URL is that admin token — a user
// could lift it from DevTools and drive the Guacamole admin API. This file adds
// standing NON-admin Guacamole accounts (one per OpenIDX user per broker),
// mirroring ziti_user_sync.go. The account holds READ on only the connection the
// user is launching (granted JIT at connect, revoked at session end), and the
// browser token is minted as this account — so a stolen token can reach exactly
// that one connection and never the admin REST API.
//
// Gated by cfg.GuacamolePerUserIdentities (GuacamoleClient.perUserIdentities);
// with it on, a launch whose account cannot be set up is refused.
package access

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/orgctx"
)

// randomGuacPassword returns a 32-byte base64url random password (no padding).
func randomGuacPassword() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// guacAccountName names the broker account of (broker, user). It is made from
// ids only: an email or username is chosen by people and could name an account
// that already exists on the broker, the administrator's among them.
func guacAccountName(broker, userID string) string {
	return "openidx-" + broker + "-" + userID
}

// errGuacAccountUnrecorded is a broker account under the name this user's
// would have, with no guacamole_users row saying OpenIDX made it. It is not
// adopted.
var errGuacAccountUnrecorded = errors.New("the broker already has an account of this name that OpenIDX has no record of")

// guacUserRow reads the (broker, user) mapping; pgx.ErrNoRows when there is none.
func (s *Service) guacUserRow(ctx context.Context, gc *GuacamoleClient, orgID, userID string) (string, string, error) {
	var guacUser, encPw string
	if err := s.db.Pool.QueryRow(ctx,
		`SELECT guac_username, guac_password_enc FROM guacamole_users
		  WHERE broker = $1 AND user_id = $2 AND org_id = $3`, gc.component, userID, orgID).Scan(&guacUser, &encPw); err != nil {
		return "", "", err
	}
	pw, err := gc.tokenCipher.Decrypt(encPw)
	if err != nil {
		return "", "", fmt.Errorf("decrypt guac password: %w", err)
	}
	return guacUser, pw, nil
}

// ensureGuacUserRecord returns (guacUsername, plaintextPassword) for (broker,user),
// creating the guacamole_users row (and the Guacamole account) on first use.
// A row that names the broker's administrator account is moved to an account of
// the user's own. Safe under concurrent connects: the row is written before the
// account, so whoever finds the account finds the password it was made with.
// Runs under the connect request ctx so RLS scopes the row to the caller's org.
func (s *Service) ensureGuacUserRecord(ctx context.Context, gc *GuacamoleClient, orgID, userID string) (string, string, error) {
	guacUser, pw, err := s.guacUserRow(ctx, gc, orgID, userID)
	if err == nil {
		if strings.EqualFold(guacUser, gc.username) {
			return s.moveGuacUser(ctx, gc, orgID, userID, guacUser)
		}
		if aerr := gc.ensureGuacAccount(ctx, guacUser, pw); aerr != nil { // self-heal drift
			return "", "", aerr
		}
		return guacUser, pw, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return "", "", err
	}

	var found bool
	if err := s.db.Pool.QueryRow(ctx,
		`SELECT TRUE FROM users WHERE id=$1 AND org_id=$2`, userID, orgID).Scan(&found); err != nil {
		return "", "", fmt.Errorf("lookup user for guac identity: %w", err)
	}
	return s.claimGuacAccount(ctx, gc, orgID, userID, func(name, encPw string) error {
		_, err := s.db.Pool.Exec(ctx,
			`INSERT INTO guacamole_users (org_id, user_id, broker, guac_username, guac_password_enc)
			 VALUES ($1,$2,$3,$4,$5)
			 ON CONFLICT (broker, user_id) DO NOTHING`,
			orgID, userID, gc.component, name, encPw)
		return err
	})
}

// moveGuacUser points a row that cannot be used as it is at the user's own,
// id-named account. The account it named is left alone: it may be someone
// else's.
func (s *Service) moveGuacUser(ctx context.Context, gc *GuacamoleClient, orgID, userID, from string) (string, string, error) {
	return s.claimGuacAccount(ctx, gc, orgID, userID, func(name, encPw string) error {
		_, err := s.db.Pool.Exec(ctx,
			`UPDATE guacamole_users SET guac_username = $1, guac_password_enc = $2, updated_at = NOW()
			  WHERE broker = $3 AND user_id = $4 AND org_id = $5 AND guac_username = $6`,
			name, encPw, gc.component, userID, orgID, from)
		return err
	})
}

// claimGuacAccount records the id-named account with write, then creates it
// with the recorded password.
func (s *Service) claimGuacAccount(ctx context.Context, gc *GuacamoleClient, orgID, userID string,
	write func(name, encPw string) error) (string, string, error) {
	if userID == "" {
		return "", "", errors.New("no user to make a broker account for")
	}
	name := guacAccountName(gc.component, userID)
	exists, err := gc.guacAccountExists(name)
	if err != nil {
		return "", "", err
	}
	if exists {
		// A concurrent connect of the same user made it, and recorded it first.
		if user, pw, rerr := s.guacUserRow(ctx, gc, orgID, userID); rerr == nil && user == name {
			return user, pw, nil
		}
		return "", "", errGuacAccountUnrecorded
	}
	pw, err := randomGuacPassword()
	if err != nil {
		return "", "", err
	}
	encPw, err := gc.tokenCipher.Encrypt(pw)
	if err != nil {
		return "", "", err
	}
	if err := write(name, encPw); err != nil {
		return "", "", err
	}
	// What the row says now: a concurrent connect may have written it first.
	user, pw, err := s.guacUserRow(ctx, gc, orgID, userID)
	if err != nil {
		return "", "", err
	}
	if err := gc.ensureGuacAccount(ctx, user, pw); err != nil {
		return "", "", err
	}
	return user, pw, nil
}

// usableGuacUser is ensureGuacUserRecord with the password proven: a row whose
// password the broker refuses is repaired. The user's own id-named account is
// given the recorded password again; any other name is left and replaced.
func (s *Service) usableGuacUser(ctx context.Context, gc *GuacamoleClient, orgID, userID, clientIP string) (string, string, error) {
	guacUser, pw, err := s.ensureGuacUserRecord(ctx, gc, orgID, userID)
	if err != nil {
		return "", "", err
	}
	_, err = gc.mintSessionTokenAs(guacUser, pw, clientIP)
	if errors.Is(err, errGuacCredentialRefused) {
		if guacUser == guacAccountName(gc.component, userID) {
			err = gc.setGuacPassword(guacUser, pw)
		} else {
			guacUser, pw, err = s.moveGuacUser(ctx, gc, orgID, userID, guacUser)
		}
		if err == nil {
			_, err = gc.mintSessionTokenAs(guacUser, pw, clientIP)
		}
	}
	if err != nil {
		return "", "", err
	}
	return guacUser, pw, nil
}

// guacUserPath is the admin API path of an account.
func guacUserPath(guacUser string) string { return "/users/" + url.PathEscape(guacUser) }

// guacAccountExists asks the broker; anything but "there" or "not there" is an error.
func (gc *GuacamoleClient) guacAccountExists(guacUser string) (bool, error) {
	_, status, err := gc.apiRequest("GET", guacUserPath(guacUser), nil)
	switch {
	case err != nil:
		return false, err
	case status == http.StatusOK:
		return true, nil
	case status == http.StatusNotFound:
		return false, nil
	}
	return false, fmt.Errorf("guacamole read user %q: HTTP %d", guacUser, status)
}

// setGuacPassword sets the password of an account OpenIDX made.
func (gc *GuacamoleClient) setGuacPassword(guacUser, password string) error {
	_, status, err := gc.apiRequest("PUT", guacUserPath(guacUser), map[string]interface{}{
		"username": guacUser, "password": password, "attributes": map[string]string{},
	})
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("guacamole set password of %q: HTTP %d", guacUser, status)
	}
	return nil
}

// ensureGuacAccount creates the recorded account if absent (idempotent). New
// accounts get ZERO permissions — never any system/admin permission.
func (gc *GuacamoleClient) ensureGuacAccount(ctx context.Context, guacUser, password string) error {
	exists, err := gc.guacAccountExists(guacUser)
	if err != nil || exists {
		return err
	}
	body := map[string]interface{}{
		"username":   guacUser,
		"password":   password,
		"attributes": map[string]string{},
	}
	resp, status, err := gc.apiRequest("POST", "/users", body)
	if err != nil {
		return err
	}
	if status == http.StatusOK || status == http.StatusCreated {
		return nil
	}
	// Create race — another connect made it first, from the same row.
	if status == http.StatusBadRequest && strings.Contains(strings.ToLower(string(resp)), "already exist") {
		return nil
	}
	return fmt.Errorf("guacamole create user %q: HTTP %d: %s", guacUser, status, string(resp))
}

// grantConnectionRead grants READ on connID to guacUser (JIT at connect).
func (gc *GuacamoleClient) grantConnectionRead(ctx context.Context, guacUser, connID string) error {
	return gc.patchConnectionPermission(ctx, guacUser, connID, "add")
}

// revokeConnectionRead removes READ on connID from guacUser (at session end).
func (gc *GuacamoleClient) revokeConnectionRead(ctx context.Context, guacUser, connID string) error {
	return gc.patchConnectionPermission(ctx, guacUser, connID, "remove")
}

func (gc *GuacamoleClient) patchConnectionPermission(ctx context.Context, guacUser, connID, op string) error {
	body := []map[string]string{
		{"op": op, "path": "/connectionPermissions/" + connID, "value": "READ"},
	}
	resp, status, err := gc.apiRequest("PATCH", guacUserPath(guacUser)+"/permissions", body)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		if op == "remove" && status == http.StatusNotFound { // absent grant — no-op
			return nil
		}
		return fmt.Errorf("guacamole %s connectionPermission for %q: HTTP %d: %s", op, guacUser, status, string(resp))
	}
	return nil
}

// connectURLForBroker returns the browser connect URL and the per-user Guacamole
// username used (empty when per-user identities are off, and the URL carries
// the shared-admin token). With them on, the URL carries the user's own token
// or there is no URL: the shared token opens every connection on the broker, so
// a failure is an error, and the READ granted for the launch is taken back.
func (s *Service) connectURLForBroker(ctx context.Context, gc *GuacamoleClient, orgID, userID, connID, clientIP string) (string, string, error) {
	if gc == nil || !gc.perUserIdentities {
		return gc.GetConnectionURLForClient(connID, clientIP), "", nil
	}
	guacUser, pw, err := s.usableGuacUser(ctx, gc, orgID, userID, clientIP)
	if err != nil {
		return "", "", fmt.Errorf("set up the per-user broker account: %w", err)
	}
	if err := gc.grantConnectionRead(ctx, guacUser, connID); err != nil {
		return "", "", fmt.Errorf("grant the connection to the broker account: %w", err)
	}
	connectURL := gc.GetConnectionURLForUser(connID, guacUser, pw, clientIP)
	if connectURL == "" {
		if rerr := gc.revokeConnectionRead(ctx, guacUser, connID); rerr != nil {
			s.logger.Warn("connectURLForBroker: could not take back the connection grant",
				zap.String("guac_user", guacUser), zap.String("conn_id", connID), zap.Error(rerr))
		}
		return "", "", errors.New("the broker account's sign-in failed")
	}
	return connectURL, guacUser, nil
}

// resolveActiveSessionOwner maps an active-connection UUID to the per-user
// Guacamole account that owns it (guac_username, plaintext password), used to
// mint the owner-scoped read-only monitor share key. Resolves activeConnID →
// ConnectionIdentifier and account (via ListActiveSessions) → that account as
// pam_entry_sessions records it on the connection → guacamole_users password.
func (s *Service) resolveActiveSessionOwner(ctx context.Context, gc *GuacamoleClient, orgID, activeConnID string) (string, string, error) {
	sessions, err := gc.ListActiveSessions(ctx)
	if err != nil {
		return "", "", err
	}
	var connIdentifier, account string
	for _, sess := range sessions {
		if sess.Identifier == activeConnID {
			connIdentifier, account = sess.ConnectionIdentifier, sess.Username
			break
		}
	}
	if connIdentifier == "" {
		return "", "", fmt.Errorf("active connection %q not found", activeConnID)
	}

	var guacUser string
	if err := s.db.Pool.QueryRow(ctx,
		`SELECT guac_username FROM pam_entry_sessions
		  WHERE guac_connection_id = $1 AND org_id = $2 AND guac_username = $3
		  LIMIT 1`, connIdentifier, orgID, account).Scan(&guacUser); err != nil {
		return "", "", fmt.Errorf("resolve session owner username: %w", err)
	}

	var encPw string
	if err := s.db.Pool.QueryRow(ctx,
		`SELECT guac_password_enc FROM guacamole_users
		  WHERE broker = $1 AND guac_username = $2 AND org_id = $3 LIMIT 1`,
		gc.component, guacUser, orgID).Scan(&encPw); err != nil {
		return "", "", fmt.Errorf("resolve session owner secret: %w", err)
	}
	pw, err := gc.tokenCipher.Decrypt(encPw)
	if err != nil {
		return "", "", err
	}
	return guacUser, pw, nil
}

// sweepStaleGuacGrants revokes per-connection READ for ended (or >12h stale
// active) PAM sessions so standing accounts don't accumulate access — the safety
// net for browser-closed sessions that never hit end/terminate. Re-revoking an
// already-absent grant is a tolerated 404 no-op, and only ended/stale rows are
// swept, so an active browser session is never cut mid-use. Runs under a
// bypass-RLS background context.
//
// IT RECORDS WHAT IT REVOKED, and that is not bookkeeping. Until v193 it wrote
// nothing, so the rows it had just handled matched its predicate again on the
// next tick and on every tick after that: a session that ended in March was
// still being revoked in June, twelve times an hour, per replica. The tolerated
// 404 is why nobody noticed — the sweep looked like it was working because it
// never failed. The real cost was the LIMIT: two hundred rows, no ordering, no
// progress, so once more than two hundred matched (which grows as an install
// ages and never shrinks) it revisited an arbitrary two hundred and the rest
// might never be reached. The grants that most need revoking are exactly the
// ones that can sit behind that limit indefinitely.
//
// The marker is written only when the broker CONFIRMS the revoke. A failed
// revoke, a broker that is not configured, or one without per-user identities
// leaves the row unmarked so the next tick tries again — which is the same
// posture the lifecycle sweep takes with Guacamole session termination.
func (s *Service) sweepStaleGuacGrants(ctx context.Context) {
	//orgscope:ignore pam_entry_sessions,pam_entries cross-org maintenance sweep runs under a bypass-RLS background context
	rows, err := s.db.Pool.Query(ctx, `
		SELECT pes.id, pes.guac_username, pes.guac_connection_id, COALESCE(pes.broker, e.reach_mode, '')
		  FROM pam_entry_sessions pes JOIN pam_entries e ON e.id = pes.entry_id
		 WHERE pes.guac_username IS NOT NULL AND pes.guac_connection_id IS NOT NULL
		   AND pes.guac_revoked_at IS NULL
		   AND (pes.status <> 'active' OR pes.started_at < NOW() - INTERVAL '12 hours')
		 ORDER BY pes.started_at
		 LIMIT 200`)
	if err != nil {
		s.logger.Warn("sweepStaleGuacGrants: query failed", zap.Error(err))
		return
	}
	type g struct{ id, user, conn, reach string }
	var targets []g
	for rows.Next() {
		var t g
		if rows.Scan(&t.id, &t.user, &t.conn, &t.reach) == nil {
			targets = append(targets, t)
		}
	}
	rows.Close()
	for _, t := range targets {
		b := s.brokerFor(t.reach)
		if b == nil || !b.perUserIdentities {
			continue
		}
		if err := b.revokeConnectionRead(ctx, t.user, t.conn); err != nil {
			s.logger.Warn("sweepStaleGuacGrants: revoke failed (will retry next tick)",
				zap.String("session", t.id), zap.Error(err))
			continue
		}
		if _, err := s.db.Pool.Exec(ctx,
			//orgscope:ignore keyed by primary key resolved from the annotated install-wide sweep above
			`UPDATE pam_entry_sessions SET guac_revoked_at = NOW()
			  WHERE id = $1 AND guac_revoked_at IS NULL`, t.id); err != nil {
			s.logger.Warn("sweepStaleGuacGrants: marking the revoke failed", zap.String("session", t.id), zap.Error(err))
		}
	}
}

// sweepDeprovisionGuacUsers deletes the Guacamole account + guacamole_users row
// for any mapping whose OpenIDX user is disabled or gone. Deleting the account
// cascades its connectionPermissions in the postgres auth backend, so lingering
// grants die with it. Runs under a bypass-RLS background context.
//
// The user's own connections go first. An external user's launch runs on a
// connection of its own per entry (pam-<entry>-x-<user>), holding the
// credential injected for it, and nothing else ever deletes it: an ended
// vendor account would leave one per entry it opened, credential included, on
// the broker for good. A failure keeps the mapping, so the next tick retries.
func (s *Service) sweepDeprovisionGuacUsers(ctx context.Context) {
	//orgscope:ignore users,guacamole_users cross-org maintenance sweep runs under a bypass-RLS background context
	rows, err := s.db.Pool.Query(ctx, `
		SELECT gu.id, gu.broker, gu.guac_username, COALESCE(gu.user_id::text, '')
		  FROM guacamole_users gu LEFT JOIN users u ON u.id = gu.user_id
		 WHERE u.id IS NULL OR u.enabled = false
		 LIMIT 100`)
	if err != nil {
		s.logger.Warn("sweepDeprovisionGuacUsers: query failed", zap.Error(err))
		return
	}
	type d struct{ rowID, broker, guacUser, userID string }
	var targets []d
	for rows.Next() {
		var t d
		if rows.Scan(&t.rowID, &t.broker, &t.guacUser, &t.userID) == nil {
			targets = append(targets, t)
		}
	}
	rows.Close()
	for _, t := range targets {
		var b *GuacamoleClient
		if t.broker == "guacamole-ziti" {
			b = s.guacamoleZitiClient
		} else {
			b = s.guacamoleClient
		}
		if b == nil {
			continue
		}
		if err := s.deleteUserConnections(ctx, b, t.userID); err != nil {
			s.logger.Warn("sweepDeprovisionGuacUsers: the user's own connections were not deleted (will retry next tick)",
				zap.String("row", t.rowID), zap.Error(err))
			continue
		}
		// A row that names the broker's administrator is dropped; the account is not.
		status, derr := http.StatusNotFound, error(nil)
		if !strings.EqualFold(t.guacUser, b.username) {
			_, status, derr = b.apiRequest("DELETE", guacUserPath(t.guacUser), nil)
		}
		if derr == nil && (status/100 == 2 || status == http.StatusNotFound) {
			if _, err := s.db.Pool.Exec(ctx,
				//orgscope:ignore deprovision sweep runs across orgs under bypass-RLS; the row id comes from this sweep's own scan
				`DELETE FROM guacamole_users WHERE id = $1`, t.rowID); err != nil {
				s.logger.Warn("sweepDeprovisionGuacUsers: row delete failed", zap.String("row", t.rowID), zap.Error(err))
			}
		}
	}
}

// deleteUserConnections deletes the broker connections made for one user
// alone: the per-user connection an external launch runs on, named
// <connection>-x-<userID> (launchPamSession).
func (s *Service) deleteUserConnections(ctx context.Context, b *GuacamoleClient, userID string) error {
	if userID == "" {
		return nil
	}
	conns, err := b.ListConnections(ctx)
	if err != nil {
		return err
	}
	suffix := "-x-" + userID
	var errs []error
	for _, c := range conns {
		if strings.HasSuffix(c.Name, suffix) {
			if err := b.DeleteConnection(c.ID); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// StartGuacGrantSweeper runs the stale-grant + deprovision sweeps every 5 minutes
// under a bypass-RLS context. Started only when a broker has per-user identities.
func (s *Service) StartGuacGrantSweeper(ctx context.Context) {
	ctx = orgctx.WithBypassRLS(ctx)
	go func() {
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.sweepStaleGuacGrants(ctx)
				s.sweepDeprovisionGuacUsers(ctx)
			}
		}
	}()
}
