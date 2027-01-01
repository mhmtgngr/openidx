package access

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/openidx/openidx/internal/common/orgctx"
)

func (f *externalPamFixture) user(name string) string {
	f.t.Helper()
	return f.scalar(`INSERT INTO users (org_id, username, email) VALUES ($1, $2::text, $2::text || '@example.test') RETURNING id::text`,
		f.org, name+"-"+uuid.NewString())
}

func (f *externalPamFixture) endAs(user, row string) int {
	f.t.Helper()
	r := f.router(user)
	r.POST("/pam/sessions/:id/end", f.svc.handlePamEndSession)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/pam/sessions/"+row+"/end", nil))
	return w.Code
}

// row records a session of user on entry and connection conn, as it would be
// after a launch: with the broker, and with the grant it came in on.
func (f *externalPamFixture) row(entry, user, conn, guacUser, status string) string {
	f.t.Helper()
	return f.scalar(`INSERT INTO pam_entry_sessions (org_id, entry_id, user_id, protocol, guac_connection_id, guac_username, status, ended_at, broker, admin_bypass)
		VALUES ($1, $2, $3, 'ssh', $4, NULLIF($5, ''), $6::text, CASE WHEN $6::text <> 'active' THEN NOW() END, 'direct', '{}') RETURNING id::text`,
		f.org, entry, user, conn, guacUser, status)
}

// Every kind of broker tunnel against every control that ends sessions. User A
// is the one the control acts on, B another user of the same entry. The
// tunnels are "a" and "b" (the users' own broker accounts), "shared" (the
// shared account), "watch" (a share key: no account name) and "hand" (an
// account OpenIDX did not make).
func TestEveryControlAgainstEveryTunnel(t *testing.T) {
	f := newExternalPamFixture(t)
	bypass := orgctx.WithBypassRLS(f.octx())
	const own, shared = true, false
	kinds := map[string]struct {
		perUser bool
		a, b    string // row status, "" for no row
		tunnels string
		setup   func(entry, user, conn string)
	}{
		"own accounts":                      {own, "active", "active", "a b watch hand", nil},
		"own accounts, A ended, reopened":   {own, "ended", "active", "a b watch hand", nil},
		"shared account":                    {shared, "active", "active", "shared watch", nil},
		"shared account, A alone":           {shared, "active", "", "shared watch", nil},
		"shared account, A ended, reopened": {shared, "ended", "", "shared watch hand", nil},
		"shared account, A ended, B active": {shared, "ended", "active", "shared watch hand", nil},
		"route, A ended, its record active": {shared, "ended", "", "shared", func(_, user, conn string) {
			route := f.scalar(`INSERT INTO proxy_routes (org_id, name, from_url, to_url) VALUES ($1, $2::text, 'https://' || $2::text || '.example.test', 'ssh://target.example.test:22') RETURNING id::text`,
				f.org, "r"+uuid.NewString())
			record := f.scalar(`INSERT INTO guacamole_connections (route_id, org_id, guacamole_connection_id, protocol, hostname, port)
				VALUES ($1, $2, $3, 'ssh', 'target.example.test', 22) RETURNING id::text`, route, f.org, conn)
			f.exec(`INSERT INTO guacamole_sessions (org_id, connection_id, user_id, status) VALUES ($1, $2, $3, 'active')`, f.org, record, user)
		}},
		"Windows app, A ended, reopened": {shared, "ended", "", "shared", func(entry, _, conn string) {
			f.exec(`INSERT INTO windows_apps (org_id, host_entry_id, alias, display_name, guac_connection_id) VALUES ($1, $2, 'calc', 'Calc', $3)`, f.org, entry, conn)
		}},
		"made by hand": {shared, "", "", "shared watch hand", nil},
	}
	controls := map[string]func(entry, a, rowA string) int{
		"end": func(_, a, rowA string) int {
			if rowA == "" {
				rowA = uuid.NewString()
			}
			return f.endAs(a, rowA)
		},
		"disconnect sweep": func(_, _, _ string) int { f.svc.reconcileDisconnectedPamSessions(bypass); return 0 },
		"cut sweep":        func(_, _, _ string) int { f.svc.cutEndedPamSessionConnections(bypass); return 0 },
		"kill switch": func(_, a, _ string) int {
			f.svc.endUserPamEntrySessions(f.octx(), f.org, a, sessionEndKillSwitch, f.admin, func(string, error) {})
			return 0
		},
		"grant expiry": func(entry, a, _ string) int {
			f.exec(`UPDATE pam_entry_grants SET expires_at = NOW() - INTERVAL '1 minute' WHERE entry_id = $1 AND principal_id = $2`, entry, a)
			f.svc.endLapsedPamEntrySessions(bypass)
			return 0
		},
		"reach change": func(entry, _, _ string) int {
			if !f.svc.endLivePamSessionsOfEntry(f.ginFor(f.org, f.admin), f.org, entry, true) {
				return http.StatusBadGateway
			}
			return 0
		},
		"entry delete": func(entry, _, _ string) int {
			code, _ := f.adminDo(http.MethodDelete, "/pam/entries/"+entry)
			return code
		},
	}
	// Each cell: the answer, A's row, B's row, and the tunnels still served. A
	// row that is not there, or went with the entry, is "-".
	cells := map[string]map[string]string{
		"own accounts": {
			"end": "200 ended active b hand watch", "disconnect sweep": "0 active active a b hand watch",
			"cut sweep": "0 active active a b hand watch", "kill switch": "0 ended active b hand watch",
			"grant expiry": "0 ended active b hand watch", "reach change": "0 ended ended hand", "entry delete": "204 - - hand",
		},
		"own accounts, A ended, reopened": {
			"end": "404 ended active a b hand watch", "disconnect sweep": "0 ended active a b hand watch",
			"cut sweep": "0 ended active b hand watch", "kill switch": "0 ended active b hand watch",
			// The ended row keeps its broker, so the cut sweep takes what is left.
			"grant expiry": "0 ended active a b hand watch", "reach change": "0 ended ended a hand", "entry delete": "204 - - hand",
		},
		"shared account": {
			"end": "409 active active shared watch", "disconnect sweep": "0 active active shared watch",
			"cut sweep": "0 active active shared watch", "kill switch": "0 ended ended",
			"grant expiry": "0 ended ended", "reach change": "0 ended ended", "entry delete": "204 - -",
		},
		"shared account, A alone": {
			"end": "200 ended -", "disconnect sweep": "0 active - shared watch", "cut sweep": "0 active - shared watch",
			"kill switch": "0 ended -", "grant expiry": "0 ended -", "reach change": "0 ended -", "entry delete": "204 - -",
		},
		"shared account, A ended, reopened": {
			"end": "404 ended - hand shared watch", "disconnect sweep": "0 ended - hand shared watch", "cut sweep": "0 ended - hand",
			"kill switch": "0 ended -", "grant expiry": "0 ended - hand shared watch",
			"reach change": "0 ended - hand shared watch", "entry delete": "204 - -",
		},
		"shared account, A ended, B active": {
			"end": "404 ended active hand shared watch", "disconnect sweep": "0 ended active hand shared watch",
			"cut sweep": "0 ended active hand shared watch", "kill switch": "0 ended ended",
			"grant expiry": "0 ended active hand shared watch", "reach change": "0 ended ended", "entry delete": "204 - -",
		},
		"route, A ended, its record active": {
			"end": "404 ended - shared", "disconnect sweep": "0 ended - shared", "cut sweep": "0 ended -",
			"kill switch": "0 ended -", "grant expiry": "0 ended - shared", "reach change": "0 ended - shared", "entry delete": "204 - -",
		},
		"Windows app, A ended, reopened": {
			"end": "404 ended - shared", "disconnect sweep": "0 ended - shared", "cut sweep": "0 ended -",
			"kill switch": "0 ended -", "grant expiry": "0 ended - shared", "reach change": "0 ended - shared", "entry delete": "204 - -",
		},
		"made by hand": {
			"end": "404 - - hand shared watch", "disconnect sweep": "0 - - hand shared watch", "cut sweep": "0 - - hand shared watch",
			"kill switch": "0 - - hand shared watch", "grant expiry": "0 - - hand shared watch",
			"reach change": "0 - - hand shared watch", "entry delete": "204 - - hand shared watch",
		},
	}
	conn := 1000
	for kind, k := range kinds {
		for control, run := range controls {
			want, ok := cells[kind][control]
			if !ok {
				t.Fatalf("no cell for %s / %s", kind, control)
			}
			t.Run(kind+"/"+control, func(t *testing.T) {
				conn++
				connID := strconv.Itoa(conn)
				f.broker.mu.Lock()
				f.broker.active = map[string]fakeBrokerActive{}
				f.broker.mu.Unlock()
				f.svc.guacamoleClient.perUserIdentities = k.perUser
				entry := f.entry("cell-"+connID, "ssh", "direct", 22, `{}`)
				a, b := f.user("a"), f.user("b")
				account := map[string]string{"a": "", "b": "", "shared": "GuacAdmin", "watch": "", "hand": "someone"}
				rows := map[string]string{}
				for name, u := range map[string]struct{ id, status string }{"a": {a, k.a}, "b": {b, k.b}} {
					if k.perUser {
						account[name] = "own-" + u.id
					}
					if u.status != "" {
						f.exec(`INSERT INTO pam_entry_grants (org_id, entry_id, principal_type, principal_id, actions) VALUES ($1, $2, 'user', $3, '{connect}')`, f.org, entry, u.id)
						rows[name] = f.row(entry, u.id, connID, account[name], u.status)
					}
				}
				if k.setup != nil {
					k.setup(entry, a, connID)
				}
				tunnels := map[string]string{}
				for _, name := range strings.Fields(k.tunnels) {
					tunnels[name] = f.broker.serving(connID, account[name])
				}

				got := []string{strconv.Itoa(run(entry, a, rows["a"]))}
				for _, name := range []string{"a", "b"} {
					status := "-"
					if rows[name] != "" {
						status = f.scalar(`SELECT COALESCE((SELECT status FROM pam_entry_sessions WHERE id = $1), '-')`, rows[name])
					}
					got = append(got, status)
				}
				var served []string
				for name, id := range tunnels {
					if f.broker.isServing(id) {
						served = append(served, name)
					}
				}
				slices.Sort(served)
				if g := strings.Join(append(got, served...), " "); g != want {
					t.Errorf("got  %s\nwant %s", g, want)
				}
			})
		}
	}
}

// A user with an own broker account who launched an entry twice has two active
// sessions behind one tunnel. Every control that ends one of them cuts the
// tunnel and ends both; another user's session on the connection stays.
func TestEndingOneOfAUsersTwoSessionsCutsTheTunnel(t *testing.T) {
	f := newExternalPamFixture(t)
	bypass := orgctx.WithBypassRLS(f.octx())
	root := t.TempDir()
	f.svc.config.GuacamoleRecordingPath = root
	f.exec(`INSERT INTO org_pam_policy (org_id, idle_timeout_minutes) VALUES ($1, 15)
		ON CONFLICT (org_id) DO UPDATE SET idle_timeout_minutes = 15`, f.org)
	noWarn := func(t *testing.T) func(string, error) {
		return func(step string, err error) { t.Errorf("warned at %s: %v", step, err) }
	}
	controls := map[string]struct {
		status string // of the session the control acts on
		run    func(t *testing.T, entry, row string)
	}{
		"the user's end": {"ended", func(t *testing.T, _, row string) {
			if code := f.endAs(f.external, row); code != http.StatusOK {
				t.Errorf("end: %d", code)
			}
		}},
		"an administrator's end": {"ended", func(t *testing.T, _, row string) {
			if code, body := f.adminDo(http.MethodPost, "/pam/sessions/"+row+"/end"); code != http.StatusOK {
				t.Errorf("end: %d %s", code, body)
			}
		}},
		"sponsor end": {"ended", func(t *testing.T, _, row string) {
			if code, body := f.call(f.admin, http.MethodPost, "/pam/sponsored/sessions/"+row+"/end", "{}"); code != http.StatusOK {
				t.Errorf("end: %d %v", code, body)
			}
		}},
		"max duration": {"ended", func(_ *testing.T, _, row string) {
			f.exec(`UPDATE pam_entry_sessions SET started_at = NOW() - INTERVAL '9 hours' WHERE id = $1`, row)
			f.svc.endLapsedPamEntrySessions(bypass)
		}},
		"idle": {"ended", func(t *testing.T, _, row string) {
			rec := filepath.Join(root, row)
			synthRecording(t, rec, 40*time.Minute, 20*time.Minute)
			f.exec(`UPDATE pam_entry_sessions SET started_at = NOW() - INTERVAL '1 hour', recording_path = $2 WHERE id = $1`, row, rec)
			f.svc.endIdlePamEntrySessions(bypass)
		}},
		"moderation end": {"ended", func(_ *testing.T, entry, row string) {
			moderation := f.scalar(`INSERT INTO guacamole_moderation_sessions (org_id, entry_id, requester_id, moderator_id, status, joined_at)
				VALUES ($1, $2, $3, $4, 'active', NOW()) RETURNING id::text`, f.org, entry, f.external, f.admin)
			f.exec(`UPDATE pam_entry_sessions SET moderation_id = $2 WHERE id = $1`, row, moderation)
			f.svc.endModeratedSessions(f.ginFor(f.org, f.admin), f.org, moderation, f.admin)
		}},
		"risk suspension": {"suspended", func(t *testing.T, _, row string) {
			conn := f.scalar(`SELECT guac_connection_id FROM pam_entry_sessions WHERE id = $1`, row)
			f.svc.cutPamEntrySessionRows(f.octx(), f.org, "suspended",
				[]pamSessionRow{{rowID: row, connID: conn, guacUser: "own-a", reach: "direct"}}, noWarn(t))
		}},
	}
	conn := 2000
	for name, c := range controls {
		t.Run(name, func(t *testing.T) {
			conn++
			connID := strconv.Itoa(conn)
			entry := f.entry("twice-"+connID, "ssh", "direct", 22, `{}`)
			older, newer := f.row(entry, f.external, connID, "own-a", "active"), f.row(entry, f.external, connID, "own-a", "active")
			theirs := f.row(entry, f.operator, connID, "own-b", "active")
			a, b := f.broker.serving(connID, "own-a"), f.broker.serving(connID, "own-b")

			c.run(t, entry, older)
			if f.broker.isServing(a) {
				t.Error("the session was ended and its tunnel is still served")
			}
			if f.rowStatus(older) != c.status || f.rowStatus(newer) != "ended" {
				t.Errorf("the user's sessions are %s and %s, want %s and ended", f.rowStatus(older), f.rowStatus(newer), c.status)
			}
			if n := f.scalar(`SELECT count(*)::text FROM unified_audit_events WHERE event_type = 'pam.session_ended'
				AND details->>'session_id' = $1 AND details->>'reason' = $2`, newer, sessionEndSharedCut); n != "1" {
				t.Errorf("audit events for the user's other session: %s, want 1", n)
			}
			if !f.broker.isServing(b) || f.rowStatus(theirs) != "active" {
				t.Errorf("another user's session: served=%v, row %s; want served and active", f.broker.isServing(b), f.rowStatus(theirs))
			}
		})
	}
}

// Under the shared account nobody ends their own session beside another
// user's, served or not: its URL would open a session under the other's row.
func TestASharedSessionDoesNotHideBehindAnother(t *testing.T) {
	f := newExternalPamFixture(t)
	direct, _ := f.twoBrokers()
	bypass := orgctx.WithBypassRLS(f.octx())
	entry := f.entry("hide", "ssh", "direct", 22, `{}`)
	mine, theirs := f.row(entry, f.operator, "201", "", "active"), f.row(entry, f.admin, "201", "", "active")
	if code := f.endAs(f.operator, mine); code != http.StatusConflict || f.rowStatus(mine) != "active" {
		t.Errorf("ending beside another's unserved session: %d, row %s; want 409 and active", code, f.rowStatus(mine))
	}
	opened := direct.serving("201", "guacadmin")
	var warnings []string
	f.svc.endUserPamEntrySessions(f.octx(), f.org, f.operator, sessionEndKillSwitch, f.admin,
		func(step string, err error) { warnings = append(warnings, err.Error()) })
	if direct.isServing(opened) || f.rowStatus(mine) != "ended" || f.rowStatus(theirs) != "ended" {
		t.Errorf("kill switch: served=%v, rows %s and %s", direct.isServing(opened), f.rowStatus(mine), f.rowStatus(theirs))
	}
	if !strings.Contains(strings.Join(warnings, "\n"), "another user's included") {
		t.Errorf("the kill switch did not say another user's session went too: %v", warnings)
	}
	if n := f.scalar(`SELECT count(*)::text FROM unified_audit_events WHERE event_type = 'pam.session_ended'
		AND details->>'session_id' = $1 AND details->>'reason' = $2`, theirs, sessionEndSharedCut); n != "1" {
		t.Errorf("audit events for the other user's session: %s, want 1", n)
	}

	// Waiting out the disconnect grace is no way round it either.
	mine, theirs = f.row(entry, f.operator, "202", "", "active"), f.row(entry, f.admin, "202", "", "active")
	f.exec(`UPDATE pam_entry_sessions SET started_at = NOW() - INTERVAL '1 hour' WHERE id = $1`, mine)
	f.svc.reconcileDisconnectedPamSessions(bypass)
	if f.rowStatus(mine) != "active" {
		t.Error("the disconnect sweep ended one of two sessions on a shared connection")
	}
	f.exec(`UPDATE pam_entry_sessions SET started_at = NOW() - INTERVAL '1 hour' WHERE id = $1`, theirs)
	f.svc.reconcileDisconnectedPamSessions(bypass)
	if f.rowStatus(mine) != "ended" || f.rowStatus(theirs) != "ended" {
		t.Errorf("both unserved past the grace: %s and %s, want ended", f.rowStatus(mine), f.rowStatus(theirs))
	}
}

// The sweep for disabled users retries every tick while a session cannot be
// ended, and does not cut another user each time.
func TestAStuckSessionDoesNotCutOthersEveryTick(t *testing.T) {
	f := newExternalPamFixture(t)
	direct, _ := f.twoBrokers()
	f.svc.guacamoleZitiClient = nil
	entry := f.entry("stuck", "ssh", "direct", 22, `{}`)
	f.row(entry, f.operator, "301", "", "ended")
	f.row(entry, f.admin, "301", "", "active")
	stuck := f.liveRow(f.org, f.operator, "ziti", "1", "")
	f.exec(`UPDATE users SET enabled = false WHERE id = $1`, f.operator)
	theirs := direct.serving("301", "guacadmin")
	f.svc.endPamEntrySessionsOfDisabledUsers(orgctx.WithBypassRLS(context.Background()))
	if f.rowStatus(stuck) != "active" || !direct.isServing(theirs) {
		t.Errorf("row %s, the other user's session served=%v", f.rowStatus(stuck), direct.isServing(theirs))
	}
}

// A session whose broker is no longer configured does not lock its entry: an
// administrator ends it, and the record says nothing was cut. Nobody else can.
func TestASessionOfARemovedBrokerCanBeEnded(t *testing.T) {
	f := newExternalPamFixture(t)
	f.twoBrokers()
	f.svc.guacamoleZitiClient = nil
	stuck := func(name string) (entry, row string) {
		entry = f.entry(name, "ssh", "ziti", 22, `{}`)
		row = f.row(entry, f.operator, "1", "", "active")
		f.exec(`UPDATE pam_entry_sessions SET broker = 'ziti' WHERE id = $1`, row)
		return entry, row
	}
	audited := func(row string) string {
		return f.scalar(`SELECT count(*)::text FROM unified_audit_events WHERE event_type = 'pam.session_ended'
			AND details->>'session_id' = $1 AND details->>'reason' = 'broker_not_configured' AND details->>'actor_id' = $2`, row, f.admin)
	}
	_, row := stuck("gone-end")
	if code := f.endAs(f.operator, row); code != http.StatusBadGateway || f.rowStatus(row) != "active" {
		t.Errorf("the user's own end: %d, row %s; want 502 and active", code, f.rowStatus(row))
	}
	if code, body := f.adminDo(http.MethodPost, "/pam/sessions/"+row+"/end"); code != http.StatusOK || f.rowStatus(row) != "ended" || audited(row) != "1" {
		t.Errorf("an administrator's end: %d %s, row %s, audited %s", code, body, f.rowStatus(row), audited(row))
	}
	entry, row := stuck("gone-move")
	if code, body := f.adminDo(http.MethodPost, "/pam/entries/"+entry+"/ziti/disable"); code != http.StatusOK || f.rowStatus(row) != "ended" || audited(row) != "1" {
		t.Errorf("reach change: %d %s, row %s", code, body, f.rowStatus(row))
	}
	entry, row = stuck("gone-delete")
	if code, body := f.adminDo(http.MethodDelete, "/pam/entries/"+entry); code != http.StatusNoContent || audited(row) != "1" {
		t.Errorf("delete: %d %s", code, body)
	}
	// A configured broker that fails still refuses.
	f.svc.guacamoleClient.baseURL = "http://127.0.0.1:1"
	direct := f.entry("down", "ssh", "direct", 22, `{}`)
	row = f.row(direct, f.operator, "2", "", "active")
	if code, body := f.adminDo(http.MethodDelete, "/pam/entries/"+direct); code != http.StatusBadGateway || f.rowStatus(row) != "active" {
		t.Errorf("delete while the broker is down: %d %s, row %s; want 502 and active", code, body, f.rowStatus(row))
	}
}

// A row from before the broker was recorded belongs to the broker its entry
// leaves: it claims nothing on the other, where the id is someone else's.
func TestAnOldSessionRowDoesNotFollowItsEntry(t *testing.T) {
	f := newExternalPamFixture(t)
	direct, overlay := f.twoBrokers()
	entry := f.entry("old", "ssh", "ziti", 22, `{}`)
	old := f.row(entry, f.operator, "7", "", "ended")
	f.exec(`UPDATE pam_entry_sessions SET broker = NULL WHERE id = $1`, old)
	byHand := direct.serving("7", "guacadmin")
	own := overlay.serving("7", "guacadmin")
	if code, body := f.adminDo(http.MethodPost, "/pam/entries/"+entry+"/ziti/disable"); code != http.StatusOK {
		t.Fatalf("disable: %d %s", code, body)
	}
	if got := f.scalar(`SELECT COALESCE(broker, '') FROM pam_entry_sessions WHERE id = $1`, old); got != "ziti" {
		t.Errorf("the old row's broker is %q, want ziti", got)
	}
	owners, err := f.svc.guacConnectionOwners(f.octx(), "direct", []string{"7"})
	if err != nil || len(owners["7"]) != 0 {
		t.Errorf("connection 7 of the other broker is given to %v (%v)", owners["7"], err)
	}
	f.svc.cutEndedPamSessionConnections(orgctx.WithBypassRLS(f.octx()))
	if !direct.isServing(byHand) || overlay.isServing(own) {
		t.Errorf("by hand served=%v, the ended session's served=%v", direct.isServing(byHand), overlay.isServing(own))
	}
}

// A watcher of a live session is not cut, however long it has watched.
func TestTheSweepLeavesAWatcher(t *testing.T) {
	f := newExternalPamFixture(t)
	entry := f.entry("watched", "ssh", "direct", 22, `{}`)
	row := f.row(entry, f.operator, "401", "account-x", "active")
	live, watcher := f.broker.serving("401", "account-x"), f.broker.serving("401", "")
	f.broker.active[watcher] = fakeBrokerActive{Conn: "401", Started: time.Now().Add(-time.Hour).UnixMilli()}
	sweep := func() { f.svc.cutEndedPamSessionConnections(orgctx.WithBypassRLS(f.octx())) }
	sweep()
	if !f.broker.isServing(live) || !f.broker.isServing(watcher) {
		t.Errorf("session served=%v, watcher served=%v", f.broker.isServing(live), f.broker.isServing(watcher))
	}
	f.exec(`UPDATE pam_entry_sessions SET status = 'ended', ended_at = NOW() WHERE id = $1`, row)
	sweep()
	if f.broker.isServing(live) || f.broker.isServing(watcher) {
		t.Error("the ended session or its watcher is still served")
	}
}
