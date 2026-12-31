package sessionend

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// EVERY PATH THAT ENDS A SESSION OUTSIDE oauth-service CAPTURES IT FIRST.
//
// The seam only works if every severing path uses it; a new "revoke this
// user's sessions" in a new file that forgets the capture is a session whose
// relying parties are never told, and nothing at runtime would notice -- the
// sever succeeds, the drainer has nothing to drain, and the relying party
// keeps its session open, which is the defect this package exists to remove.
//
// So this census reads the tree: every function under internal/ whose body
// carries a statement that revokes or deletes sessions rows must, in the
// same body, call one of this package's captures. The funnel in
// internal/oauth is the one exemption, by name: it announces directly, with
// the key, and is what the capture exists to reach.
//
// It reads FUNCTION BODIES, not files, for the reason the ticker census gives:
// a 7000-line service file holds many unrelated statements, and what the
// answer is about is the function that ends the session.

var severingStatement = regexp.MustCompile(`(?is)(DELETE\s+FROM\s+sessions\b|UPDATE\s+sessions\s+SET\s+revoked\b)`)

// exemptFunctions may end sessions without the capture, each with its reason.
var exemptFunctions = map[string]string{
	"internal/oauth/session_policy.go#revokeSessionWithRedis": "the funnel itself: it holds the key and announces directly through notifyBackchannelLogout",
}

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found above the test's working directory")
		}
		dir = parent
	}
}

type severingFunc struct {
	key      string // rel/path.go#FuncName
	line     int
	captures bool
	revokes  bool // revokes or deletes refresh tokens in the same body
}

// refreshTokenStatement is a statement that ends refresh tokens in the
// database, written out rather than through this package's helpers: the
// device revoke's by-agent revocation and the DSAR paths' deletes.
var refreshTokenStatement = regexp.MustCompile(`(?is)(UPDATE\s+oauth_refresh_tokens\s+SET\s+revoked_at\b|DELETE\s+FROM\s+oauth_refresh_tokens\b)`)

// refreshTokenRevokers are the calls that revoke refresh tokens: this
// package's two, and the per-session helper internal/identity and
// internal/oauth each keep for the path that ends one session.
var refreshTokenRevokers = map[string]bool{
	"RevokeRefreshTokens":        true,
	"RevokeUserRefreshTokens":    true,
	"revokeSessionRefreshTokens": true,
}

// severingFunctions finds every function under internal/ (tests excluded)
// whose body holds a severing statement, and whether the body calls a
// capture from this package.
func severingFunctions(t *testing.T, root string) []severingFunc {
	t.Helper()
	var out []severingFunc
	err := filepath.Walk(filepath.Join(root, "internal"), func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if !severingStatement.Match(src) {
			return nil
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, path, src, 0)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			severs, captures, revokes := false, false, false
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.BasicLit:
					if x.Kind == token.STRING && severingStatement.MatchString(x.Value) {
						severs = true
					}
					if x.Kind == token.STRING && refreshTokenStatement.MatchString(x.Value) {
						revokes = true
					}
				case *ast.SelectorExpr:
					if id, ok := x.X.(*ast.Ident); ok && id.Name == "sessionend" && strings.HasPrefix(x.Sel.Name, "For") {
						captures = true
					}
					if refreshTokenRevokers[x.Sel.Name] {
						revokes = true
					}
				case *ast.CallExpr:
					// Inside this package the same calls carry no package name.
					if id, ok := x.Fun.(*ast.Ident); ok && f.Name.Name == "sessionend" {
						captures = captures || strings.HasPrefix(id.Name, "For")
						revokes = revokes || refreshTokenRevokers[id.Name]
					}
				}
				return true
			})
			if severs {
				out = append(out, severingFunc{key: filepath.ToSlash(rel) + "#" + fn.Name.Name,
					line: fset.Position(fn.Pos()).Line, captures: captures, revokes: revokes})
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].key < out[j].key })
	return out
}

func TestEveryPathThatEndsSessionsCapturesThemForBackChannelLogout(t *testing.T) {
	root := repoRoot(t)
	found := severingFunctions(t, root)

	// Vacuity: the tree is known to hold the funnel and more than a dozen
	// severing paths; finding fewer means the census is reading the wrong
	// thing, not that the tree is clean.
	if len(found) < 10 {
		t.Fatalf("found only %d severing functions under internal/; this census is looking at the wrong thing", len(found))
	}

	seenExempt := map[string]bool{}
	for _, f := range found {
		if reason, ok := exemptFunctions[f.key]; ok {
			seenExempt[f.key] = true
			if reason == "" {
				t.Errorf("%s is exempt without a reason", f.key)
			}
			continue
		}
		if !f.captures {
			t.Errorf("%s (line %d) revokes or deletes sessions rows without calling sessionend.ForUser / ForSession / ForSessions first.\n"+
				"Only oauth-service can tell a relying party that a session ended (it holds the signing key). "+
				"Every other path captures the session into backchannel_logout_pending BEFORE its own statement, "+
				"because the row it needs is what the statement removes. Add the capture on the same handle, "+
				"or register the function in exemptFunctions with the reason it may stay silent.", f.key, f.line)
		}
	}
	for key := range exemptFunctions {
		if !seenExempt[key] {
			t.Errorf("exemption %q names a function that no longer ends sessions; remove it", key)
		}
	}
}

// AND EVERY ONE OF THEM ENDS WHAT THE SESSION CAN STILL MINT.
//
// Marking a session row revoked, or deleting it, used to stop nothing a device
// noticed: the refresh grant read the refresh token's own row and the
// revoked_session marker. That was found in the Sessions page (#992), and then
// in the password change and reset, the lifecycle action, oauth-service's own
// funnel, the admin console's revoke paths, breach containment, the kill switch
// and the device revoke -- one path at a time, each by reading it.
//
// The grant now also refuses a token whose session row is gone, revoked or
// expired. That is the net for sessions ended before the paths were fixed, not
// a reason for a path to leave the rows: it does not reach a refresh token
// bound to no session, and a path that ends "all of a user's sessions" means
// those too. So this census reads the paths: a function that ends sessions
// revokes their refresh tokens in the same body, or it is registered below
// with the reason it need not.
//
// refreshTokensSurvive is the register. An entry that stops reproducing fails
// the run, so it can only shrink.
var refreshTokensSurvive = map[string]string{
	"internal/identity/session_repository.go#Terminate": "the row removal and nothing else; its one caller, Service.TerminateSession, revokes the session's refresh tokens first (revokeSessionRefreshTokens)",
}

func TestEveryPathThatEndsSessionsRevokesTheirRefreshTokens(t *testing.T) {
	root := repoRoot(t)
	found := severingFunctions(t, root)
	if len(found) < 10 {
		t.Fatalf("found only %d severing functions under internal/; this census is looking at the wrong thing", len(found))
	}

	seen := map[string]bool{}
	for _, f := range found {
		if reason, ok := refreshTokensSurvive[f.key]; ok {
			seen[f.key] = true
			if strings.TrimSpace(reason) == "" {
				t.Errorf("%s is registered without a reason", f.key)
			}
			if f.revokes {
				t.Errorf("%s revokes the refresh tokens now; remove it from refreshTokensSurvive", f.key)
			}
			continue
		}
		if !f.revokes {
			t.Errorf("%s (line %d) revokes or deletes sessions rows and leaves their refresh tokens as they were.\n"+
				"The refresh grant's check of the session row is a net for sessions ended before the paths were "+
				"fixed; it does not reach a refresh token bound to no session. Call sessionend.RevokeRefreshTokens "+
				"or RevokeUserRefreshTokens on the same handle before the statement, or register the function in "+
				"refreshTokensSurvive with the reason its tokens may stay.", f.key, f.line)
		}
	}
	for key := range refreshTokensSurvive {
		if !seen[key] {
			t.Errorf("refreshTokensSurvive names %q, which no longer ends sessions; remove it", key)
		}
	}
}

// AND EVERY PATH THAT DISABLES AN ACCOUNT ENDS ITS SESSIONS. An account
// enabled again must not find its old devices signed in, so a function that
// writes enabled = false on users ends the sessions and the refresh tokens in
// the same body, or is registered here with the place that does. Where the
// statement is in a case of a switch, that case or the code around the switch
// ends them: another action's case says nothing about this one.
var disablingStatement = regexp.MustCompile(`(?is)UPDATE\s+users\s+SET\s[^;]*\benabled\s*=\s*(false|\$\d+)`)

// accountEnders are the calls that end both an account's sessions and its
// refresh tokens. A body without one ends each by itself: the sessions with a
// severing statement or sessionEnders, the tokens with a statement or
// tokenEnders.
var accountEnders = map[string]bool{
	"EndUser":                 true,
	"endSessions":             true, // directory: EndUser, logged
	"endSessionsAfterDisable": true, // admin: EndUser, logged
	"revokeUserSessions":      true, // admin containment
	"severExternal":           true, // identity: deprovisionUser and the signal
	"deprovisionUser":         true,
}

var sessionEnders = map[string]bool{
	"revokeAllUserSessions": true, // oauth's own
}

var tokenEnders = map[string]bool{
	"RevokeUserRefreshTokens":    true,
	"revokeAllUserRefreshTokens": true, // oauth's own
}

var endedElsewhere = map[string]string{
	"internal/identity/user_repository.go#Update":           "writes the row; its caller, Service.UpdateUser, calls deprovisionUser when the account ends up disabled",
	"internal/identity/user_repository.go#PrepareDelete":    "writes the row; its caller, Service.DeleteUser, calls deprovisionUser straight after it",
	"internal/identity/external_sweep.go#externalSweepMove": "builds the statement; severDepartedExternals severs every account it moves, in the same sweep",
}

func TestEveryPathThatDisablesAnAccountEndsItsSessions(t *testing.T) {
	root := repoRoot(t)
	found, seen := 0, map[string]bool{}
	err := filepath.Walk(filepath.Join(root, "internal"), func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if info.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") ||
			strings.HasPrefix(rel, "internal/migrations/") {
			return nil
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			disables, ends := disablesAndEnds(fn.Body)
			if !disables {
				continue
			}
			found++
			key := rel + "#" + fn.Name.Name
			if _, ok := endedElsewhere[key]; ok {
				seen[key] = true
				continue
			}
			if !ends {
				t.Errorf("%s (line %d) disables an account and leaves its sessions and refresh tokens. "+
					"Call sessionend.EndUser after the statement, or register the function in endedElsewhere with the place that ends them.",
					key, fset.Position(fn.Pos()).Line)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if found < 15 {
		t.Fatalf("found only %d disabling functions under internal/; this census is looking at the wrong thing", found)
	}
	for key := range endedElsewhere {
		if !seen[key] {
			t.Errorf("endedElsewhere names %q, which no longer disables accounts; remove it", key)
		}
	}
}

// ended is what a place in the code ends for the account.
type ended struct{ sessions, tokens bool }

// disablesAndEnds reports whether body disables an account, and whether every
// place that does has the account's sessions and refresh tokens ended.
func disablesAndEnds(body ast.Node) (disables, ends bool) {
	places := disablingPlaces(body)
	for _, p := range places {
		if !p.sessions || !p.tokens {
			return true, false
		}
	}
	return len(places) > 0, true
}

// disablingPlaces is what is ended for each place in body that disables an
// account: in its own case, or in the code around the switch.
func disablingPlaces(body ast.Node) []ended {
	var places []ended
	var around ended
	here := false
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CaseClause:
			if n == body {
				return true
			}
			places = append(places, disablingPlaces(x)...)
			return false
		case *ast.BasicLit:
			if x.Kind == token.STRING {
				here = here || disablingStatement.MatchString(x.Value)
				around.sessions = around.sessions || severingStatement.MatchString(x.Value)
				around.tokens = around.tokens || refreshTokenStatement.MatchString(x.Value)
			}
		case *ast.BinaryExpr:
			// A statement put together from pieces.
			here = here || disablingStatement.MatchString(joinedLiterals(x))
		case *ast.SelectorExpr:
			name := x.Sel.Name
			around.sessions = around.sessions || accountEnders[name] || sessionEnders[name]
			around.tokens = around.tokens || accountEnders[name] || tokenEnders[name]
		}
		return true
	})
	if here {
		places = append(places, ended{})
	}
	for i := range places {
		places[i].sessions = places[i].sessions || around.sessions
		places[i].tokens = places[i].tokens || around.tokens
	}
	return places
}

func TestDisablingCensusReadsEachCaseAndBothHalves(t *testing.T) {
	const disable = "db.Exec(\"UPDATE users SET enabled = false WHERE id = $1\")\n"
	for name, tc := range map[string]struct {
		body           string
		disables, ends bool
	}{
		"ends the account":       {disable + "sessionend.EndUser()", true, true},
		"ends nothing":           {disable, true, false},
		"refresh tokens alone":   {disable + "sessionend.RevokeUserRefreshTokens()", true, false},
		"sessions alone":         {disable + "db.Exec(\"DELETE FROM sessions WHERE user_id = $1\")", true, false},
		"another case ends it":   {"switch a {\ncase 1:\n" + disable + "case 2:\nsessionend.EndUser()\n}", true, false},
		"its own case ends it":   {"switch a {\ncase 1:\n" + disable + "sessionend.EndUser()\ncase 2:\n}", true, true},
		"ended after the switch": {"switch a {\ncase 1:\n" + disable + "}\nsessionend.EndUser()", true, true},
		"disables nobody":        {"sessionend.EndUser()", false, true},
	} {
		f, err := parser.ParseFile(token.NewFileSet(), "x.go", "package x\nfunc f() {\n"+tc.body+"\n}", 0)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if d, e := disablesAndEnds(f.Decls[0].(*ast.FuncDecl).Body); d != tc.disables || e != tc.ends {
			t.Errorf("%s: disables=%v ends=%v, want %v %v", name, d, e, tc.disables, tc.ends)
		}
	}
}

// joinedLiterals is the text of the string literals in a concatenation.
func joinedLiterals(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.BasicLit:
		return x.Value
	case *ast.BinaryExpr:
		return joinedLiterals(x.X) + joinedLiterals(x.Y)
	}
	return ""
}
