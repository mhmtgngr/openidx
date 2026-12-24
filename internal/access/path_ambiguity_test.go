package access

import "testing"

// A rule about the request's path is judged on the target as sent, while the
// application decodes and normalises what it receives. A target the two could
// read differently is refused, and only where the rule reads the path.
func TestAPathRuleRefusesAnAmbiguousSpellingOfThePath(t *testing.T) {
	svc := newTestService()
	judge := func(rule, target string) *AccessDecision {
		route := baseRoute()
		route.InlinePolicy = rule
		return svc.judgeRouteContext(liveRequestContext(route, "GET", target), 0, true)
	}
	const exclusion = `NOT request.path matches "^/admin(/|\?|$)"`
	const allow = `request.path matches "^/"`

	ambiguous := []string{
		"/%61dmin", "/adm%69n", "/%41", "/a%30", "/a%2Db", "/a%2eb", "/a%5Fb", "/a%7Eb",
		"//admin", "/api//admin", "/reports//",
		"/.", "/..", "/./admin", "/api/../admin", "/api/.", "/api/%2e%2e/admin", "/api/.%2E/admin",
		`/api\..\admin`, "/%5cadmin", "/%5Cadmin",
		"/%2fadmin", "/api%2F..%2Fadmin",
		"/admin%00",
		"/admin;x=1", "/api/..;/admin", "/admin%3bx", "/admin%3B",
		"/%2561dmin",
		"/%", "/%6", "/%zz", "/a%2",
		"/admin#x", "/a b", "/a\tb", "/a\x00b",
		"admin", "http://app.example.test/admin", "*", "?q=1",
	}
	for _, target := range ambiguous {
		for _, rule := range []string{exclusion, allow} {
			if d := judge(rule, target); d.Allowed || d.Code != codeAmbiguousPath {
				t.Errorf("%q under %q: allowed=%v code=%q, want the ambiguous-path refusal", target, rule, d.Allowed, d.Code)
			}
		}
		// A rule that does not read the path is judged as before.
		if d := judge(`request.method == "GET"`, target); !d.Allowed {
			t.Errorf("%q under a rule on the method: refused: %s", target, d.Reason)
		}
		if d := judge("", target); !d.Allowed {
			t.Errorf("%q with no rule: refused: %s", target, d.Reason)
		}
	}

	plain := []string{
		"/", "/reports", "/reports/", "/api/items", "/api/a%20b", "/caf%C3%A9", "/y%c3%b6netim", "/café",
		"/a.b/..c/c..", "/.well-known/x", "/a%40example.com", "/a+b", "/100%25", "/a%23b", "/a%3Fb",
		"/reports?next=//a/../b&x=%2e%2e%2f;%00%zz\\#",
	}
	for _, target := range plain {
		for _, rule := range []string{exclusion, allow} {
			if d := judge(rule, target); !d.Allowed {
				t.Errorf("%q under %q: refused: %s", target, rule, d.Reason)
			}
		}
	}
}
