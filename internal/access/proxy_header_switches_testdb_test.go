package access

import (
	"encoding/json"
	"strings"
	"testing"
)

// The route API takes the two header switches (migration 275), keeps them when
// a save does not name them, and refuses a value that is not a boolean.
func TestTheRouteAPIHoldsTheHeaderSwitches(t *testing.T) {
	f := newAdminGateFixture(t)
	e := f.serve(t, f.db)
	admin := e.caller(f.adminA, f.orgA, "admin")
	host := "headers-api-" + f.suffix + ".example.test"
	create := func(extra string) (int, string) {
		return e.do(admin, "POST", "/api/v1/access/routes",
			`{"name":"headers-`+f.suffix+`","from_url":"https://`+host+`","to_url":"http://app.internal:8080"`+extra+`}`)
	}
	if code, body := create(`,"nosniff_off":"no"`); code != 400 {
		t.Fatalf("a non-boolean nosniff_off: %d %s, want 400", code, body)
	}
	code, body := create(`,"frame_ancestors_off":true`)
	if code != 201 {
		t.Fatalf("create: %d %s", code, body)
	}
	var made struct{ ID string }
	_ = json.Unmarshal([]byte(body), &made)
	path := "/api/v1/access/routes/" + made.ID
	want := func(why, frame, nosniff string) {
		t.Helper()
		code, body := e.do(admin, "GET", path, "")
		if code != 200 || !strings.Contains(body, `"frame_ancestors_off":`+frame) || !strings.Contains(body, `"nosniff_off":`+nosniff) {
			t.Errorf("%s: get %d %s, want frame_ancestors_off %s and nosniff_off %s", why, code, body, frame, nosniff)
		}
	}
	want("created with frame off", "true", "false")
	if code, body := e.do(admin, "PUT", path, `{"nosniff_off":true}`); code != 200 {
		t.Fatalf("switch nosniff off: %d %s", code, body)
	}
	want("nosniff switched off", "true", "true")
	if code, body := e.do(admin, "PUT", path, `{"description":"changed"}`); code != 200 {
		t.Fatalf("unrelated update: %d %s", code, body)
	}
	want("an unrelated update keeps both", "true", "true")
	if code, body := e.do(admin, "PUT", path, `{"frame_ancestors_off":false}`); code != 200 {
		t.Fatalf("switch frame back on: %d %s", code, body)
	}
	want("only the named switch changes", "false", "true")
	if code, body := e.do(admin, "PUT", path, `{"frame_ancestors_off":"yes"}`); code != 400 {
		t.Errorf("a non-boolean frame_ancestors_off: %d %s, want 400", code, body)
	}
	if code, body := e.do(admin, "GET", "/api/v1/access/routes", ""); code != 200 || !strings.Contains(body, `"nosniff_off":true`) {
		t.Errorf("list: %d %s", code, body)
	}
}
