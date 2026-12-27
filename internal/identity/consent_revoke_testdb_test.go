package identity

import "testing"

func TestRevokingAnApplicationForgetsTheConsent(t *testing.T) {
	h := newSelfServiceHarness(t)
	me, other := h.seedUser("me"), h.seedUser("other")
	for _, u := range []string{me, other} {
		h.exec(`INSERT INTO oauth_user_consents (org_id, user_id, client_id, scopes)
		        SELECT org_id, id, 'consented-app', 'openid' FROM users WHERE id = $1`, u)
	}
	if code, body := h.do("DELETE", "/api/v1/identity/users/me/consents/consented-app", h.bearer(me), nil); code != 200 {
		t.Fatalf("%d %v", code, body)
	}
	const q = `SELECT COUNT(*) FROM oauth_user_consents WHERE client_id = 'consented-app' AND user_id = $1`
	if n := h.count(q, me); n != 0 {
		t.Errorf("the consent is still there: the application's next request would not be asked about")
	}
	if n := h.count(q, other); n != 1 {
		t.Errorf("another person's consent was removed")
	}
}
