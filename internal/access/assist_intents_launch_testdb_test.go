package access

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/openidx/openidx/internal/common/orgctx"
)

// callEntry drives one of the two endpoints a card names, as userID, with the
// card's header when intent is not "".
func callEntry(s *Service, userID, entryID, action, intent string) (int, string) {
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/access/pam/entries/"+entryID+"/"+action, bytes.NewReader([]byte(`{}`)))
	req.Header.Set("Content-Type", "application/json")
	if intent != "" {
		req.Header.Set(assistIntentHeader, intent)
	}
	c.Request = req.WithContext(orgctx.With(req.Context(), orgctx.Org{ID: assistOrgA}))
	c.Params = gin.Params{{Key: "id", Value: entryID}}
	c.Set("user_id", userID)
	c.Set("roles", []string{"user"})
	switch action {
	case "connect":
		s.handlePamConnect(c)
	case "request":
		s.handlePamRequestAccess(c)
	}
	return w.Code, w.Body.String()
}

func TestAssistIntentsOnTheEndpoints(t *testing.T) {
	s, cleanup := newAssistService(t)
	defer cleanup()
	ctx := orgctx.WithBypassRLS(context.Background())
	exec := func(q string, args ...interface{}) {
		t.Helper()
		if _, err := s.db.Pool.Exec(ctx, q, args...); err != nil {
			t.Fatalf("seed (%s): %v", q, err)
		}
	}
	const website = "44444444-0000-0000-0000-0000000000e1"
	exec(`INSERT INTO pam_entries (id, org_id, name, entry_type, url) VALUES ($1,$2,'Intranet','website','https://intranet.example.org')`, website, assistOrgA)
	exec(`INSERT INTO pam_entry_grants (org_id, entry_id, principal_type, principal_id, actions)
	      VALUES ($1,$2,'user',$3,ARRAY['connect']::text[])`, assistOrgA, website, assistUser)

	sessions := func() int {
		var n int
		if err := s.db.Pool.QueryRow(ctx, `SELECT count(*) FROM pam_entry_sessions WHERE entry_id = $1`, website).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	t.Run("ConnectWithoutHeaderUnchanged", func(t *testing.T) {
		if code, body := callEntry(s, assistUser, website, "connect", ""); code != 200 {
			t.Fatalf("plain click: %d %s", code, body)
		}
	})
	t.Run("ConnectWithForeignIntentIs409", func(t *testing.T) {
		theirs, err := offer(t, s, assistUser, []string{"user"}, "connect", "pam:"+website)
		if err != nil {
			t.Fatal(err)
		}
		exec(`INSERT INTO pam_entry_grants (org_id, entry_id, principal_type, principal_id, actions)
		      VALUES ($1,$2,'user',$3,ARRAY['connect']::text[])`, assistOrgA, website, assistOther)
		before := sessions()
		code, body := callEntry(s, assistOther, website, "connect", theirs.IntentID)
		if code != 409 || !bytes.Contains([]byte(body), []byte("assist_intent_invalid")) {
			t.Fatalf("someone else's card: %d %s", code, body)
		}
		if sessions() != before {
			t.Errorf("a launch happened on someone else's card")
		}
		if intentStatus(t, s, theirs.IntentID) != "offered" {
			t.Errorf("someone else's attempt spent the card")
		}
	})
	t.Run("ConnectWebsiteMarksIntentUsed", func(t *testing.T) {
		card, err := offer(t, s, assistUser, []string{"user"}, "connect", "pam:"+website)
		if err != nil {
			t.Fatal(err)
		}
		if code, body := callEntry(s, assistUser, website, "connect", card.IntentID); code != 200 {
			t.Fatalf("own card: %d %s", code, body)
		}
		if intentStatus(t, s, card.IntentID) != "used" {
			t.Errorf("a card that opened its place is not spent")
		}
		var tied int
		if err := s.db.Pool.QueryRow(ctx, `SELECT count(*) FROM pam_entry_sessions WHERE assist_intent_id = $1`, card.IntentID).Scan(&tied); err != nil {
			t.Fatal(err)
		}
		if tied != 1 {
			t.Errorf("the session does not name the card it came from (%d rows)", tied)
		}
		if code, _ := callEntry(s, assistUser, website, "connect", card.IntentID); code != 409 {
			t.Errorf("a spent card opened the place again: %d", code)
		}
	})
	t.Run("ConnectRefusedByGateKeepsIntent", func(t *testing.T) {
		card, err := offer(t, s, assistUser, []string{"user"}, "connect", "pam:"+website)
		if err != nil {
			t.Fatal(err)
		}
		exec(`DELETE FROM pam_entry_grants WHERE entry_id = $1 AND principal_id = $2`, website, assistUser)
		defer exec(`INSERT INTO pam_entry_grants (org_id, entry_id, principal_type, principal_id, actions)
		      VALUES ($1,$2,'user',$3,ARRAY['connect']::text[])`, assistOrgA, website, assistUser)
		if code, body := callEntry(s, assistUser, website, "connect", card.IntentID); code != 403 {
			t.Fatalf("grant gone: %d %s", code, body)
		}
		if intentStatus(t, s, card.IntentID) != "offered" {
			t.Errorf("a refused launch spent the card")
		}
	})
	t.Run("RequestWithIntentMarksUsed", func(t *testing.T) {
		card, err := offer(t, s, assistUser, []string{"user"}, "request_access", "pam:"+entApproval)
		if err != nil {
			t.Fatal(err)
		}
		if code, body := callEntry(s, assistUser, entApproval, "request", card.IntentID); code != 201 {
			t.Fatalf("request: %d %s", code, body)
		}
		if intentStatus(t, s, card.IntentID) != "used" {
			t.Errorf("the request did not spend its card")
		}
	})
	t.Run("RequestWithConnectIntentIs409", func(t *testing.T) {
		card, err := offer(t, s, assistUser, []string{"user"}, "connect", "pam:"+entGranted)
		if err != nil {
			t.Fatal(err)
		}
		if code, _ := callEntry(s, assistUser, entGranted, "request", card.IntentID); code != 409 {
			t.Errorf("a connect card filed a request: %d", code)
		}
	})
}
