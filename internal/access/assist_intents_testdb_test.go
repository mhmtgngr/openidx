package access

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openidx/openidx/internal/common/config"
	"github.com/openidx/openidx/internal/common/orgctx"
)

func offer(t *testing.T, s *Service, userID string, roles []string, kind, nodeID string) (*assistCard, error) {
	t.Helper()
	c, _ := assistContext("/api/v1/access/my/assist/cards", userID, roles)
	return s.offerCard(c, assistOrgA, userID, "", kind, nodeID, cardOpts{})
}

// check runs checkIntent with the header set (or not, for header == "").
func check(s *Service, userID, header, kind, target string) (string, bool, int) {
	c, w := assistContext("/x", userID, []string{"user"})
	if header != "" {
		c.Request.Header.Set(assistIntentHeader, header)
	}
	id, ok := s.checkIntent(c, assistOrgA, userID, kind, target)
	return id, ok, w.Code
}

func intentStatus(t *testing.T, s *Service, id string) string {
	t.Helper()
	var st string
	if err := s.db.Pool.QueryRow(orgctx.WithBypassRLS(context.Background()),
		`SELECT status FROM agentic_intents WHERE id = $1`, id).Scan(&st); err != nil {
		t.Fatalf("intent %s: %v", id, err)
	}
	return st
}

func intentCount(t *testing.T, s *Service) int {
	t.Helper()
	var n int
	if err := s.db.Pool.QueryRow(orgctx.WithBypassRLS(context.Background()),
		`SELECT count(*) FROM agentic_intents`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestAssistIntents(t *testing.T) {
	s, cleanup := newAssistService(t)
	defer cleanup()
	ctx := orgctx.WithBypassRLS(context.Background())

	t.Run("OfferCardConnectReady", func(t *testing.T) {
		card, err := offer(t, s, assistUser, []string{"user"}, "connect", "pam:"+entGranted)
		if err != nil {
			t.Fatal(err)
		}
		if card.Kind != "connect" || card.Name != "PRTG Server 1" || card.TargetID != "pam:"+entGranted ||
			strings.Join(card.Group, "/") != "Servers/Türk Telekom" ||
			card.Action.Method != "POST" || card.Action.Path != "/api/v1/access/pam/entries/"+entGranted+"/connect" || card.Action.URL != "" {
			t.Errorf("card = %+v", card)
		}
		if d := time.Until(card.ExpiresAt); d < 4*time.Minute || d > 5*time.Minute+5*time.Second {
			t.Errorf("expires in %v, want about five minutes", d)
		}
		if intentStatus(t, s, card.IntentID) != "offered" {
			t.Errorf("intent not recorded as offered")
		}
	})
	t.Run("OfferCardHiddenIsNoCard", func(t *testing.T) {
		before := intentCount(t, s)
		if _, err := offer(t, s, assistUser, []string{"user"}, "connect", "pam:"+entHidden); !errors.Is(err, errNoCard) {
			t.Errorf("hidden entry: err = %v", err)
		}
		if intentCount(t, s) != before {
			t.Errorf("a refused card was recorded")
		}
	})
	t.Run("OfferCardNotReadyNoConnect", func(t *testing.T) {
		if _, err := offer(t, s, assistUser, []string{"user"}, "connect", "pam:"+entApproval); !errors.Is(err, errNoCard) {
			t.Errorf("an entry that asks approval got a connect card: %v", err)
		}
	})
	t.Run("OfferCardRequestAccess", func(t *testing.T) {
		card, err := offer(t, s, assistUser, []string{"user"}, "request_access", "pam:"+entApproval)
		if err != nil {
			t.Fatal(err)
		}
		if card.Action.Method != "POST" || card.Action.Path != "/api/v1/access/pam/entries/"+entApproval+"/request" {
			t.Errorf("card = %+v", card)
		}
	})
	t.Run("OfferCardRequestNeedsGrant", func(t *testing.T) {
		if _, err := offer(t, s, assistUser, []string{"user"}, "request_access", "pam:"+entViewOnly); !errors.Is(err, errNoCard) {
			t.Errorf("view-only grant got a request card: %v", err)
		}
		if _, err := offer(t, s, assistUser, []string{"user"}, "request_access", "pam:"+entGranted); !errors.Is(err, errNoCard) {
			t.Errorf("an entry that asks no approval got a request card: %v", err)
		}
	})
	t.Run("OfferCardLink", func(t *testing.T) {
		c, _ := assistContext("/x", assistUser, []string{"user"})
		m, err := s.assistMap(c, assistOrgA, assistUser)
		if err != nil {
			t.Fatal(err)
		}
		var link string
		for _, n := range m.Nodes {
			if n.Name == "Wiki" {
				link = n.ID
			}
		}
		card, err := offer(t, s, assistUser, []string{"user"}, "connect", link)
		if err != nil {
			t.Fatal(err)
		}
		if card.Action.Method != "GET" || card.Action.URL != "https://wiki.example.org" || card.Action.Path != "" {
			t.Errorf("link card = %+v", card)
		}
		if _, err := offer(t, s, assistUser, []string{"user"}, "request_access", link); !errors.Is(err, errNoCard) {
			t.Errorf("a link got a request card")
		}
	})
	t.Run("OfferCardUnknownKind", func(t *testing.T) {
		if _, err := offer(t, s, assistUser, []string{"user"}, "fix", "pam:"+entGranted); !errors.Is(err, errNoCard) {
			t.Errorf("a fix card was minted in this slice: %v", err)
		}
	})

	own, err := offer(t, s, assistUser, []string{"user"}, "connect", "pam:"+entGranted)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("CheckIntentNoHeader", func(t *testing.T) {
		if id, ok, _ := check(s, assistUser, "", "connect", "pam:"+entGranted); id != "" || !ok {
			t.Errorf("no header: %q %v", id, ok)
		}
	})
	t.Run("CheckIntentOwnFresh", func(t *testing.T) {
		if id, ok, _ := check(s, assistUser, own.IntentID, "connect", "pam:"+entGranted); id != own.IntentID || !ok {
			t.Errorf("own card: %q %v", id, ok)
		}
	})
	refused := func(t *testing.T, header, user, kind, target string) {
		t.Helper()
		id, ok, code := check(s, user, header, kind, target)
		if ok || id != "" || code != 409 {
			t.Errorf("want 409: id=%q ok=%v code=%d", id, ok, code)
		}
	}
	t.Run("CheckIntentOtherPersons", func(t *testing.T) {
		refused(t, own.IntentID, assistOther, "connect", "pam:"+entGranted)
	})
	t.Run("CheckIntentKindMismatch", func(t *testing.T) {
		refused(t, own.IntentID, assistUser, "request_access", "pam:"+entGranted)
	})
	t.Run("CheckIntentTargetMismatch", func(t *testing.T) {
		refused(t, own.IntentID, assistUser, "connect", "pam:"+entByGroup)
	})
	t.Run("CheckIntentNotAUUID", func(t *testing.T) {
		refused(t, "abc", assistUser, "connect", "pam:"+entGranted)
	})
	t.Run("CheckIntentExpired", func(t *testing.T) {
		old, err := offer(t, s, assistUser, []string{"user"}, "connect", "pam:"+entGranted)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.Pool.Exec(ctx, `UPDATE agentic_intents SET expires_at = NOW() - interval '1 minute' WHERE id = $1`, old.IntentID); err != nil {
			t.Fatal(err)
		}
		refused(t, old.IntentID, assistUser, "connect", "pam:"+entGranted)
		if st := intentStatus(t, s, old.IntentID); st != "expired" {
			t.Errorf("expired card left as %q", st)
		}
	})
	t.Run("MarkIntentUsedOnce", func(t *testing.T) {
		c, _ := assistContext("/x", assistUser, []string{"user"})
		if !s.markIntentUsed(c, assistOrgA, own.IntentID) {
			t.Fatal("first use refused")
		}
		if s.markIntentUsed(c, assistOrgA, own.IntentID) {
			t.Error("a card was used twice")
		}
		refused(t, own.IntentID, assistUser, "connect", "pam:"+entGranted)
	})
	t.Run("MarkIntentUsedOtherOrg", func(t *testing.T) {
		fresh, err := offer(t, s, assistUser, []string{"user"}, "connect", "pam:"+entGranted)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := assistContext("/x", assistUser, []string{"user"})
		if s.markIntentUsed(c, assistOrgB, fresh.IntentID) {
			t.Error("another organization spent the card")
		}
	})
}

// The header name is part of the contract with the console.
func TestAssistIntentHeaderName(t *testing.T) {
	if assistIntentHeader != "X-Assist-Intent" {
		t.Errorf("header = %q", assistIntentHeader)
	}
	_ = httptest.NewRecorder
}

func postCards(s *Service, userID, body string) (int, map[string]interface{}, string) {
	c, w := assistContext("/api/v1/access/my/assist/cards", userID, []string{"user"})
	req := httptest.NewRequest("POST", "/api/v1/access/my/assist/cards", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	c.Request = req.WithContext(orgctx.With(req.Context(), orgctx.Org{ID: assistOrgA}))
	s.handleAssistCards(c)
	var out map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out, w.Body.String()
}

func TestAssistCardsEndpoint(t *testing.T) {
	s, cleanup := newAssistService(t)
	defer cleanup()
	granted := `{"target":"pam:` + entGranted + `"}`

	t.Run("On", func(t *testing.T) {
		s.config = &config.Config{AssistConnect: "on"}
		code, body, raw := postCards(s, assistUser, granted)
		cards, _ := body["cards"].([]interface{})
		if code != 200 || len(cards) != 1 {
			t.Fatalf("%d %s", code, raw)
		}
		card := cards[0].(map[string]interface{})
		if card["kind"] != "connect" || card["name"] != "PRTG Server 1" || card["intent_id"] == "" {
			t.Errorf("card = %v", card)
		}
		if strings.Contains(raw, "198.51.100.17") {
			t.Errorf("the card carries the address: %s", raw)
		}
	})
	t.Run("ObserveReturnsNoCard", func(t *testing.T) {
		s.config = &config.Config{AssistConnect: "observe"}
		before := intentCount(t, s)
		code, body, raw := postCards(s, assistUser, granted)
		cards, _ := body["cards"].([]interface{})
		if code != 200 || len(cards) != 0 || body["observe"] != true || strings.Contains(raw, "intent_id") {
			t.Fatalf("%d %s", code, raw)
		}
		if intentCount(t, s) != before+1 {
			t.Errorf("observe did not record the offer")
		}
	})
	t.Run("OffStoresNothing", func(t *testing.T) {
		s.config = &config.Config{AssistConnect: "off"}
		before := intentCount(t, s)
		if code, _, raw := postCards(s, assistUser, granted); code != 404 || !strings.Contains(raw, "not available") {
			t.Fatalf("%d %s", code, raw)
		}
		if intentCount(t, s) != before {
			t.Errorf("off recorded an offer")
		}
	})
	t.Run("HiddenSameAsMissing", func(t *testing.T) {
		s.config = &config.Config{AssistConnect: "on"}
		c1, _, hidden := postCards(s, assistUser, `{"target":"pam:`+entHidden+`"}`)
		c2, _, missing := postCards(s, assistUser, `{"target":"pam:99999999-0000-0000-0000-000000000000"}`)
		if c1 != 404 || c2 != 404 || hidden != missing {
			t.Errorf("%d %q vs %d %q", c1, hidden, c2, missing)
		}
	})
	t.Run("BadKind", func(t *testing.T) {
		s.config = &config.Config{AssistConnect: "on"}
		for _, b := range []string{`{"target":"pam:` + entGranted + `","kind":"fix"}`, `{}`, `nope`} {
			if code, _, _ := postCards(s, assistUser, b); code != 400 {
				t.Errorf("%s: %d", b, code)
			}
		}
	})
	t.Run("RateLimited", func(t *testing.T) {
		s.config = &config.Config{AssistConnect: "on"}
		s.assistCardBudget = assistBudget{}
		for i := 0; i < maxCardsPerUser; i++ {
			if code, _, raw := postCards(s, assistOther, `{"target":"pam:`+entGranted+`"}`); code != 404 {
				t.Fatalf("card %d: %d %s", i, code, raw) // assistOther holds no grant: 404, still counted
			}
		}
		if code, _, _ := postCards(s, assistOther, granted); code != 429 || maxCardsPerUser != 30 {
			t.Errorf("31st: %d", code)
		}
		if code, _, _ := postCards(s, assistUser, granted); code != 200 {
			t.Errorf("another person was held to this one's count: %d", code)
		}
	})
	t.Run("KillSwitchAndCapStopCards", func(t *testing.T) {
		s.config = &config.Config{AssistConnect: "on"}
		s.assistCardBudget = assistBudget{}
		ctx := orgctx.WithBypassRLS(context.Background())
		if _, err := s.db.Pool.Exec(ctx, `
			INSERT INTO org_agentic_settings (org_id, mode, kill_switch) VALUES ($1, 'observe', true)
			ON CONFLICT (org_id) DO UPDATE SET kill_switch = true`, assistOrgA); err != nil {
			t.Fatal(err)
		}
		before := intentCount(t, s)
		if code, _, raw := postCards(s, assistUser, granted); code != 404 || !strings.Contains(raw, "not available") {
			t.Errorf("kill switch: %d %s", code, raw)
		}
		if _, err := s.db.Pool.Exec(ctx, `UPDATE org_agentic_settings SET kill_switch = false WHERE org_id = $1`, assistOrgA); err != nil {
			t.Fatal(err)
		}
		s.config = &config.Config{AssistConnect: "on", AgenticMode: "off"}
		if code, _, raw := postCards(s, assistUser, granted); code != 404 || !strings.Contains(raw, "not available") {
			t.Errorf("AGENTIC_MODE=off: %d %s", code, raw)
		}
		if intentCount(t, s) != before {
			t.Errorf("a stopped assistant recorded an offer")
		}
		s.config = &config.Config{AssistConnect: "on"}
		if code, _, raw := postCards(s, assistUser, granted); code != 200 {
			t.Errorf("released again: %d %s", code, raw)
		}
	})
	t.Run("RequestCardDialsNothing", func(t *testing.T) {
		s.config = &config.Config{AssistConnect: "on"}
		s.assistCardBudget = assistBudget{}
		f := &fakeProbe{open: true}
		s.assistProbe = assistProbes{probe: f.probe}
		if code, _, raw := postCards(s, assistUser, `{"target":"pam:`+entApproval+`","kind":"request_access"}`); code != 200 {
			t.Fatalf("%d %s", code, raw)
		}
		if f.total() != 0 {
			t.Errorf("minting a card dialed the target %d times", f.total())
		}
	})
	t.Run("Unauthenticated", func(t *testing.T) {
		if code, _, _ := postCards(s, "", granted); code != 401 {
			t.Errorf("no user: %d", code)
		}
	})
}

// Offered cards are kept for 30 days after they could last be used, then go:
// the audit log is the lasting record.
func TestExpireAssistIntents(t *testing.T) {
	s, cleanup := newAssistService(t)
	defer cleanup()
	ctx := orgctx.WithBypassRLS(context.Background())
	recent, err := offer(t, s, assistUser, []string{"user"}, "connect", "pam:"+entGranted)
	if err != nil {
		t.Fatal(err)
	}
	old, err := offer(t, s, assistUser, []string{"user"}, "connect", "pam:"+entGranted)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Pool.Exec(ctx, `UPDATE agentic_intents SET expires_at = NOW() - interval '31 days' WHERE id = $1`, old.IntentID); err != nil {
		t.Fatal(err)
	}
	h := &AgentAPIHandler{db: s.db, logger: s.logger}
	h.expireAssistIntents(ctx)
	var n int
	if err := s.db.Pool.QueryRow(ctx, `SELECT count(*) FROM agentic_intents WHERE id = ANY($1::uuid[])`,
		[]string{recent.IntentID, old.IntentID}).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 || intentStatus(t, s, recent.IntentID) != "offered" {
		t.Errorf("after the sweep %d of 2 cards remain; want only the recent one", n)
	}
}
