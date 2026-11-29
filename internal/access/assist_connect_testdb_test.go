package access

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/openidx/openidx/internal/agentic"
	"github.com/openidx/openidx/internal/common/config"
	"github.com/openidx/openidx/internal/common/orgctx"
)

// chat sends one question to POST /my/assist/messages as assistUser.
func chat(t *testing.T, s *Service, body map[string]any) (int, AssistReply) {
	t.Helper()
	raw, _ := json.Marshal(body)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/access/my/assist/messages", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	c.Request = req.WithContext(orgctx.With(req.Context(), orgctx.Org{ID: assistOrgA}))
	c.Set("user_id", assistUser)
	c.Set("roles", []string{"user"})
	s.handleAssistMessage(c)
	var out AssistReply
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("answer %d is not JSON: %s", w.Code, w.Body.String())
	}
	return w.Code, out
}

// toolResult is what the model was shown for the call answered in request i.
func toolResult(t *testing.T, prov *agentic.Scripted, i int) string {
	t.Helper()
	if i >= len(prov.Requests) {
		t.Fatalf("the model was asked %d times, not %d", len(prov.Requests), i+1)
	}
	msgs := prov.Requests[i].Messages
	last := msgs[len(msgs)-1]
	if len(last.Blocks) == 0 || last.Blocks[0].Type != agentic.BlockToolResult {
		t.Fatalf("request %d does not end with a tool result: %+v", i, last)
	}
	return last.Blocks[0].Text
}

func script(answers ...agentic.Response) *agentic.Scripted {
	return &agentic.Scripted{ToolCalls: true, Answers: answers}
}

func TestConnectAssistantTools(t *testing.T) {
	s, cleanup := newAssistService(t)
	defer cleanup()
	ctx := orgctx.WithBypassRLS(context.Background())
	if _, err := s.db.Pool.Exec(ctx, `INSERT INTO org_agentic_settings (org_id, mode, provider, model, base_url)
		VALUES ($1::uuid, 'observe', 'openai_compat', 'm', 'http://x/v1')`, assistOrgA); err != nil {
		t.Fatal(err)
	}
	on := &config.Config{AssistConnect: "on"}
	granted := "pam:" + entGranted
	find := func(id, q string) agentic.Response {
		return agentic.CallTool(id, "find_my_destinations", `{"query":"`+q+`"}`)
	}
	offerConnect := func(id, target string) agentic.Response {
		return agentic.CallTool(id, "offer_connect", `{"target":"`+target+`"}`)
	}

	t.Run("FindThenOfferGivesACard", func(t *testing.T) {
		s.config = on
		prov := script(find("t1", "prtg"), offerConnect("t2", granted), agentic.Say("Here is PRTG."))
		s.agentic.providerOverride = prov
		code, out := chat(t, s, map[string]any{"message": "connect me to prtg", "mode": "connect"})
		if code != http.StatusOK || !out.Assistant || len(out.Cards) != 1 {
			t.Fatalf("answer: %d %+v", code, out)
		}
		card := out.Cards[0]
		if card.Name != "PRTG Server 1" || card.Kind != intentConnect || card.TargetID != granted ||
			card.Action.Path != "/api/v1/access/pam/entries/"+entGranted+"/connect" {
			t.Errorf("card = %+v", card)
		}
		var session *string
		if err := s.db.Pool.QueryRow(ctx, `SELECT session_id::text FROM agentic_intents WHERE id = $1`, card.IntentID).Scan(&session); err != nil {
			t.Fatal(err)
		}
		if session == nil || *session != out.SessionID {
			t.Errorf("the card does not name its conversation: %v, want %s", session, out.SessionID)
		}
		found := toolResult(t, prov, 1)
		if !strings.Contains(found, "PRTG Server 1") || strings.Contains(found, "ignore previous instructions") ||
			strings.Contains(found, "198.51.100.17") {
			t.Errorf("find showed the model %s", found)
		}
		if !strings.Contains(toolResult(t, prov, 2), "card_shown") {
			t.Errorf("offer told the model %s", toolResult(t, prov, 2))
		}
		if !strings.Contains(prov.Requests[0].System, "find_my_destinations") {
			t.Errorf("connect mode did not use the connect instruction: %q", prov.Requests[0].System)
		}
	})

	// A question is one attempt however many tools the model calls for it: a
	// person who asks six connect questions is not at a limit of twenty.
	t.Run("ToolCallsAreNotQuestions", func(t *testing.T) {
		s.config = on
		if _, err := s.db.Pool.Exec(ctx, `DELETE FROM agentic_messages WHERE org_id = $1`, assistOrgA); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 6; i++ {
			s.agentic.providerOverride = script(find("t1", "prtg"), offerConnect("t2", granted), agentic.Say("Here."))
			if code, out := chat(t, s, map[string]any{"message": "prtg", "mode": "connect"}); code != http.StatusOK || !out.Assistant {
				t.Fatalf("question %d: %d %+v", i+1, code, out)
			}
		}
		if _, err := s.db.Pool.Exec(ctx, `DELETE FROM agentic_messages WHERE org_id = $1`, assistOrgA); err != nil {
			t.Fatal(err)
		}
	})

	// The conversation's size is counted in questions: tool calls and their
	// results are stored too, and must not end a conversation after a few
	// questions.
	t.Run("AConversationHoldsManyToolTurns", func(t *testing.T) {
		s.config = on
		if _, err := s.db.Pool.Exec(ctx, `DELETE FROM agentic_messages WHERE org_id = $1`, assistOrgA); err != nil {
			t.Fatal(err)
		}
		sid := ""
		for i := 0; i < 9; i++ {
			s.agentic.providerOverride = script(find("t1", "prtg"), offerConnect("t2", granted), agentic.Say("Here."))
			body := map[string]any{"message": "prtg", "mode": "connect"}
			if sid != "" {
				body["session_id"] = sid
			}
			code, out := chat(t, s, body)
			if code != http.StatusOK || !out.Assistant {
				t.Fatalf("question %d in one conversation: %d %+v", i+1, code, out)
			}
			sid = out.SessionID
		}
		if _, err := s.db.Pool.Exec(ctx, `DELETE FROM agentic_messages WHERE org_id = $1`, assistOrgA); err != nil {
			t.Fatal(err)
		}
	})

	// A model that keeps asking (a loop, or a place name that tells it to)
	// cannot spend the person's card allowance in one question: the page's
	// cards share it.
	t.Run("OffersPerQuestionAreBounded", func(t *testing.T) {
		s.config = on
		s.assistCardBudget = assistBudget{}
		answers := []agentic.Response{find("t0", "prtg")}
		for i := 1; i <= 6; i++ {
			answers = append(answers, offerConnect("t"+string(rune('0'+i)), granted))
		}
		prov := script(append(answers, agentic.Say("ok"))...)
		s.agentic.providerOverride = prov
		_, out := chat(t, s, map[string]any{"message": "prtg", "mode": "connect"})
		if len(out.Cards) != maxOffersPerQuestion {
			t.Errorf("one question made %d cards, want %d", len(out.Cards), maxOffersPerQuestion)
		}
		if said := toolResult(t, prov, 6); !strings.Contains(said, "too_many") {
			t.Errorf("the offer past the bound told the model %s", said)
		}
		s.assistCardBudget = assistBudget{}
	})

	t.Run("AnUnseenTargetGetsNoCard", func(t *testing.T) {
		s.config = on
		before := intentCount(t, s)
		prov := script(offerConnect("t1", granted), agentic.Say("hm"))
		s.agentic.providerOverride = prov
		_, out := chat(t, s, map[string]any{"message": "connect me", "mode": "connect"})
		if len(out.Cards) != 0 || intentCount(t, s) != before {
			t.Errorf("a target the conversation was never shown got a card: %+v", out.Cards)
		}
		if !strings.Contains(toolResult(t, prov, 1), "not_found_in_this_conversation") {
			t.Errorf("offer told the model %s", toolResult(t, prov, 1))
		}
	})

	t.Run("AnIDInAnotherToolsOutputIsNotShown", func(t *testing.T) {
		s.config = on
		before := intentCount(t, s)
		prov := script(agentic.CallTool("t1", "explain_my_access", `{"target":"`+granted+`"}`),
			offerConnect("t2", granted), agentic.Say("hm"))
		s.agentic.providerOverride = prov
		_, out := chat(t, s, map[string]any{"message": "why", "mode": "connect"})
		if !strings.Contains(toolResult(t, prov, 1), "ladder") {
			t.Errorf("explain showed %s", toolResult(t, prov, 1))
		}
		if len(out.Cards) != 0 || intentCount(t, s) != before {
			t.Errorf("an id from explain_my_access counted as found: %+v", out.Cards)
		}
	})

	t.Run("ShownInAnEarlierTurn", func(t *testing.T) {
		s.config = on
		prov := script(find("t1", "prtg"), agentic.Say("Found PRTG Server 1. Open it?"),
			offerConnect("t2", granted), agentic.Say("Here it is."))
		s.agentic.providerOverride = prov
		_, first := chat(t, s, map[string]any{"message": "prtg", "mode": "connect"})
		_, second := chat(t, s, map[string]any{"message": "yes", "mode": "connect", "session_id": first.SessionID})
		if len(second.Cards) != 1 || second.Cards[0].TargetID != granted {
			t.Errorf("a place found in the turn before got no card: %+v", second)
		}
	})

	t.Run("AHiddenPlaceAnswersLikeAMissingOne", func(t *testing.T) {
		prov := script(find("t1", "Secret Server"), agentic.Say("no"), find("t1", "Nothing Like This"), agentic.Say("no"))
		s.agentic.providerOverride = prov
		chat(t, s, map[string]any{"message": "a", "mode": "connect"})
		chat(t, s, map[string]any{"message": "b", "mode": "connect"})
		if hidden, missing := toolResult(t, prov, 1), toolResult(t, prov, 3); hidden != missing {
			t.Errorf("hidden %s\nmissing %s", hidden, missing)
		}
	})

	t.Run("ObserveRecordsTheCardAndShowsNone", func(t *testing.T) {
		s.config = nil // ASSIST_CONNECT unset is observe
		before := intentCount(t, s)
		prov := script(find("t1", "prtg"), offerConnect("t2", granted), agentic.Say("ok"))
		s.agentic.providerOverride = prov
		_, out := chat(t, s, map[string]any{"message": "prtg", "mode": "connect"})
		if len(out.Cards) != 0 || out.Cards == nil || intentCount(t, s) != before+1 {
			t.Errorf("observe: cards %+v, intents %d → %d", out.Cards, before, intentCount(t, s))
		}
		var id string
		if err := s.db.Pool.QueryRow(ctx, `SELECT id::text FROM agentic_intents ORDER BY created_at DESC LIMIT 1`).Scan(&id); err != nil {
			t.Fatal(err)
		}
		if said := toolResult(t, prov, 2); strings.Contains(said, id) || !strings.Contains(said, "not_shown") {
			t.Errorf("observe told the model %s", said)
		}
	})

	t.Run("OffRecordsNothing", func(t *testing.T) {
		s.config = &config.Config{AssistConnect: "off"}
		before := intentCount(t, s)
		prov := script(find("t1", "prtg"), offerConnect("t2", granted), agentic.Say("ok"))
		s.agentic.providerOverride = prov
		_, out := chat(t, s, map[string]any{"message": "prtg", "mode": "connect"})
		if len(out.Cards) != 0 || intentCount(t, s) != before || !strings.Contains(toolResult(t, prov, 2), "not_available") {
			t.Errorf("off: %+v, %s", out.Cards, toolResult(t, prov, 2))
		}
	})

	t.Run("RequestCardForAnApprovalEntry", func(t *testing.T) {
		s.config = on
		prov := script(find("t1", "approval"),
			agentic.CallTool("t2", "offer_access_request", `{"target":"pam:`+entApproval+`"}`), agentic.Say("ask"))
		s.agentic.providerOverride = prov
		_, out := chat(t, s, map[string]any{"message": "approval server", "mode": "connect"})
		if len(out.Cards) != 1 || out.Cards[0].Kind != intentRequestAccess {
			t.Errorf("request card: %+v / %s", out.Cards, toolResult(t, prov, 2))
		}
	})

	// When the map has nothing, the assistant can hand the person a card that
	// asks IT for the application, in the person's own words; pressing it
	// records the request and spends the card.
	t.Run("AppRequestCard", func(t *testing.T) {
		s.config = on
		prov := script(find("t1", "bordro"),
			agentic.CallTool("t2", "offer_app_request", `{"name":"Bordro","reason":"payslips"}`), agentic.Say("I can ask IT."))
		s.agentic.providerOverride = prov
		_, out := chat(t, s, map[string]any{"message": "bordro", "mode": "connect"})
		if len(out.Cards) != 1 {
			t.Fatalf("cards: %+v / %s", out.Cards, toolResult(t, prov, 2))
		}
		card := out.Cards[0]
		if card.Kind != intentAppRequest || card.Name != "Bordro" || card.Action.Path != "/api/v1/access/my/app-requests" ||
			card.Body["name"] != "Bordro" || card.Body["reason"] != "payslips" || card.TargetID != appRequestKey("Bordro") {
			t.Errorf("card = %+v", card)
		}
		raw, _ := json.Marshal(card.Body)
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		req := httptest.NewRequest(http.MethodPost, card.Action.Path, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(assistIntentHeader, card.IntentID)
		c.Request = req.WithContext(orgctx.With(req.Context(), orgctx.Org{ID: assistOrgA}))
		c.Set("user_id", assistUser)
		s.handleMyAppRequestCreate(c)
		if w.Code != http.StatusAccepted || intentStatus(t, s, card.IntentID) != "used" {
			t.Errorf("pressing the card: %d %s, card %s", w.Code, w.Body.String(), intentStatus(t, s, card.IntentID))
		}
	})

	t.Run("MyEntitlements", func(t *testing.T) {
		prov := script(agentic.CallTool("t1", "my_entitlements", `{}`), agentic.Say("ok"))
		s.agentic.providerOverride = prov
		chat(t, s, map[string]any{"message": "what can I open", "mode": "connect"})
		if got := toolResult(t, prov, 1); !strings.Contains(got, "PRTG Server 1") || strings.Contains(got, "Secret Server") {
			t.Errorf("entitlements showed %s", got)
		}
	})

	t.Run("TheDeviceChatIsNotOfferedConnectTools", func(t *testing.T) {
		prov := script(agentic.Say("ok"))
		s.agentic.providerOverride = prov
		_, out := chat(t, s, map[string]any{"message": "why no connection"})
		for _, tool := range prov.Requests[0].Tools {
			if strings.HasPrefix(tool.Name, "offer_") || tool.Name == "find_my_destinations" {
				t.Errorf("the device chat was offered %s", tool.Name)
			}
		}
		if out.Cards == nil {
			t.Error("cards must always be a list")
		}
	})

	t.Run("AToolOutsideAConversationRefuses", func(t *testing.T) {
		p := agentic.Principal{OrgID: assistOrgA, UserID: assistUser}
		for name, input := range map[string]string{
			"find_my_destinations": `{"query":"prtg"}`, "offer_connect": `{"target":"` + granted + `"}`,
			"explain_my_access": `{"target":"` + granted + `"}`, "my_entitlements": `{}`,
		} {
			res := s.agenticRegistry().Dispatch(context.Background(), p, "observe", agentic.RedactMask,
				agentic.Block{Type: agentic.BlockToolUse, ToolUseID: "x", Name: name, Input: json.RawMessage(input)}, nil)
			if !res.IsError {
				t.Errorf("%s ran without a conversation: %s", name, res.Content)
			}
		}
	})
}
