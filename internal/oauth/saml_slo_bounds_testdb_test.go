package oauth

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

// An unsigned LogoutRequest's Issuer and ID are anyone's text: what is too long
// or not plain is refused before it is logged or audited, as the AuthnRequest
// path does.
func TestSAMLLogoutRequestIssuerAndIDAreBounded(t *testing.T) {
	h := newSAMLIdPHarness(t)
	core, logs := observer.New(zap.DebugLevel)
	h.svc.logger = zap.New(core)
	sp := h.registerSP("bounds", nil)

	long := strings.Repeat("A", samlMaxEntityID+1)
	send := func(id, issuer string) int {
		msg := logoutRequestXML(id, issuer, samlTestIssuer+"/saml/idp/slo", time.Now(), "", h.email, "")
		return h.do(http.MethodPost, "/saml/idp/slo", samlPostForm("SAMLRequest", msg, ""), false).Code
	}
	audited := func() (n int) {
		if err := h.db.Pool.QueryRow(context.Background(),
			"SELECT count(*) FROM audit_events WHERE action = 'slo_sp_initiated'").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for name, req := range map[string][2]string{
		"long issuer":           {"_ok1", long},
		"control in the issuer": {"_ok2", "https://x.example.test/&#10;forged"},
		"long ID":               {"_" + strings.Repeat("A", samlMaxRequestID), sp.entityID},
		"markup in the ID":      {"_a&lt;b", sp.entityID},
		"space in the ID":       {"_a b", sp.entityID},
	} {
		t.Run(name, func(t *testing.T) {
			if code := send(req[0], req[1]); code != http.StatusBadRequest {
				t.Fatalf("answered %d, want 400", code)
			}
		})
	}
	if n := logs.FilterMessage("Received SAML LogoutRequest").Len(); n != 0 {
		t.Errorf("%d refused messages were logged as received", n)
	}
	// The parser's own error quotes the document, so it is not logged.
	other := `<samlp:` + long + ` xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"/>`
	if w := h.do(http.MethodPost, "/saml/idp/slo", samlPostForm("SAMLRequest", other, ""), false); w.Code != http.StatusBadRequest {
		t.Fatalf("another message: %d", w.Code)
	}
	for _, e := range logs.All() {
		for _, v := range e.ContextMap() {
			if s, ok := v.(string); ok && strings.Contains(s, long[:64]) {
				t.Errorf("%q logged the sender's text", e.Message)
			}
		}
	}

	// At the limit a request is read and judged as before.
	if code := send("_"+strings.Repeat("A", samlMaxRequestID-1), sp.entityID); code != http.StatusBadRequest {
		t.Fatalf("an unsigned request: %d", code)
	}
	// The audit write is detached; wait for it. One event in all says none of
	// the refusals above wrote one.
	for deadline := time.Now().Add(5 * time.Second); audited() == 0 && time.Now().Before(deadline); {
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	if n := audited(); n != 1 {
		t.Errorf("%d LogoutRequests were audited, want the one within the limits", n)
	}
}

// A logout one service provider starts is passed on to the person's other
// service providers.
func TestSAMLLogoutFromOneProviderReachesTheOthers(t *testing.T) {
	h := newSAMLIdPHarness(t)
	core, logs := observer.New(zap.DebugLevel)
	h.svc.logger = zap.New(core)
	first := h.registerSP("first", nil)
	second := h.registerSP("second", nil)
	for _, sp := range []samlTestSP{first, second} {
		autoPost(t, h.do(http.MethodGet, h.authnRequest(sp, samlRequestOptions{}), nil, true))
	}
	records := func(sp samlTestSP) (n int) {
		if err := h.db.Pool.QueryRow(context.Background(),
			"SELECT count(*) FROM saml_sessions WHERE user_id = $1 AND sp_entity_id = $2", h.userID, sp.entityID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// The dispatch is a back-channel call to a host that does not exist here,
	// so its failure is what shows it was made.
	dispatched := func(sp samlTestSP) bool {
		for _, e := range logs.FilterMessage("SAML LogoutRequest delivery failed — the SP session may outlive the IdP session").All() {
			if e.ContextMap()["sp_slo_url"] == sp.slo {
				return true
			}
		}
		return false
	}
	relayState := ""
	logout := func(key samlTestKey) int {
		msg := logoutRequestXML("_"+uuid.NewString(), first.entityID, samlTestIssuer+"/saml/idp/slo", time.Now(), "", h.email, "")
		return h.do(http.MethodGet, "/saml/idp/slo?"+redirectQuery(t, "SAMLRequest", msg, relayState, key.priv), nil, false).Code
	}

	if code := logout(second.key); code != http.StatusBadRequest || records(second) != 1 {
		t.Fatalf("a request signed by another provider: %d, %d records", code, records(second))
	}
	relayState = strings.Repeat("r", samlMaxRelayState+1)
	if code := logout(first.key); code != http.StatusBadRequest || records(first) != 1 {
		t.Fatalf("a RelayState past the limit: %d, %d records", code, records(first))
	}
	relayState = relayState[1:]
	if code := logout(first.key); code != http.StatusFound {
		t.Fatalf("logout: %d", code)
	}
	if records(first) != 0 || records(second) != 0 {
		t.Errorf("records after the logout: first %d, second %d, want none", records(first), records(second))
	}
	deadline := time.Now().Add(20 * time.Second)
	for !dispatched(second) && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if !dispatched(second) {
		t.Error("the other provider was sent no LogoutRequest")
	}
	if dispatched(first) {
		t.Error("the provider that asked was sent a LogoutRequest")
	}
}
