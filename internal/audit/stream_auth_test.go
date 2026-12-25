package audit

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"go.uber.org/zap"
)

// TestWebSocketStreamRejectsUnauthenticated proves the security fix: with a JWKS
// URL configured, a WebSocket upgrade with no credentials, or with a token in
// the handshake as the console once sent it, is rejected with 401. Without a
// JWKS URL (dev), it does not gate on auth.
func TestWebSocketStreamRejectsUnauthenticated(t *testing.T) {
	gin.SetMode(gin.TestMode)

	es := &EventStreamer{
		logger:  zap.NewNop(),
		jwksURL: "https://issuer.example/.well-known/jwks.json",
	}

	r := gin.New()
	r.GET("/stream", es.handleWebSocketStream)

	// Authentication is checked before the upgrade, so a plain request shows it.
	for _, proto := range []string{"", "access_token_abc.def.ghi"} {
		req := httptest.NewRequest(http.MethodGet, "/stream", nil)
		req.Header.Set("Sec-WebSocket-Protocol", proto)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "missing credentials") {
			t.Errorf("%q: %d %s", proto, w.Code, w.Body.String())
		}
	}
}

// TestWebSocketStreamEchoesSubprotocol is the regression test for the browser
// "Connecting…"/1006 bug: the browser WebSocket API fails the handshake unless
// the server's 101 response echoes back a Sec-WebSocket-Protocol matching one
// the client offered. Non-browser clients accept the upgrade regardless, which
// masked the bug. Here we drive a real gorilla/websocket dial (which DOES
// enforce the echo) and assert the negotiated subprotocol is returned.
func TestWebSocketStreamEchoesSubprotocol(t *testing.T) {
	gin.SetMode(gin.TestMode)

	// No jwksURL → auth gate is skipped (dev mode), isolating the handshake.
	es := NewEventStreamerWithConfig(zap.NewNop(), nil, DefaultStreamConfig())

	r := gin.New()
	r.GET("/api/v1/audit/stream", es.handleWebSocketStream)

	srv := httptest.NewServer(r)
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/v1/audit/stream"
	dialer := websocket.Dialer{Subprotocols: []string{"ticket.abc"}}

	conn, resp, err := dialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial failed: %v", err)
	}
	defer conn.Close()

	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status = %d, want 101", resp.StatusCode)
	}
	if got := conn.Subprotocol(); got != "ticket.abc" {
		t.Fatalf("negotiated subprotocol = %q, want the offered ticket (browser requires this echo)", got)
	}
	if got := resp.Header.Get("Sec-WebSocket-Protocol"); got != "ticket.abc" {
		t.Fatalf("101 response Sec-WebSocket-Protocol = %q, want echoed value", got)
	}
}
