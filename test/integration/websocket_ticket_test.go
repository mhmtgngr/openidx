//go:build integration

package integration

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAWebSocketTicketSpeaksForItsCallerOnce asks the running access-service
// for a ticket and presents it in a browser's handshake to the terminal of a
// PAM entry that does not exist. The service answers 404 to the caller it
// recognized, and 401 to anyone it did not.
func TestAWebSocketTicketSpeaksForItsCallerOnce(t *testing.T) {
	token := getAdminToken(t)
	const entry = "/api/v1/access/pam/entries/00000000-0000-0000-0000-00000000dead/ws"

	ask := func(auth string) *http.Response {
		body, _ := json.Marshal(map[string]string{"path": entry})
		req, err := http.NewRequest(http.MethodPost, accessURL+"/api/v1/access/ws-tickets", bytes.NewReader(body))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		if auth != "" {
			req.Header.Set("Authorization", "Bearer "+auth)
		}
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		return resp
	}
	anonymous := ask("")
	anonymous.Body.Close()
	assert.Equal(t, http.StatusUnauthorized, anonymous.StatusCode, "a ticket for nobody")

	resp := ask(token)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var issued struct {
		Ticket string `json:"ticket"`
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&issued))

	open := func(protocol string) int {
		req, err := http.NewRequest(http.MethodGet, accessURL+entry+"?proto=ssh", nil)
		require.NoError(t, err)
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", "websocket")
		req.Header.Set("Sec-WebSocket-Protocol", protocol)
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		resp.Body.Close()
		return resp.StatusCode
	}
	assert.Equal(t, http.StatusNotFound, open("ticket."+issued.Ticket), "the ticket")
	assert.Equal(t, http.StatusUnauthorized, open("ticket."+issued.Ticket), "the ticket again")
	assert.Equal(t, http.StatusUnauthorized, open("bearer."+token), "the token as a subprotocol")
}
