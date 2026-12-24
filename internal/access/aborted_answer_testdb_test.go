package access

import (
	"io"
	"net/http"
	"testing"
)

// AN ANSWER THE APPLICATION DID NOT FINISH DOES NOT LOOK FINISHED. The
// application sends part of an answer of unknown length and dies; the client
// of an application host has to see a read error, as it would without the
// proxy, or it saves a truncated file as a whole one. The chain is main.go's,
// gin.Recovery included.
func TestAnAbortedAnswerIsNotCompletedOnAnApplicationHost(t *testing.T) {
	p := newProxyFlow(t)
	upstream := scriptedUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "first half")
		w.(http.Flusher).Flush()
		if r.URL.Path == "/aborted" {
			panic(http.ErrAbortHandler)
		}
		_, _ = io.WriteString(w, ", second half")
	})
	host, cookie := p.signedInRoute(t, "export", upstream)

	read := func(t *testing.T, path string) (int, string, error) {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, p.srv.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		req.Header.Set("Cookie", cookie)
		resp, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body), err
	}

	t.Run("a complete answer reads cleanly", func(t *testing.T) {
		status, body, err := read(t, "/complete")
		if status != http.StatusOK || body != "first half, second half" || err != nil {
			t.Errorf("%d %q, read error %v", status, body, err)
		}
	})
	t.Run("an aborted answer is a read error", func(t *testing.T) {
		status, body, err := read(t, "/aborted")
		if status != http.StatusOK || body != "first half" || err == nil {
			t.Errorf("%d %q, read error %v; want the half that arrived and an error", status, body, err)
		}
	})
}
