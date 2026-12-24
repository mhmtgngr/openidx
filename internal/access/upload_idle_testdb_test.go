package access

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

// AN UPLOAD IS NOT IDLE. A request whose body is still arriving is the person
// doing something; one whose body has stopped is ended by the application
// chain's idle bound, not by taking the session away.

// uploadRoute is a route whose application reads the whole body and says how
// long it was.
func uploadRoute(t *testing.T, f *adminGateFixture, p *liveProxy, name string, idle int) (host string, s liveProxySession) {
	t.Helper()
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, err := io.Copy(io.Discard, r.Body)
		if err != nil {
			return
		}
		fmt.Fprintf(w, "got %d", n)
	}))
	t.Cleanup(app.Close)
	host = name + "-" + f.suffix + ".example.test"
	route := f.seedProxyRoute(t, f.orgA, host, app.URL)
	f.liveExec(t, `UPDATE proxy_routes SET idle_timeout = $2 WHERE id = $1::uuid`, route, idle)
	return host, p.session(f.userA, route)
}

func (p *liveProxy) upload(host, token string, body io.Reader) (int, string, error) {
	client := &http.Client{Transport: &http.Transport{DialContext: p.dial}, Timeout: 40 * time.Second}
	req, _ := http.NewRequest(http.MethodPost, "http://"+host+"/upload", body)
	req.AddCookie(&http.Cookie{Name: liveTestCookie, Value: token})
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Origin", "https://"+host)
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), err
}

func TestAnUploadLongerThanTheIdleTimeoutArrivesWhole(t *testing.T) {
	gin.SetMode(gin.TestMode)
	f := newAdminGateFixture(t)
	p := newLiveProxy(t, f, f.serve(t, f.db), newLiveUpstream(t))
	host, s := uploadRoute(t, f, p, "upload", 4)

	body, w := io.Pipe()
	const chunks = 24 // 12 seconds, three idle timeouts
	chunk := strings.Repeat("u", 1024)
	go func() {
		for i := 0; i < chunks; i++ {
			if _, err := io.WriteString(w, chunk); err != nil {
				return
			}
			time.Sleep(500 * time.Millisecond)
		}
		w.Close()
	}()
	code, answer, err := p.upload(host, s.token, body)
	if err != nil || code != http.StatusOK || answer != fmt.Sprintf("got %d", chunks*1024) {
		t.Fatalf("the upload: %d %q %v", code, answer, err)
	}
	if !f.blobStored(t, p.e, s) || f.rowRevoked(t, s.id) {
		t.Errorf("the session after the upload: stored %v, row revoked %v", f.blobStored(t, p.e, s), f.rowRevoked(t, s.id))
	}
}

func TestAStalledUploadIsCutAndKeepsTheSession(t *testing.T) {
	gin.SetMode(gin.TestMode)
	f := newAdminGateFixture(t)
	lowerAppLimits(t, 2*time.Second, time.Minute)
	p := newLiveProxy(t, f, f.serve(t, f.db), newLiveUpstream(t))
	host, s := uploadRoute(t, f, p, "stalled", 30)

	body, w := io.Pipe()
	defer w.Close()
	go func() { _, _ = io.WriteString(w, strings.Repeat("u", 1024)) }() // and then nothing
	started := time.Now()
	code, answer, err := p.upload(host, s.token, body)
	if err == nil && code == http.StatusOK {
		t.Fatalf("a body that stopped moving was answered %d %q", code, answer)
	}
	if waited := time.Since(started); waited > 15*time.Second {
		t.Errorf("the stalled upload was held for %s", waited)
	}
	if !f.blobStored(t, p.e, s) || f.rowRevoked(t, s.id) {
		t.Errorf("the stall ended the session: stored %v, row revoked %v", f.blobStored(t, p.e, s), f.rowRevoked(t, s.id))
	}
}
