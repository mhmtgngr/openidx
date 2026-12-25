package wsticket

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
)

const (
	path  = "/api/v1/access/pam/entries/e1/ws"
	token = "header.payload.signature"
)

func newRedis(t *testing.T) (*miniredis.Miniredis, *redis.Client) {
	t.Helper()
	m := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: m.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	return m, rdb
}

func TestATicketOpensOneSocketAtItsPath(t *testing.T) {
	ctx := context.Background()
	m, rdb := newRedis(t)
	issue := func() string {
		ticket, err := Issue(ctx, rdb, token, path)
		if err != nil {
			t.Fatal(err)
		}
		return ticket
	}

	ticket := issue()
	if got, err := Redeem(ctx, rdb, ticket, path); err != nil || got != token {
		t.Fatalf("redeem = %q, %v", got, err)
	}
	if _, err := Redeem(ctx, rdb, ticket, path); !errors.Is(err, ErrInvalid) {
		t.Errorf("a used ticket: %v", err)
	}

	ticket = issue()
	if _, err := Redeem(ctx, rdb, ticket, "/api/v1/access/pam/entries/e2/ws"); !errors.Is(err, ErrInvalid) {
		t.Errorf("a ticket at another path: %v", err)
	}
	if _, err := Redeem(ctx, rdb, ticket, path); !errors.Is(err, ErrInvalid) {
		t.Errorf("a ticket tried at another path first: %v", err)
	}

	ticket = issue()
	m.FastForward(TTL + time.Second)
	if _, err := Redeem(ctx, rdb, ticket, path); !errors.Is(err, ErrInvalid) {
		t.Errorf("an expired ticket: %v", err)
	}
}

func TestRedisHoldsNeitherTheTokenNorTheTicket(t *testing.T) {
	m, rdb := newRedis(t)
	ticket, err := Issue(context.Background(), rdb, token, path)
	if err != nil {
		t.Fatal(err)
	}
	keys := m.Keys()
	if len(keys) != 1 {
		t.Fatalf("keys = %v", keys)
	}
	value, _ := m.Get(keys[0])
	for _, secret := range []string{token, ticket} {
		if strings.Contains(keys[0]+value, secret) {
			t.Errorf("Redis holds %q in the clear", secret)
		}
	}
}

func TestWithoutRedisNothingIsIssuedOrAccepted(t *testing.T) {
	ctx := context.Background()
	m, rdb := newRedis(t)
	m.Close()
	for name, client := range map[string]*redis.Client{"none": nil, "down": rdb} {
		if _, err := Issue(ctx, client, token, path); !errors.Is(err, ErrUnavailable) {
			t.Errorf("%s: issue: %v", name, err)
		}
		if _, err := Redeem(ctx, client, "x", path); !errors.Is(err, ErrUnavailable) {
			t.Errorf("%s: redeem: %v", name, err)
		}
	}
}

func TestOffered(t *testing.T) {
	for header, want := range map[string]string{
		"ticket.abc": "abc", "json, ticket.abc": "abc", "ticket.": "", "": "",
		"bearer.abc": "", "access_token_abc": "",
	} {
		sub, got := Offered(header)
		if got != want || (want != "" && sub != "ticket."+want) || (want == "" && sub != "") {
			t.Errorf("Offered(%q) = %q, %q", header, sub, got)
		}
	}
}

func TestHandlerIssuesForTheCallersToken(t *testing.T) {
	gin.SetMode(gin.TestMode)
	_, rdb := newRedis(t)
	r := gin.New()
	r.POST("/ws-tickets", Handler(func() *redis.Client { return rdb }, "/api/v1/access/"))
	ask := func(body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/ws-tickets", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		r.ServeHTTP(w, req)
		return w
	}
	for _, body := range []string{``, `{}`, `{"path":"/api/v1/audit/stream"}`, `{"path":"/api/v1/access/` + strings.Repeat("a", MaxPath) + `"}`} {
		if w := ask(body); w.Code != http.StatusBadRequest {
			t.Errorf("%.40s: %d", body, w.Code)
		}
	}
	w := ask(`{"path":"` + path + `"}`)
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("%d %v", w.Code, w.Header())
	}
	ticket := strings.Split(strings.SplitN(w.Body.String(), `"ticket":"`, 2)[1], `"`)[0]
	if got, err := Redeem(context.Background(), rdb, ticket, path); err != nil || got != token {
		t.Errorf("redeem = %q, %v", got, err)
	}
}
