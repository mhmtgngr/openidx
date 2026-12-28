package identity

import (
	"context"
	"crypto/sha1"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/config"
)

func TestCheckNewPassword(t *testing.T) {
	s := &Service{logger: zap.NewNop()}
	words := []string{"ada.lovelace", "ada@example.com"}
	for password, want := range map[string]string{
		"correct horse battery":        "", // no kind of character is asked for
		"şğüöçışğüöçı":                 "", // twelve characters, more bytes
		"şğüöçışğüöç":                  "at least 12",
		"administrator":                "most common",
		"ADMINISTRATOR":                "most common",
		"Ada.Lovelace1815":             "based on your name",
		"openidx-openidx-1":            "based on your name",
		"example-example-9":            "based on your name", // the address is at example.com
		"ada.lovelace writes programs": "",
		"":                             "at least 12",
	} {
		err := s.CheckNewPassword(context.Background(), password, words...)
		var refused *PasswordPolicyError
		switch {
		case want == "" && err != nil:
			t.Errorf("%q refused: %v", password, err)
		case want != "" && (!errors.As(err, &refused) || !strings.Contains(err.Error(), want)):
			t.Errorf("%q: %v, want %q", password, err, want)
		}
	}
}

// The search is a binary one.
func TestCommonPasswordsAreSorted(t *testing.T) {
	if len(commonPasswords) < 8000 || !slices.IsSorted(commonPasswords) {
		t.Fatalf("%d entries, sorted %v", len(commonPasswords), slices.IsSorted(commonPasswords))
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func breachSuffix(password string) string {
	return strings.ToUpper(fmt.Sprintf("%x", sha1.Sum([]byte(password))))[5:]
}

func TestABreachedPasswordIsRefused(t *testing.T) {
	const password = "correct horse battery"
	status, count := http.StatusOK, "7"
	old := breachClient
	defer func() { breachClient = old }()
	breachClient = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if len(r.URL.Path) != len("/range/")+5 {
			t.Errorf("sent %q, want five characters of the hash", r.URL.Path)
		}
		w := httptest.NewRecorder()
		w.WriteHeader(status)
		_, _ = w.WriteString("0000000000000000000000000000000000A:3\r\n" + breachSuffix(password) + ":" + count)
		return w.Result(), nil
	})}

	on := &Service{logger: zap.NewNop(), cfg: &config.Config{PasswordBreachCheck: true}}
	off := &Service{logger: zap.NewNop(), cfg: &config.Config{}}
	ctx := context.Background()
	if err := on.CheckNewPassword(ctx, password); err == nil || !strings.Contains(err.Error(), "data breach") {
		t.Errorf("a breached password: %v", err)
	}
	if err := off.CheckNewPassword(ctx, password); err != nil {
		t.Errorf("with the check off: %v", err)
	}
	if err := on.CheckNewPassword(ctx, "another long password"); err != nil {
		t.Errorf("a password that is not in the answer: %v", err)
	}
	count = "0"
	if err := on.CheckNewPassword(ctx, password); err != nil {
		t.Errorf("a padding line counted: %v", err)
	}
	count, status = "7", http.StatusServiceUnavailable
	if err := on.CheckNewPassword(ctx, password); err != nil {
		t.Errorf("an unavailable service refused the password: %v", err)
	}
}
