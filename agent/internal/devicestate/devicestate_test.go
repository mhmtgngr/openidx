package devicestate

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/openidx/openidx/agent/internal/ipc"
)

// Every state has its own word in both languages, and the five the client
// access design names are these.
func TestEveryStateHasTheAgreedWords(t *testing.T) {
	want := map[State][2]string{
		NotEnrolled:       {"Not enrolled", "Kayıtlı değil"},
		Pending:           {"Waiting for approval", "Onay bekliyor"},
		Enrolled:          {"Enrolled", "Kayıtlı"},
		Trusted:           {"Trusted", "Güvenilir"},
		Revoked:           {"Revoked", "İptal edildi"},
		Suspended:         {"On hold", "Askıda"},
		CredentialInvalid: {"Not accepted", "Kabul edilmiyor"},
		Unknown:           {"Cannot check with the server", "Sunucuyla denetlenemiyor"},
	}
	if len(All) != len(want) {
		t.Fatalf("All has %d states, the test %d", len(All), len(want))
	}
	for _, s := range All {
		if got := s.In("en").Word; got != want[s][0] {
			t.Errorf("%s en = %q, want %q", s, got, want[s][0])
		}
		if got := s.In("tr").Word; got != want[s][1] {
			t.Errorf("%s tr = %q, want %q", s, got, want[s][1])
		}
		if (s.In("en").Next == "") != (s.In("tr").Next == "") {
			t.Errorf("%s: only one language says what to do", s)
		}
	}
	for lang, table := range catalogue {
		if len(table) != len(All) {
			t.Errorf("%s has %d states, want %d", lang, len(table), len(All))
		}
	}
	if got := Pending.In("de").Word; got != "Waiting for approval" {
		t.Errorf("an unsupported language reads %q, want English", got)
	}
	if got := State("new-thing").In("en").Word; got != Unknown.In("en").Word {
		t.Errorf("an unknown state reads %q", got)
	}
}

func TestFromServer(t *testing.T) {
	for _, tc := range []struct {
		status  string
		trusted bool
		want    State
	}{
		{"active", false, Enrolled},
		{"active", true, Trusted},
		{"pending", true, Pending},
		{"suspended", true, Suspended},
		{"revoked", true, Revoked},
		{"credential_invalid", false, CredentialInvalid},
		{"not_enrolled", false, NotEnrolled},
		{"unknown", true, Unknown},
		{"", true, Unknown},
		{"retired-or-newer", true, Unknown},
	} {
		if got := FromServer(tc.status, tc.trusted); got != tc.want {
			t.Errorf("FromServer(%q, %v) = %s, want %s", tc.status, tc.trusted, got, tc.want)
		}
	}
}

func TestFromService(t *testing.T) {
	for _, tc := range []struct {
		name string
		st   *ipc.Status
		want State
	}{
		{"no answer", nil, Unknown},
		{"not enrolled", &ipc.Status{}, NotEnrolled},
		{"never synced", &ipc.Status{Enrolled: true}, Unknown},
		{"pending", &ipc.Status{Enrolled: true, EnrollmentStatus: "pending"}, Pending},
		{"active", &ipc.Status{Enrolled: true, EnrollmentStatus: "active"}, Enrolled},
		{"trusted", &ipc.Status{Enrolled: true, EnrollmentStatus: "active", DeviceTrusted: true}, Trusted},
		{"block policy", &ipc.Status{Enrolled: true, EnforcementPolicy: "block"}, Suspended},
		{"refused credential", &ipc.Status{Enrolled: true, AuthInvalid: true, EnrollmentStatus: "active"}, CredentialInvalid},
		{"revoked wins", &ipc.Status{Enrolled: true, AuthInvalid: true, Revoked: true}, Revoked},
	} {
		if got := FromService(tc.st); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
	}
}

// The companion app is another language and cannot import this package. Its
// catalogue must hold the word for each state under that state's banner title:
// within a sentence in English, the word itself in Turkish. In English "Not
// accepted" is left out; the app says "needs to be enrolled again".
func TestTheAppBannerUsesTheSameWords(t *testing.T) {
	src, err := os.ReadFile("../../../client/lib/l10n/strings.dart")
	if err != nil {
		t.Fatal(err)
	}
	// Each title is worded twice: the English table comes first.
	titles := map[string][]string{}
	for _, m := range regexp.MustCompile(`(?m)^\s*Msg\.(\w+): '([^']*)',`).FindAllStringSubmatch(string(src), -1) {
		titles[m[1]] = append(titles[m[1]], m[2])
	}
	for s, key := range map[State]string{
		NotEnrolled: "bannerNotEnrolledTitle", Pending: "bannerPendingTitle", Enrolled: "enrolled",
		Trusted: "bannerTrustedTitle", Revoked: "bannerRevokedTitle", Suspended: "bannerSuspendedTitle",
		CredentialInvalid: "bannerCredentialTitle", Unknown: "bannerUnknownTitle",
	} {
		words := titles[key]
		if len(words) != 2 {
			t.Errorf("%s: found %q, want an English and a Turkish title", key, words)
			continue
		}
		if en := s.In("en").Word; s != CredentialInvalid && !strings.Contains(strings.ToLower(words[0]), strings.ToLower(en)) {
			t.Errorf("%s: the English title %q does not say %q", key, words[0], en)
		}
		if tr := s.In("tr").Word; words[1] != tr {
			t.Errorf("%s: the Turkish title is %q, want %q", key, words[1], tr)
		}
	}
}
