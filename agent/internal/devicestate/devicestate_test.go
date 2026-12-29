package devicestate

import (
	"os"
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

// The companion app is another language and cannot import this package: its
// banner titles must still contain the word for each state it names. "Not
// accepted" is left out; the app says "needs to be enrolled again".
func TestTheAppBannerUsesTheSameWords(t *testing.T) {
	src, err := os.ReadFile("../../../client/lib/ui/widgets/device_state_banner.dart")
	if err != nil {
		t.Fatal(err)
	}
	var titles []string
	for _, line := range strings.Split(string(src), "\n") {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(line), "title: '"); ok {
			titles = append(titles, strings.ToLower(strings.TrimSuffix(rest, "',")))
		}
	}
	for _, s := range []State{NotEnrolled, Pending, Enrolled, Trusted, Revoked, Suspended, Unknown} {
		word := strings.ToLower(s.In("en").Word)
		found := false
		for _, title := range titles {
			found = found || strings.Contains(title, word)
		}
		if !found {
			t.Errorf("no banner title says %q: %q", word, titles)
		}
	}
}
