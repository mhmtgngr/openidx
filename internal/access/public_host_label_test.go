package access

import (
	"strings"
	"testing"

	"github.com/openidx/openidx/internal/common/config"
)

// The host built from an application's name is one label a sign-in return
// address is registered for, whatever the name holds.
func TestTheHostBuiltFromAnApplicationsNameIsAHostName(t *testing.T) {
	s := &Service{config: &config.Config{AccessAppsDomain: ".apps.example.test"}}
	for name, want := range map[string]string{
		"Payroll":         "payroll",
		"hr portal":       "hr-portal",
		"hr_portal/v2":    "hr-portal-v2",
		"Bob's App":       "bob-s-app",
		"Müşteri Portalı": "musteri-portali",
		"İŞ ÇIKIŞ":        "is-cikis",
		"Cafe\u0301 Olé":  "cafe-ole",
		"app.v2":          "app-v2",
		"Știri și Țară":   "stiri-si-tara",
		"Þjónusta Ħal":    "thjonusta-hal",
		"Kāpēc Őrség":     "kapec-orseg",
		"  --Wiki!!  ":    "wiki",
		"R&D  (internal)": "r-d-internal",
		strings.Repeat("a", 62) + "-" + strings.Repeat("b", 9): strings.Repeat("a", 62),
	} {
		got, err := s.resolveAppPublicHost("", name)
		if err != nil {
			t.Errorf("%q: %v", name, err)
			continue
		}
		if got != want+".apps.example.test" {
			t.Errorf("%q gave the host %q, want %q", name, got, want+".apps.example.test")
		}
		if why := publicHostSyntaxRefusal(got); why != "" {
			t.Errorf("%q gave a host the publish refuses: %s", name, why)
		}
	}

	// A name that holds nothing a host name can carry builds no host: the
	// person is asked for one.
	for _, name := range []string{"", "!!!", "人事", "---"} {
		if got, err := s.resolveAppPublicHost("", name); err == nil {
			t.Errorf("%q gave the host %q, want a refusal asking for a public host", name, got)
		}
	}

	// A single label the person gives is a name under the domain; it was refused.
	if got, err := s.resolveAppPublicHost("wiki", "Bob's App"); err != nil || got != "wiki.apps.example.test" {
		t.Errorf("a label gave %q, %v", got, err)
	}
	if got, _ := (&Service{config: &config.Config{}}).resolveAppPublicHost("wiki", ""); got != "wiki" {
		t.Errorf("without a domain a label gave %q", got)
	}

	// A host the person gives is taken as given.
	if got, err := s.resolveAppPublicHost("https://Wiki.example.test/", "Bob's App"); err != nil || got != "Wiki.example.test" {
		t.Errorf("an explicit host gave %q, %v", got, err)
	}
}
