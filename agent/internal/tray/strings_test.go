package tray

import (
	"os"
	"reflect"
	"regexp"
	"slices"
	"testing"

	"github.com/openidx/openidx/agent/internal/desktoppam"
	"github.com/openidx/openidx/agent/internal/ipc"
	"github.com/openidx/openidx/agent/internal/sso"
)

func TestStringsFor(t *testing.T) {
	cases := map[uint16]string{
		0x041f: "tr", // tr-TR
		0x001f: "tr", // neutral Turkish
		0x0409: "en", // en-US
		0x0407: "en", // de-DE
		0:      "en",
	}
	for id, want := range cases {
		if got := stringsFor(id).Lang; got != want {
			t.Errorf("stringsFor(%#04x) = %s, want %s", id, got, want)
		}
	}
	if T.Lang != "en" && uiLanguage() == 0 {
		t.Errorf("default table = %s, want en", T.Lang)
	}
}

// Tests read the English table whatever the locale they run under.
func TestMain(m *testing.M) {
	T = &enStrings
	os.Exit(m.Run())
}

// flatten lists a table's entries by key: every string field, and the entries
// of its maps and nested tables.
func flatten(prefix string, v reflect.Value, out map[string]string) {
	switch v.Kind() {
	case reflect.String:
		out[prefix] = v.String()
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			flatten(prefix+"."+v.Type().Field(i).Name, v.Field(i), out)
		}
	case reflect.Map:
		for _, k := range v.MapKeys() {
			e := v.MapIndex(k)
			flatten(prefix+"["+k.String()+"]", e, out)
		}
	default:
		out[prefix] = "" // an entry this test cannot read fails as empty
	}
}

var placeholder = regexp.MustCompile(`%[-+# 0-9.]*[a-zA-Z%]`)

// Both languages have the same keys, none empty, each with the same
// placeholders in the same order: fmt fills them by position.
func TestStringTablesMatch(t *testing.T) {
	tables := map[string][2]map[string]string{}
	add := func(name string, en, tr any) {
		a, b := map[string]string{}, map[string]string{}
		flatten(name, reflect.ValueOf(en), a)
		flatten(name, reflect.ValueOf(tr), b)
		tables[name] = [2]map[string]string{a, b}
	}
	add("strs", enStrings, trStrings)
	add("causes", causeWordsEN, causeWordsTR)
	add("stages", stageWordsEN, stageWordsTR)
	for _, pair := range tables {
		en, tr := pair[0], pair[1]
		for key := range tr {
			if _, ok := en[key]; !ok {
				t.Errorf("en has no %s", key)
			}
		}
		for key, text := range en {
			other, ok := tr[key]
			if !ok {
				t.Errorf("tr has no %s", key)
				continue
			}
			if text == "" || other == "" {
				t.Errorf("%s is empty", key)
			}
			if a, b := placeholder.FindAllString(text, -1), placeholder.FindAllString(other, -1); !slices.Equal(a, b) {
				t.Errorf("%s: placeholders %v in en, %v in tr", key, a, b)
			}
		}
	}
	if trStrings.SignIn == enStrings.SignIn || trStrings.Network == enStrings.Network {
		t.Error("tr table is not translated")
	}
}

// The dialogs that used to be English whatever the language now follow T.
func TestDialogsFollowTheLanguage(t *testing.T) {
	old := T
	defer func() { T = old }()
	texts := func() []string {
		return []string{
			launchRefusal(&ipc.Status{EnforcementPolicy: "block"}),
			launchRefusal(&ipc.Status{ComplianceStatus: "non_compliant"}),
			issueTitle(ipc.PostureIssue{Check: "firewall", Severity: "critical", Status: "fail"}),
			issueDetail(ipc.PostureIssue{Check: "firewall", Status: "fail", Remediation: "x"}),
			postureNote(&ipc.Status{ComplianceStatus: "non_compliant"}),
			validJustification("short"),
			updateMessage("1.0.0", "", nil, nil),
			aboutText("1.0.0", "", "a", "d", "/x", &ipc.Status{Unclaimed: true}, false),
			claimText(sso.ClaimedMessage),
			T.Connect.Message(desktoppam.ErrNotSignedIn),
		}
	}
	T = &enStrings
	en := texts()
	T = &trStrings
	for i, tr := range texts() {
		if tr == "" || tr == en[i] {
			t.Errorf("text %d is not Turkish: %q", i, tr)
		}
	}
}

func TestMyAppsURL(t *testing.T) {
	if got := myAppsURL(" https://idx.example/ "); got != "https://idx.example/my-network" {
		t.Errorf("myAppsURL = %q", got)
	}
	if myAppsURL("") != "" {
		t.Error("no server should give no URL")
	}
}

func TestConnectAssistURL(t *testing.T) {
	if got := connectAssistURL(" https://idx.example/ "); got != "https://idx.example/my-network?assist=1" {
		t.Errorf("connectAssistURL = %q", got)
	}
	if connectAssistURL("") != "" {
		t.Error("no server should give no URL")
	}
	if enStrings.GoTo == "" || trStrings.GoTo == "" || enStrings.GoTo == trStrings.GoTo || trStrings.GoToTip == "" {
		t.Error("the connect assistant item is not in both tables")
	}
}
