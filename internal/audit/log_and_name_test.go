package audit

import (
	"strings"
	"testing"
	"time"
)

func TestSIEMMessageIsOneLine(t *testing.T) {
	e := siemEvent{ID: "1", Timestamp: time.Unix(0, 0), EventType: "a\nb", Category: "c",
		Action: "login\r\n<134>1 forged", ActorID: "eve\r\nCEF:0|forged\u2028x", Outcome: "success"}
	for name, msg := range map[string]string{"syslog": formatSyslog("h", e), "cef": formatCEF("h", e)} {
		if body := strings.TrimSuffix(msg, "\n"); strings.ContainsAny(body, "\r\n\u2028") {
			t.Errorf("%s spans lines: %q", name, body)
		}
		if !strings.Contains(msg, "eve") {
			t.Errorf("%s lost the actor: %q", name, msg)
		}
	}
}

func TestReportTypeIsAKnownOne(t *testing.T) {
	for typ, want := range map[ReportType]bool{"soc2": true, "custom": true, "": false, `x"; filename=a.html`: false} {
		if typ.known() != want {
			t.Errorf("%q: known = %v", typ, !want)
		}
	}
}
