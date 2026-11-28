package connectassist

import "testing"

func TestFold(t *testing.T) {
	cases := map[string]string{
		"İK Portalı":         "ik portali",
		"IK":                 "ik",
		"ık":                 "ik",
		"  PRTG   Server 1 ": "prtg server 1",
		"Türk-Telekom/ŞUBE":  "turk telekom sube",
		"!!!":                "",
	}
	for in, want := range cases {
		if got := Fold(in); got != want {
			t.Errorf("Fold(%q) = %q, want %q", in, got, want)
		}
	}
}
