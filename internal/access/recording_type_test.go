package access

import "testing"

func TestARecordingStartsAsAVideo(t *testing.T) {
	for head, want := range map[string]bool{
		"\x1a\x45\xdf\xa3\x9fB\x86\x81": true, // Chrome, Firefox
		"\x00\x00\x00\x1cftyp":          true, // Safari
		"<script>":                      false,
		"MZ\x90\x00\x03\x00\x00\x00":    false,
		"\x1a\x45":                      false,
		"":                              false,
	} {
		if got := startsVideo([]byte(head)); got != want {
			t.Errorf("startsVideo(%q) = %v, want %v", head, got, want)
		}
	}
}
