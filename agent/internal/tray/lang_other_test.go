//go:build !windows

package tray

import "testing"

// Off Windows the language follows the locale, with English as the fallback.
func TestUILanguageFollowsTheLocale(t *testing.T) {
	for locale, want := range map[string]string{"tr_TR.UTF-8": "tr", "en_US.UTF-8": "en", "de_DE.UTF-8": "en", "": "en"} {
		t.Setenv("LC_ALL", "")
		t.Setenv("LC_MESSAGES", "")
		t.Setenv("LANG", locale)
		if got := stringsFor(uiLanguage()).Lang; got != want {
			t.Errorf("LANG=%q: %s, want %s", locale, got, want)
		}
	}
}
