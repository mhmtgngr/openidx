//go:build !windows

package tray

import "github.com/openidx/openidx/agent/internal/doctor"

// uiLanguage follows the locale off Windows (see doctor.DetectLang): the
// Turkish language id for a Turkish one, 0, which selects English, otherwise.
func uiLanguage() uint16 {
	if doctor.DetectLang() == doctor.LangTR {
		return langTurkish
	}
	return 0
}
