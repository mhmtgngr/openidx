//go:build windows

package tray

import (
	"golang.org/x/sys/windows"

	"github.com/openidx/openidx/agent/internal/agent"
)

// idYes is MessageBox's return value for the Yes button (x/sys/windows has
// the MB_ flags but not the ID return codes).
const idYes = 6

// askConsent puts the attended-support question to the person at the device
// and blocks until they answer. It is the prompt behind consentGate, so it
// runs on the gate's goroutine, never on the agent's poll.
func askConsent(rs *agent.RemoteSupportBlock) bool {
	msg := T.ConsentView
	if rs != nil && rs.Mode == "control" {
		msg = T.ConsentControl
	}
	text, err := windows.UTF16PtrFromString(msg)
	if err != nil {
		return false
	}
	caption, err := windows.UTF16PtrFromString(T.ConsentCaption)
	if err != nil {
		return false
	}
	ret, err := windows.MessageBox(0, text, caption,
		windows.MB_YESNO|windows.MB_ICONQUESTION|windows.MB_DEFBUTTON2|windows.MB_SETFOREGROUND|windows.MB_TOPMOST)
	if err != nil {
		return false
	}
	return ret == idYes
}
