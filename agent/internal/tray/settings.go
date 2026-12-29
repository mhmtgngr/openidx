package tray

import (
	"fmt"

	"github.com/openidx/openidx/agent/internal/ipc"
	"github.com/openidx/openidx/agent/internal/sso"
	"github.com/openidx/openidx/agent/internal/updater"
)

// Version is the running build's version, set by main before Run. The
// About entry and the update check show and compare it.
var Version = "dev"

// ShouldRun is shouldStart for main: whether a tray launched with
// --autostart should run for this user.
func ShouldRun(launchedForAutostart bool) bool {
	return shouldStart(launchedForAutostart, AutostartDisabled())
}

// shouldStart decides whether a tray launched for autostart runs. The MSI's
// Run key starts the tray with --autostart at every sign-in; a person who
// turned "Start when I sign in" off keeps the Run key (it is machine-wide
// and theirs to keep for other users) and the tray simply exits. A tray
// started by hand, from the Start menu, always runs.
func shouldStart(launchedForAutostart, userDisabledAutostart bool) bool {
	return !launchedForAutostart || !userDisabledAutostart
}

// updateMessage is what Check for updates tells the person: the manifest's
// verdict against the running version, or why there is none.
func updateMessage(current string, manifestURL string, m *updater.Manifest, err error) string {
	switch {
	case manifestURL == "":
		return fmt.Sprintf(T.UpdateNotConfigured, current)
	case err != nil:
		return fmt.Sprintf(T.UpdateCheckFailed, err.Error())
	case m == nil:
		return T.UpdateNoManifest
	case updater.Newer(current, m.Version):
		return fmt.Sprintf(T.UpdateAvailable, m.Version, current)
	}
	return fmt.Sprintf(T.UpdateCurrent, current)
}

// aboutText is the About box: build, update channel and the last update
// check's outcome, server and device (B8.11).
func aboutText(version, server, agentID, deviceID, configDir string, st *ipc.Status, signedIn bool) string {
	if server == "" {
		server = T.AboutNotEnrolled
	}
	msg := fmt.Sprintf(T.AboutVersion, version)
	if st != nil {
		ch := st.UpdateChannel
		if ch == "" {
			ch = "stable"
		}
		msg += "\n" + fmt.Sprintf(T.AboutChannel, ch)
		switch {
		case st.UpdatePaused:
			msg += " " + T.AboutPaused
		case st.UpdateState == "failed":
			msg += "\n" + T.AboutUpdateFailed + versionSuffix(st.UpdateVersion)
		case st.UpdateState == "applying":
			msg += "\n" + T.AboutInstalling + versionSuffix(st.UpdateVersion)
		case st.UpdateState == "ok":
			msg += "\n" + T.AboutUpToDate
		}
	}
	msg += "\n\n" + fmt.Sprintf(T.AboutServer, server)
	if agentID != "" {
		msg += "\n" + fmt.Sprintf(T.AboutAgentID, agentID)
	}
	if deviceID != "" {
		msg += "\n" + fmt.Sprintf(T.AboutDeviceID, deviceID)
	}
	if signedIn {
		msg += "\n" + T.AboutSignedIn
	} else {
		msg += "\n" + T.AboutSignedOut
	}
	if st != nil && st.Unclaimed {
		msg += "\n" + T.AboutUnclaimed
	}
	return msg + "\n" + fmt.Sprintf(T.AboutConfig, configDir)
}

func versionSuffix(v string) string {
	if v == "" {
		return ""
	}
	return " (" + v + ")"
}

// claimText words the result of claiming the device after a sign-in.
func claimText(msg string) string {
	switch msg {
	case sso.ClaimedMessage:
		return T.Claimed
	case sso.ClaimOwnedByAnotherMsg:
		return T.ClaimOwnedByAnother
	}
	return msg
}

// claimPrompt is what the tray shows for an unclaimed device, "" when it is
// not one (B8.11).
func claimPrompt(signedIn bool, st *ipc.Status) string {
	if st == nil || !st.Unclaimed || st.Revoked || !st.Enrolled {
		return ""
	}
	if signedIn {
		return T.ClaimNow
	}
	return T.ClaimSignIn
}
