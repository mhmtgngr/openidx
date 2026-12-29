//go:build windows

// Package tray is the end-user system-tray app (Windows). It runs in the
// interactive user session (NOT the service — session 0 has no desktop) and
// owns the user's SSO session and PAM launch. Device posture/enrollment stay
// with the service; a later phase adds a named-pipe link for live status.
package tray

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/getlantern/systray"
	"go.uber.org/zap"

	"github.com/openidx/openidx/agent/assets"
	"github.com/openidx/openidx/agent/internal/agent"
	"github.com/openidx/openidx/agent/internal/authstore"
	"github.com/openidx/openidx/agent/internal/desktoppam"
	"github.com/openidx/openidx/agent/internal/ipc"
	"github.com/openidx/openidx/agent/internal/sso"
	"github.com/openidx/openidx/agent/internal/transport"
	"github.com/openidx/openidx/agent/internal/updater"
)

const maxConnSlots = 25

type app struct {
	logger    *zap.Logger
	configDir string
	serverURL string // guarded by srvMu: empty until the device is enrolled
	srvMu     sync.RWMutex
	consent   *consentGate

	mBanner   *systray.MenuItem
	mStatus   *systray.MenuItem
	mSignIn   *systray.MenuItem
	mSignOut  *systray.MenuItem
	mConnRoot *systray.MenuItem
	// mConnSignIn stands in the connections submenu while there is no session
	// and no cached list, so the menu never reads as an empty entitlement.
	mConnSignIn *systray.MenuItem
	mHello      *systray.MenuItem
	// mReEnroll opens Add a device when the server refuses this device's
	// credential; hidden otherwise.
	mReEnroll *systray.MenuItem
	// mClaim offers to claim an unowned (fleet-enrolled) device (B8.11).
	mClaim     *systray.MenuItem
	mAutostart *systray.MenuItem
	mHealth    *systray.MenuItem
	mNetwork   *systray.MenuItem
	// mApps opens the end-user app portal in the browser, which signs the person
	// in by itself; it needs no tray session and is always shown.
	mApps *systray.MenuItem
	// mGoTo opens the app portal with the connect assistant ready: the person
	// types where they want to go.
	mGoTo *systray.MenuItem

	// signingIn is set while a sign-in the tray started is in progress, so a
	// second click (or a second connection) does not open a second browser.
	signingIn atomic.Bool

	mu       sync.Mutex
	tokens   *sso.Tokens
	connSlot []*systray.MenuItem
	slotID   []string     // slot index -> entry id
	rsAgent  *agent.Agent // remote-support agent running in this user session

	healthSlot  []*systray.MenuItem
	tunnelSlot  []*systray.MenuItem
	healthIssue []ipc.PostureIssue // slot index -> issue shown there
	lastStatus  *ipc.Status        // the service's latest answer, for the launch gate
	lastLine    string             // the status line last logged
}

// Run starts the tray UI and blocks until the user quits.
func Run(logger *zap.Logger, configDir, serverURL string) error {
	release, ok := acquireTrayMutex()
	if !ok {
		logger.Info("tray: already running in this session; not starting another")
		return nil
	}
	defer release()
	a := &app{logger: logger, configDir: configDir, serverURL: serverURL, consent: newConsentGate(askConsent)}
	systray.Run(a.onReady, func() {})
	return nil
}

// server is the OpenIDX server this tray talks to, or "" while the device is
// not enrolled and no --server was given.
func (a *app) server() string {
	a.srvMu.RLock()
	defer a.srvMu.RUnlock()
	return a.serverURL
}

// resolveServer fills the server in from agent.json once the device is
// enrolled, for a tray that started before that (the Run key starts it at
// sign-in with no --server, and a fresh install is not enrolled yet).
func (a *app) resolveServer() {
	if a.server() != "" {
		return
	}
	cfg, err := agent.LoadConfig(a.configDir)
	if err != nil || cfg == nil || cfg.ServerURL == "" {
		return
	}
	a.srvMu.Lock()
	a.serverURL = strings.TrimRight(cfg.ServerURL, "/")
	a.srvMu.Unlock()
	a.logger.Info("tray: device enrolled; server known", zap.String("server", a.server()))
}

func (a *app) onReady() {
	systray.SetIcon(assets.OpenIDXICO)
	systray.SetTitle(T.AppName)
	systray.SetTooltip(T.AppName)
	go a.promoteIconOnce()

	// Remote-support banner: hidden until a session is live, then shown at the
	// very top so the user always sees "An OpenIDX admin can see and control
	// this device."
	a.mBanner = systray.AddMenuItem("", "")
	a.mBanner.Disable()
	a.mBanner.Hide()
	systray.AddSeparator()

	a.mStatus = systray.AddMenuItem(T.NotSignedIn, "")
	a.mStatus.Disable()
	a.mReEnroll = systray.AddMenuItem(T.ReEnroll, T.ReEnrollTip)
	a.mReEnroll.Hide()
	systray.AddSeparator()
	a.mSignIn = systray.AddMenuItem(T.SignIn, T.SignInTip)
	a.mClaim = systray.AddMenuItem(T.ClaimSignIn, T.ClaimTip)
	a.mClaim.Hide()
	a.mSignOut = systray.AddMenuItem(T.SignOut, T.SignOutTip)
	a.mSignOut.Hide()
	a.mApps = systray.AddMenuItem(T.OpenApps, T.OpenAppsTip)
	a.mGoTo = systray.AddMenuItem(T.GoTo, T.GoToTip)
	a.mHello = systray.AddMenuItem(T.Hello, T.HelloTip)
	systray.AddSeparator()
	a.mConnRoot = systray.AddMenuItem(T.Connections, T.ConnectionsTip)
	a.mConnSignIn = a.mConnRoot.AddSubMenuItem(T.ConnSignIn, T.ConnSignInTip)
	go func() {
		for range a.mConnSignIn.ClickedCh {
			go a.signInThen(nil)
		}
	}()
	for i := 0; i < maxConnSlots; i++ {
		mi := a.mConnRoot.AddSubMenuItem("", "")
		mi.Hide()
		a.connSlot = append(a.connSlot, mi)
		a.slotID = append(a.slotID, "")
		go a.watchSlot(i, mi)
	}
	systray.AddSeparator()
	a.mHealth = systray.AddMenuItem(T.Health, T.HealthTip)
	for i := 0; i < maxHealthSlots; i++ {
		mi := a.mHealth.AddSubMenuItem("", "")
		mi.Hide()
		a.healthSlot = append(a.healthSlot, mi)
		a.healthIssue = append(a.healthIssue, ipc.PostureIssue{})
		go a.watchHealthSlot(i, mi)
	}
	a.mHealth.Hide()
	// Network: the bundled tunneler's state and the services it intercepts.
	// The lines are information, not actions, so they are disabled.
	a.mNetwork = systray.AddMenuItem(T.Network, T.NetworkTip)
	for i := 0; i < maxTunnelSlots; i++ {
		mi := a.mNetwork.AddSubMenuItem("", "")
		mi.Disable()
		mi.Hide()
		a.tunnelSlot = append(a.tunnelSlot, mi)
	}
	a.mNetwork.Hide()
	mDiagnose := systray.AddMenuItem(T.Diagnose, T.DiagnoseTip)
	go a.watchDiagnose(mDiagnose)
	mSettings := systray.AddMenuItem(T.Settings, "")
	a.mAutostart = mSettings.AddSubMenuItemCheckbox(T.Autostart, T.AutostartTip, !AutostartDisabled())
	mUpdates := mSettings.AddSubMenuItem(T.Updates, T.UpdatesTip)
	mAbout := mSettings.AddSubMenuItem(T.About, T.AboutTip)
	go a.watchSettings(mUpdates, mAbout)
	systray.AddSeparator()
	mQuit := systray.AddMenuItem(T.Quit, T.QuitTip)

	// Restore a saved session, if any, and renew it at once if it is about to
	// expire: the tray may have been closed for days.
	if t, _ := authstore.Load(a.configDir); t != nil {
		a.setSignedIn(t)
		go a.keepFresh()
	}
	a.syncConnPrompt()
	a.updateStatus()

	go a.loop(mQuit)
	go a.statusTicker()
	go a.runRemoteSupportAgent()
}

// runRemoteSupportAgent runs a lightweight agent loop IN THE USER SESSION whose
// only job is to service remote-support sessions (screen capture + input),
// which must happen where there is an interactive desktop. The Windows service
// (session 0) handles posture/enrollment but has DisableRemoteSupport set, so
// this is the single place screen-share runs. The loop is RemoteSupportOnly:
// it polls the config for a session and runs no posture check, because the
// service already reports posture with administrator rights and a second,
// unelevated report from here contradicted it. The tray auto-starts at login,
// so remote support "just works" without the user launching anything by hand.
func (a *app) runRemoteSupportAgent() {
	// Never let a transient failure permanently stop remote-support handling —
	// that would leave the operator with the "start a new session but it won't
	// stream until I restart the client" symptom. Recover from panics and
	// restart the agent loop with a short backoff if Run ever returns.
	for {
		delay := 3 * time.Second
		func() {
			defer func() {
				if r := recover(); r != nil {
					a.logger.Error("tray remote-support agent panicked", zap.Any("recover", r))
				}
			}()
			ag, err := agent.NewAgent(a.logger, a.configDir)
			if err != nil {
				if agent.IsNotEnrolled(err) {
					// Expected on a fresh install; look again in a while.
					delay = 30 * time.Second
					return
				}
				a.logger.Warn("tray: could not start remote-support agent", zap.Error(err))
				return
			}
			ag.RemoteSupportOnly = true
			// An attended session is allowed by the person at the device, in
			// a prompt only this process (the one with a desktop) can show.
			ag.ConsentDecider = a.consent.decide
			a.mu.Lock()
			a.rsAgent = ag
			a.mu.Unlock()
			if err := ag.Run(context.Background()); err != nil && err != context.Canceled {
				a.logger.Warn("tray remote-support agent stopped; will restart", zap.Error(err))
			}
		}()
		time.Sleep(delay)
	}
}

// updateStatus composes the status line from the sign-in state and the
// device-service status (best-effort, over the named pipe).
func (a *app) updateStatus() {
	a.resolveServer()
	a.mu.Lock()
	signedIn := a.tokens != nil
	a.mu.Unlock()

	st, err := ipc.Query()
	if err != nil {
		st = nil
	}
	if st != nil {
		if st.Revoked {
			// The server refuses this device: nothing it asks for will be
			// granted, so offer no connections. The user's session is bound
			// to the device and ends with it; the session refresh finds that
			// out on its own.
			a.hideConnections()
		}
		a.updateBanner(a.remoteSupportState(st))
	}
	a.updateHealth(st)
	a.updateNetwork(st)
	if p := claimPrompt(signedIn, st); p != "" {
		a.mClaim.SetTitle(p)
		a.mClaim.Show()
	} else {
		a.mClaim.Hide()
	}
	serverKnown := a.server() != ""
	line := composeStatus(signedIn, serverKnown, st)
	a.mStatus.SetTitle(line)
	a.mu.Lock()
	changed := line != a.lastLine
	a.lastLine = line
	a.mu.Unlock()
	if changed {
		LogStatus(a.logger, shownState(serverKnown, st), line)
	}
}

// updateNetwork shows the tunnel's state and its services under Network.
func (a *app) updateNetwork(st *ipc.Status) {
	title := tunnelTitle(st, T)
	if title == "" {
		a.mNetwork.Hide()
		return
	}
	a.mNetwork.SetTitle(title)
	a.mNetwork.Show()
	lines := tunnelLines(st, T)
	for i, mi := range a.tunnelSlot {
		if i < len(lines) {
			mi.SetTitle(lines[i])
			mi.Show()
		} else {
			mi.Hide()
		}
	}
}

// updateHealth shows the failing checks under Device health and tells the
// person once when the device enters a state that refuses launches.
func (a *app) updateHealth(st *ipc.Status) {
	a.mu.Lock()
	prev := a.lastStatus
	a.lastStatus = st
	a.mu.Unlock()
	if st == nil {
		return
	}
	if st.ComplianceStatus == "" && len(st.Issues) == 0 {
		a.mHealth.Hide()
	} else {
		a.mHealth.Show()
		title := T.HealthOK
		if n := postureNote(st); n != "" {
			title = T.HealthPrefix + n
		}
		a.mHealth.SetTitle(title)
	}
	a.mu.Lock()
	for i, mi := range a.healthSlot {
		if i < len(st.Issues) {
			a.healthIssue[i] = st.Issues[i]
			mi.SetTitle(issueTitle(st.Issues[i]))
			mi.Show()
		} else {
			a.healthIssue[i] = ipc.PostureIssue{}
			mi.Hide()
		}
	}
	a.mu.Unlock()
	if becameBlocked(prev, st) {
		go a.tell(launchRefusal(st))
	}
	if needsReEnrollment(st) {
		a.mReEnroll.Show()
	} else {
		a.mReEnroll.Hide()
	}
	if becameAuthInvalid(prev, st) {
		go a.tell(T.ReEnrollMessage)
	}
}

// watchHealthSlot explains an issue when it is clicked.
func (a *app) watchHealthSlot(i int, mi *systray.MenuItem) {
	for range mi.ClickedCh {
		a.mu.Lock()
		issue := a.healthIssue[i]
		a.mu.Unlock()
		if issue.Check != "" {
			go a.tell(issueDetail(issue))
		}
	}
}

// remoteSupportState is whether an admin can see or control this device now.
// The service's status carries its own agent's state, which is always off:
// the service has remote support disabled. The session that streams runs in
// this process, so its state is the one that matters; the service's is kept
// as a second source in case that ever changes.
func (a *app) remoteSupportState(st *ipc.Status) (active, controlled bool) {
	active, controlled = st.RemoteSupportActive, st.RemoteSupportControlled
	a.mu.Lock()
	rs := a.rsAgent
	a.mu.Unlock()
	if rs != nil {
		ra, rc := rs.RemoteSupportState()
		active, controlled = active || ra, controlled || rc
	}
	return active, controlled
}

// hideConnections empties the My Connections menu, so a click can launch
// nothing, without touching the sign-in state.
func (a *app) hideConnections() {
	a.mu.Lock()
	for i := range a.slotID {
		a.slotID[i] = ""
	}
	a.mu.Unlock()
	for _, mi := range a.connSlot {
		mi.Hide()
	}
}

// updateBanner raises or clears the remote-support notice at the top of the
// tray menu and reflects it in the tooltip, so the person at the device always
// knows when an admin can see/control it.
func (a *app) updateBanner(active, controlled bool) {
	if a.mBanner == nil {
		return
	}
	if !active {
		a.mBanner.Hide()
		systray.SetTooltip(T.AppName)
		return
	}
	msg := T.AdminSees
	if controlled {
		msg = T.AdminControls
	}
	a.mBanner.SetTitle(msg)
	a.mBanner.Show()
	systray.SetTooltip(msg)
}

// watchSettings serves the Settings submenu.
func (a *app) watchSettings(mUpdates, mAbout *systray.MenuItem) {
	for {
		select {
		case <-a.mAutostart.ClickedCh:
			enable := !a.mAutostart.Checked()
			if err := setAutostart(enable); err != nil {
				a.logger.Warn("tray: could not store the autostart preference", zap.Error(err))
				a.tell(T.PrefNotSaved + err.Error())
				continue
			}
			if enable {
				a.mAutostart.Check()
			} else {
				a.mAutostart.Uncheck()
			}
		case <-mUpdates.ClickedCh:
			go a.checkForUpdates()
		case <-mAbout.ClickedCh:
			go a.about()
		}
	}
}

// checkForUpdates asks the update server once and reports the verdict. It
// only reads; the service installs updates, as SYSTEM, on its own schedule.
func (a *app) checkForUpdates() {
	cfg, err := agent.LoadConfig(a.configDir)
	if err != nil || cfg == nil || cfg.UpdateManifestURL == "" {
		a.tell(updateMessage(Version, "", nil, nil))
		return
	}
	trust, err := updater.TrustForConfig(cfg.UpdateTrustedCertPEM)
	if err != nil {
		a.tell(updateMessage(Version, cfg.UpdateManifestURL, nil, err))
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	m, err := updater.Fetch(ctx, cfg.UpdateManifestURL, trust)
	a.tell(updateMessage(Version, cfg.UpdateManifestURL, m, err))
}

// about shows what this installation is.
func (a *app) about() {
	var agentID, deviceID string
	if cfg, err := agent.LoadConfig(a.configDir); err == nil && cfg != nil {
		agentID, deviceID = cfg.AgentID, cfg.DeviceID
	}
	st, _ := ipc.Query()
	a.tell(aboutText(Version, a.server(), agentID, deviceID, a.configDir, st, a.signedIn()))
}

func (a *app) statusTicker() {
	t := time.NewTicker(20 * time.Second)
	defer t.Stop()
	for range t.C {
		a.updateStatus()
		a.keepFresh()
	}
}

// keepFresh renews the session's access token before it expires, and signs
// the user out when the server says the session is over. It runs on every
// status tick and once at start-up, so a click on a connection always has a
// live token behind it.
func (a *app) keepFresh() {
	a.mu.Lock()
	t := a.tokens
	a.mu.Unlock()
	if t == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	fresh, outcome, err := refreshIfDue(ctx, a.server(), t, time.Now(), sso.RefreshWithClient)
	switch outcome {
	case sessionRefreshed:
		if serr := authstore.Save(a.configDir, fresh); serr != nil {
			a.logger.Warn("tray: could not store the refreshed session", zap.Error(serr))
		}
		a.mu.Lock()
		a.tokens = fresh
		a.mu.Unlock()
		a.logger.Info("tray: session refreshed")
	case sessionExpired:
		a.logger.Warn("tray: the session is over; signing out", zap.Error(err))
		a.sessionExpired()
	default:
		if err != nil {
			a.logger.Warn("tray: token refresh failed; will retry", zap.Error(err))
		}
	}
}

// sessionExpired drops a session the server will no longer honour. There is
// nothing to revoke: the refresh token was already refused, or there was
// none.
//
// It is quiet on purpose. The session is the person's, and only My
// Connections, claiming the device and a fresh second factor need it: the
// device's network works without it, so an expired session is not a fault and
// the tray must not read like one (it used to empty the menu and say "Session
// expired", which people read as "I lost access"). The cached connection names
// stay in the menu; a click signs in and then connects.
func (a *app) sessionExpired() {
	_ = authstore.Clear(a.configDir)
	a.mu.Lock()
	a.tokens = nil
	a.mu.Unlock()
	a.mSignIn.Show()
	a.mSignOut.Hide()
	a.syncConnPrompt()
	a.updateStatus()
}

// syncConnPrompt shows the "sign in to see My Connections" line while there is
// no session and nothing cached to list, and hides it otherwise.
func (a *app) syncConnPrompt() {
	if a.mConnSignIn == nil {
		return
	}
	a.mu.Lock()
	hide := a.tokens != nil
	for _, id := range a.slotID {
		if id != "" {
			hide = true
			break
		}
	}
	a.mu.Unlock()
	if hide {
		a.mConnSignIn.Hide()
	} else {
		a.mConnSignIn.Show()
	}
}

// signInThen signs the person in, once at a time, and runs next when that
// produced a session. It is the whole of "ask for a session when something
// needs one": the click that needs it calls this, and the action it was after
// goes on by itself, instead of an error box and a second click.
func (a *app) signInThen(next func()) {
	if !a.signingIn.CompareAndSwap(false, true) {
		return
	}
	defer a.signingIn.Store(false)
	a.signIn()
	if next != nil && a.signedIn() {
		next()
	}
}

func (a *app) loop(mQuit *systray.MenuItem) {
	for {
		select {
		case <-a.mSignIn.ClickedCh:
			go a.signInThen(nil)
		case <-a.mSignOut.ClickedCh:
			a.signOut()
		case <-a.mApps.ClickedCh:
			go a.openURL(myAppsURL(a.server()), "app portal")
		case <-a.mGoTo.ClickedCh:
			go a.openURL(connectAssistURL(a.server()), "connect assistant")
		case <-a.mHello.ClickedCh:
			go a.setUpHello()
		case <-a.mReEnroll.ClickedCh:
			go a.reEnroll()
		case <-a.mClaim.ClickedCh:
			go a.claimNow()
		case <-mQuit.ClickedCh:
			systray.Quit()
			return
		}
	}
}

// offerWayThrough answers a refused connect with the step the person can
// take: a fresh sign-in for a stale second factor, an access request for an
// unapproved entry, or the server's reason when there is nothing to offer.
func (a *app) offerWayThrough(entryID string, err error) {
	switch refusalActionFor(err) {
	case actionSignIn:
		// The server no longer knows the person: ask for the session now, and
		// connect again once it exists.
		a.sessionExpired()
		a.signInThen(func() { a.connect(entryID, true) })
	case actionSignInFresh:
		if !a.ask(T.FreshMFAAsk) {
			return
		}
		a.signOut()
		a.signInWith(sso.LoginOptions{Fresh: true})
		if a.signedIn() {
			a.tell(T.SignedInAgain)
		}
	case actionJustify:
		a.openJustifyLink(entryID)
	case actionRequestAccess:
		if !a.ask(T.AccessAsk) {
			return
		}
		a.requestAccess(entryID)
	default:
		if wantsDiagnosis(err) && a.explain(entryID) {
			return
		}
		a.tell(T.Connect.Message(err))
	}
}

// explain asks the server why entryID does not open from this device and
// shows its ladder in the tray's words. On a failed security check it offers
// to wait for the device's next report (about every half minute) and says
// how that came out. It returns false when there was no answer to show, so
// the caller says what it said before.
func (a *app) explain(entryID string) bool {
	a.mu.Lock()
	t := a.tokens
	a.mu.Unlock()
	agentID := a.enrolledAgentID()
	if t == nil || agentID == "" {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	d, err := desktoppam.DiagnoseTarget(ctx, a.server(), t.AccessToken, entryID, agentID)
	cancel()
	if err != nil {
		a.logger.Warn("tray: could not ask why a connection did not open", zap.String("entry", entryID), zap.Error(err))
		return false
	}
	causes, stages := wordsFor(T)
	text := diagnosisText(T, causes, stages, d)
	if !offersRecheck(d) {
		a.tell(text)
		return true
	}
	if !a.ask(text + "\n\n" + T.RecheckAsk) {
		return true
	}
	poll := func(ctx context.Context) (*desktoppam.Diagnosis, error) {
		return desktoppam.DiagnoseDevice(ctx, a.server(), t.AccessToken, agentID)
	}
	next, err := waitForReport(context.Background(), d.ReportedAt, recheckEvery, recheckLimit, poll)
	switch {
	case errors.Is(err, errReportTimeout):
		a.tell(T.RecheckNoReport)
	case err != nil:
		a.tell(T.Connect.Message(err))
	case next.Healthy:
		a.tell(T.RecheckFixed)
	default:
		a.tell(diagnosisText(T, causes, stages, next))
	}
	return true
}

// requestAccess files an access request for entryID from this device.
func (a *app) requestAccess(entryID string) {
	a.mu.Lock()
	t := a.tokens
	a.mu.Unlock()
	if t == nil {
		return
	}
	host, _ := os.Hostname()
	reason := fmt.Sprintf(T.RequestReason, host)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := desktoppam.RequestAccess(ctx, a.server(), t.AccessToken, entryID, reason); err != nil {
		a.logger.Warn("tray: access request failed", zap.String("entry", entryID), zap.Error(err))
		a.tell(T.AccessSendFail + T.Connect.Message(err))
		return
	}
	a.tell(T.AccessSent)
}

// signedIn reports whether the tray holds a session.
func (a *app) signedIn() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.tokens != nil
}

// setUpHello opens the console's Security Keys page, where the person
// registers Windows Hello or a security key as a passkey. The ceremony is
// the browser's and Windows': the private key never leaves the device, and
// the tray holds nothing from it. The browser signs the person in first if
// it has no session of its own.
func (a *app) setUpHello() {
	url := securityKeysURL(a.server())
	if url == "" {
		a.tell(T.NotEnrolled)
		return
	}
	if err := sso.OpenURL(url); err != nil {
		a.logger.Warn("tray: could not open the Security Keys page", zap.Error(err))
		a.tell(T.BrowserFailed + url)
	}
}

func (a *app) signIn() { a.signInWith(sso.LoginOptions{}) }

// reEnroll opens the console's Add a device page. The browser signs the
// person in (with MFA) if it has no session; "Open in app" there hands a
// fresh code to this agent, whose enrolment replaces the refused credential
// and makes the device that person's. The service picks the new credential
// up on its next sync, without a restart.
func (a *app) reEnroll() {
	url := addDeviceURL(a.server())
	if url == "" {
		a.tell(T.NotEnrolled)
		return
	}
	if err := sso.OpenURL(url); err != nil {
		a.logger.Warn("tray: could not open the Add a device page", zap.Error(err))
		a.tell(T.BrowserFailed + url)
	}
}

func (a *app) signInWith(opts sso.LoginOptions) {
	if a.server() == "" {
		a.tell(T.NotEnrolled)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	t, err := sso.LoginWithDeviceOptions(ctx, a.server(), a.enrolledAgentID(), opts)
	if err != nil {
		a.logger.Warn("tray: sign-in failed", zap.Error(err))
		a.mStatus.SetTitle(T.SignInFailed)
		return
	}
	_ = authstore.Save(a.configDir, t)
	a.setSignedIn(t)
	a.claimAfterSignIn(t)
}

// claimAfterSignIn makes a fleet-enrolled (ownerless) device the signed-in
// person's (claim_mode login). A failure leaves the sign-in standing.
func (a *app) claimAfterSignIn(t *sso.Tokens) {
	cfg, err := agent.LoadConfig(a.configDir)
	if err != nil || cfg == nil || cfg.AgentID == "" || cfg.AuthToken == "" {
		return
	}
	client := transport.NewClient(a.server(), cfg.AuthToken, cfg.AgentID)
	client.SetSigner(agent.RequestSigner(a.configDir, cfg.AgentID))
	msg, err := sso.ClaimAfterSignIn(client, t)
	if err != nil {
		a.logger.Warn("tray: claiming the device after sign-in failed", zap.Error(err))
	}
	if msg != "" {
		a.tell(claimText(msg))
	}
}

// enrolledAgentID is the agent id this machine is enrolled as, or "" when it is
// not enrolled. Naming it at sign-in lets an admin revoking the device revoke
// the user's session with it.
func (a *app) enrolledAgentID() string {
	cfg, err := agent.LoadConfig(a.configDir)
	if err != nil || cfg == nil {
		return ""
	}
	return cfg.AgentID
}

func (a *app) signOut() {
	// End the session on the server before dropping the local copy: otherwise
	// "Sign out" only hides a refresh token that stays valid for weeks.
	a.mu.Lock()
	tok := a.tokens
	a.mu.Unlock()
	if tok != nil && tok.RefreshToken != "" && a.server() != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		if err := sso.Revoke(ctx, a.server(), sso.DesktopClientID, tok.RefreshToken); err != nil {
			a.logger.Warn("tray: sign-out revocation failed; the refresh token stays valid until it expires",
				zap.Error(err))
		}
		cancel()
	}

	_ = authstore.Clear(a.configDir)
	a.mu.Lock()
	a.tokens = nil
	a.mu.Unlock()
	a.mSignIn.Show()
	a.mSignOut.Hide()
	a.updateStatus()
	a.mu.Lock()
	for i, mi := range a.connSlot {
		mi.Hide()
		a.slotID[i] = ""
	}
	a.mu.Unlock()
	a.syncConnPrompt()
}

func (a *app) setSignedIn(t *sso.Tokens) {
	a.mu.Lock()
	a.tokens = t
	a.mu.Unlock()
	a.mSignIn.Hide()
	a.mSignOut.Show()
	a.syncConnPrompt()
	a.updateStatus()
	go a.refreshConnections()
}

func (a *app) refreshConnections() {
	a.mu.Lock()
	t := a.tokens
	a.mu.Unlock()
	if t == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	entries, err := desktoppam.ListEntries(ctx, a.server(), t.AccessToken)
	if err != nil {
		a.logger.Warn("tray: list connections failed", zap.Error(err))
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for i, mi := range a.connSlot {
		if i < len(entries) {
			mi.SetTitle(entries[i].Name)
			a.slotID[i] = entries[i].ID
			mi.Show()
		} else {
			mi.Hide()
			a.slotID[i] = ""
		}
	}
}

func (a *app) watchSlot(i int, mi *systray.MenuItem) {
	for range mi.ClickedCh {
		a.mu.Lock()
		id := a.slotID[i]
		t := a.tokens
		a.mu.Unlock()
		if id == "" {
			continue
		}
		if t == nil {
			// No session: that is when it is needed. Sign in, then open it.
			go a.signInThen(func() { a.connect(id, true) })
			continue
		}
		go a.connect(id, false)
	}
}

// connect opens one connection with the session's token. afterSignIn is set
// when this runs right after a sign-in the click itself asked for, so a second
// "you are not signed in" is told rather than looped on.
func (a *app) connect(id string, afterSignIn bool) {
	a.mu.Lock()
	t := a.tokens
	st := a.lastStatus
	a.mu.Unlock()
	if t == nil {
		return
	}
	if reason := launchRefusal(st); reason != "" {
		a.tell(reason)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, err := desktoppam.Connect(ctx, a.server(), t.AccessToken, id); err != nil {
		a.logger.Warn("tray: connect failed", zap.String("entry", id), zap.Error(err))
		if afterSignIn && refusalActionFor(err) == actionSignIn {
			a.tell(T.Connect.Message(err))
			return
		}
		// The log is for the operator; the person who clicked needs to know
		// why nothing opened and, where there is one, the way through.
		a.offerWayThrough(id, err)
	}
}

// claimNow claims an unowned device for the signed-in person, signing in
// first when there is no session (B8.11).
func (a *app) claimNow() {
	if !a.signedIn() {
		a.signIn() // ends with claimAfterSignIn
		return
	}
	a.mu.Lock()
	t := a.tokens
	a.mu.Unlock()
	a.claimAfterSignIn(t)
	a.updateStatus()
}

// openURL opens url in the browser, telling the person what to do when the
// device has no server yet or no browser opens.
func (a *app) openURL(url, what string) {
	if url == "" {
		a.tell(T.NotEnrolled)
		return
	}
	if err := sso.OpenURL(url); err != nil {
		a.logger.Warn("tray: could not open the "+what, zap.Error(err))
		a.tell(T.BrowserFailed + url)
	}
}
