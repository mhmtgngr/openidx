//go:build windows

// Package winservice hosts the OpenIDX agent as a Windows Service so the
// device-trust posture loop runs always-on under LocalSystem in session 0.
package winservice

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"os"
	"sync"
	"time"

	"go.uber.org/zap"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/openidx/openidx/agent/internal/agent"
	"github.com/openidx/openidx/agent/internal/enrollment"
	"github.com/openidx/openidx/agent/internal/ipc"
	"github.com/openidx/openidx/agent/internal/overlaypipe"
	"github.com/openidx/openidx/agent/internal/tunnel"
	"github.com/openidx/openidx/agent/internal/updater"
)

// statusProvider builds a read-only status snapshot for the tray from the
// persisted agent config and the running agent's latest posture cycle.
func (h *handler) statusProvider() ipc.Status {
	cfg, err := agent.LoadConfig(h.configDir)
	if err != nil || cfg == nil {
		return ipc.Status{Enrolled: false}
	}
	zitiUp := false
	if cfg.ZitiIdentityFile != "" {
		if _, statErr := os.Stat(cfg.ZitiIdentityFile); statErr == nil {
			zitiUp = true
		}
	}
	var rsActive, rsControlled, revoked, authInvalid bool
	var posture *agent.PostureSummary
	var tun *tunnel.Status
	var tunDetail string
	var unclaimed, namesByAgent, trusted bool
	var enrollmentStatus string
	var target *updater.Target
	var lastUpdate *updater.Result
	h.mu.Lock()
	if h.agent != nil {
		unclaimed = h.agent.Unclaimed()
		enrollmentStatus, trusted = h.agent.EnrollmentState()
		target = h.agent.UpdateTarget()
		lastUpdate = h.agent.LastUpdateResult()
		rsActive, rsControlled = h.agent.RemoteSupportState()
		revoked = h.agent.Revoked()
		authInvalid = h.agent.AuthInvalid()
		posture = h.agent.LastPosture()
		tun = h.agent.TunnelStatus()
		tunDetail = h.agent.TunnelDetail()
		namesByAgent = h.agent.NamesByAgent()
	}
	h.mu.Unlock()
	st := ipc.Status{
		Enrolled:                cfg.AgentID != "",
		AgentID:                 cfg.AgentID,
		DeviceID:                cfg.DeviceID,
		ServerURL:               cfg.ServerURL,
		ZitiEnrolled:            zitiUp,
		Revoked:                 revoked,
		AuthInvalid:             authInvalid,
		RemoteSupportActive:     rsActive,
		RemoteSupportControlled: rsControlled,
		Tunnel:                  tun,
		TunnelDetail:            tunDetail,
		NamesByAgent:            namesByAgent,
	}
	st.Unclaimed = unclaimed
	st.EnrollmentStatus, st.DeviceTrusted = enrollmentStatus, trusted
	if target != nil {
		st.UpdateChannel, st.UpdatePaused = target.Channel, target.Paused
	}
	if lastUpdate != nil {
		st.UpdateState, st.UpdateVersion = lastUpdate.State, lastUpdate.Version
	}
	fillPosture(&st, posture)
	return st
}

// ServiceName is the Windows Service key/name.
const ServiceName = "OpenIDXAgent"

// enrolmentRecheck is how often an unenrolled service looks for agent.json.
const enrolmentRecheck = 30 * time.Second

// DisplayName is shown in services.msc.
const DisplayName = "OpenIDX Agent"

// handler adapts the agent run-loop to the Windows Service control protocol.
type handler struct {
	logger    *zap.Logger
	configDir string
	version   string
	// afterRunning runs once the service has reported Running (log level).
	afterRunning func()

	mu    sync.Mutex
	agent *agent.Agent // the running agent, for live status (remote-support banner)

	// updateNow asks updateLoop for an immediate check (fleet command
	// update_now).
	updateNow chan struct{}
}

// Execute implements svc.Handler.
func (h *handler) Execute(_ []string, r <-chan svc.ChangeRequest, s chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown
	s <- svc.Status{State: svc.StartPending}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h.updateNow = make(chan struct{}, 1)

	// Report Running before ANY startup work: everything below may touch
	// agent.json (DPAPI unseal), the network or files an upgrade still has
	// open, and the SCM fails a start that does not report in time (MSI 1920).
	startupSequence(func() { s <- svc.Status{State: svc.Running, Accepts: accepted} },
		func() {
			if h.afterRunning != nil {
				h.afterRunning()
			}
		})

	// An MSI install whose enrol action failed (no network yet, server
	// down) left a sealed fleet token: finish the enrolment from here with
	// backoff, while WaitEnrolled below picks the result up.
	go func() {
		if err := enrollment.RetryEnroll(ctx, h.logger, h.configDir, enrollment.RealClock, nil); err != nil && ctx.Err() == nil {
			h.logger.Warn("service: enrolment retry stopped", zap.Error(err))
		}
	}()

	go func() {
		// A device enrolled after the service started (every MSI install: the
		// service starts before the enrol action runs; every link or code
		// enrolment) must not need a reboot to get its posture loop.
		a, err := agent.WaitEnrolled(ctx, h.logger, h.configDir, enrolmentRecheck)
		if err != nil {
			if ctx.Err() == nil {
				h.logger.Error("service: creating agent", zap.Error(err))
			}
			cancel()
			return
		}
		if err := enrollment.ProtectOverlayKey(h.configDir); err != nil {
			h.logger.Error("service: the overlay key may be readable by other accounts", zap.Error(err))
		}
		// The service runs in session 0 (no interactive desktop), so screen
		// capture would be black and injected input would go nowhere. Remote
		// support runs in the TRAY (user session) instead; the service only does
		// posture/enrollment/self-update.
		a.DisableRemoteSupport = true
		a.Version = h.version
		a.RunCommands = true
		a.CommandHooks = h.commandHooks()
		a.LoggedOnUser = consoleLogonUser
		a.RegisterBuiltinChecks()
		a.LoadPlugins()
		h.mu.Lock()
		h.agent = a
		h.mu.Unlock()
		if err := a.Run(ctx); err != nil && err != context.Canceled {
			h.logger.Error("service: agent run failed", zap.Error(err))
		}
		cancel()
	}()

	// Expose read-only status to the user-session tray over a named pipe.
	go func() {
		if err := ipc.Serve(ctx, h.statusProvider); err != nil {
			h.logger.Warn("service: ipc server stopped", zap.Error(err))
		}
	}()
	// Overlay connections and signatures for the tray and the desktop app,
	// which cannot read the device's overlay key or use its device key.
	go func() {
		if err := overlaypipe.Serve(ctx, h.dialOverlay, h.signForSession); err != nil {
			h.logger.Warn("service: overlay pipe stopped", zap.Error(err))
		}
	}()
	// Periodic self-update (no-op unless update_manifest_url is configured).
	go h.updateLoop(ctx)
	// The tray in every signed-in session, right after an install or upgrade
	// rather than at the next sign-in.
	go h.trayLoop(ctx)

	for {
		select {
		case <-ctx.Done():
			s <- svc.Status{State: svc.StopPending}
			return false, 0
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				s <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				h.logger.Info("service: stop requested")
				cancel()
				s <- svc.Status{State: svc.StopPending}
				return false, 0
			}
		}
	}
}

// dialOverlay dials an overlay service with the running agent's identity.
func (h *handler) dialOverlay(service string) (net.Conn, error) {
	h.mu.Lock()
	a := h.agent
	h.mu.Unlock()
	if a == nil {
		return nil, errors.New("this device is not enrolled")
	}
	conn, err := a.DialOverlay(service)
	if err != nil {
		h.logger.Warn("service: overlay connection for the signed-in user failed",
			zap.String("service", service), zap.Error(err))
	}
	return conn, err
}

// signForSession signs a request the signed-in user's program makes as this
// device (agent.SignForSession says which).
func (h *handler) signForSession(method, path string, body []byte) (timestamp, signature string, err error) {
	h.mu.Lock()
	a := h.agent
	h.mu.Unlock()
	if a == nil {
		return "", "", errors.New("this device is not enrolled")
	}
	return a.SignForSession(method, path, body)
}

// IsWindowsService reports whether the process was started by the SCM.
func IsWindowsService() (bool, error) { return svc.IsWindowsService() }

// Run runs the agent under the Windows Service control manager.
//
// Nothing slow may run before svc.Run: the process has to connect to the SCM
// within its start timeout. afterRunning is deferred until Running is reported.
func Run(logger *zap.Logger, configDir, version string, afterRunning func()) error {
	return svc.Run(ServiceName, &handler{logger: logger, configDir: configDir, version: version, afterRunning: afterRunning})
}

// updateLoop self-updates under the organization's update ring (B8.5). The
// first check waits 5 to 15 minutes after start, later ones about six hours,
// so a fleet that boots together does not fetch together. The server's
// update block (from the agent's last config sync) names the feed, the
// target version and whether to move at all; agent.json's
// update_manifest_url is the fallback for a server that sends none.
func (h *handler) updateLoop(ctx context.Context) {
	r := rand.New(rand.NewSource(time.Now().UnixNano()))
	t := time.NewTimer(updater.FirstCheckDelay(r))
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			h.checkForUpdate(ctx)
			t.Reset(updater.NextCheckDelay(r))
		case <-h.updateNow:
			h.checkForUpdate(ctx)
		}
	}
}

// checkForUpdate runs one update check and records its outcome for the next
// report.
func (h *handler) checkForUpdate(ctx context.Context) {
	cfg, err := agent.LoadConfig(h.configDir)
	if err != nil || cfg == nil {
		return
	}
	h.mu.Lock()
	a := h.agent
	h.mu.Unlock()
	var target *updater.Target
	if a != nil {
		target = a.UpdateTarget()
	}
	if cfg.UpdateManifestURL == "" && (target == nil || target.ManifestURL == "") {
		return
	}
	// The manifest URL and the publisher certificate decide what this
	// service installs as SYSTEM. They are obeyed only from a file that
	// nobody but SYSTEM and an administrator could have written.
	if err := agent.ConfigTrusted(h.configDir); err != nil {
		h.logger.Error("service: not updating: agent.json could have been written by an "+
			"account this service does not trust", zap.Error(err))
		return
	}
	// Resolved per check so an operator who corrects update_trusted_cert
	// does not have to restart the service.
	trust, err := updater.TrustForConfig(cfg.UpdateTrustedCertPEM)
	if err != nil {
		h.logger.Warn("service: no usable update publisher; not updating", zap.Error(err))
		return
	}
	res := updater.CheckTarget(ctx, target, cfg.UpdateManifestURL, h.version, trust)
	switch res.State {
	case "failed":
		h.logger.Warn("service: update check failed",
			zap.String("publisher", trust.Describe()), zap.String("error", res.Error))
	case "applying":
		h.logger.Info("service: applying update", zap.String("version", res.Version))
	}
	if a != nil {
		a.SetUpdateResult(res)
	}
}

// Install registers the service (auto-start, LocalSystem) to launch the given
// exe with `service run --config-dir <dir>`.
func Install(exePath, configDir string) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to service manager: %w", err)
	}
	defer m.Disconnect()

	if s, err := m.OpenService(ServiceName); err == nil {
		s.Close()
		return fmt.Errorf("service %s already installed", ServiceName)
	}

	s, err := m.CreateService(ServiceName, exePath, mgr.Config{
		DisplayName:  DisplayName,
		Description:  "OpenIDX device-trust agent (enrollment, posture, OpenZiti connectivity).",
		StartType:    mgr.StartAutomatic,
		Dependencies: []string{},
	}, "service", "run", "--config-dir", configDir)
	if err != nil {
		return fmt.Errorf("create service: %w", err)
	}
	defer s.Close()

	// Restart after a failure, as the MSI's util:ServiceConfig also sets; a
	// service installed by hand must not be the one that stays down.
	if err := s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
	}, 24*60*60); err != nil {
		return fmt.Errorf("set recovery actions: %w", err)
	}

	if err := s.Start(); err != nil {
		return fmt.Errorf("start service: %w", err)
	}
	return nil
}

// StartIfInstalled starts the service when it is installed and not running.
// It is called after an enrolment so the posture loop begins at once; the
// service also notices on its own within enrolmentRecheck. Not installed is
// not an error (a foreground `run` has no service); a stopped service that
// cannot be started is.
func StartIfInstalled() (started bool, err error) {
	m, err := mgr.Connect()
	if err != nil {
		return false, fmt.Errorf("connect to service manager: %w", err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(ServiceName)
	if err != nil {
		return false, nil
	}
	defer s.Close()
	st, err := s.Query()
	if err != nil {
		return false, fmt.Errorf("query service: %w", err)
	}
	if st.State != svc.Stopped {
		return false, nil
	}
	if err := s.Start(); err != nil {
		return false, fmt.Errorf("start service: %w", err)
	}
	return true, nil
}

// Uninstall stops and removes the service.
func Uninstall() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to service manager: %w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(ServiceName)
	if err != nil {
		return fmt.Errorf("service %s not installed: %w", ServiceName, err)
	}
	defer s.Close()

	_, _ = s.Control(svc.Stop)
	// Give it a moment to stop before deleting.
	time.Sleep(500 * time.Millisecond)
	if err := s.Delete(); err != nil {
		return fmt.Errorf("delete service: %w", err)
	}
	return nil
}
