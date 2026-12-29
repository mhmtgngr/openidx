package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"github.com/spf13/cobra"
	"go.uber.org/zap"

	"github.com/openidx/openidx/agent/internal/agent"
	"github.com/openidx/openidx/agent/internal/authstore"
	"github.com/openidx/openidx/agent/internal/checks"
	"github.com/openidx/openidx/agent/internal/control"
	"github.com/openidx/openidx/agent/internal/enrollment"
	"github.com/openidx/openidx/agent/internal/plugin"
	"github.com/openidx/openidx/agent/internal/remotesupport"
	"github.com/openidx/openidx/agent/internal/sso"
	"github.com/openidx/openidx/agent/internal/transport"
	"github.com/openidx/openidx/agent/internal/tray"
	"github.com/openidx/openidx/agent/internal/tunnel"
	"github.com/openidx/openidx/agent/internal/updater"
	"github.com/openidx/openidx/agent/internal/winservice"
)

// resolveServer returns the --server flag if set, else the enrolled server URL.
func resolveServer(cmd *cobra.Command) string {
	if s, _ := cmd.Flags().GetString("server"); s != "" {
		return s
	}
	if cfg, err := agent.LoadConfig(configDir); err == nil {
		return cfg.ServerURL
	}
	return ""
}

// Unix config/credential directories. The packages, the systemd unit and the
// LaunchDaemon all use unixConfigDir; legacyUnixConfigDir is where agents up
// to this release kept agent.json and is still read for one release.
const (
	unixConfigDir       = "/var/lib/openidx-agent"
	legacyUnixConfigDir = "/etc/openidx-agent"
)

// defaultConfigDir returns the platform-appropriate config/credential directory:
// %ProgramData%\OpenIDX\agent on Windows, /var/lib/openidx-agent elsewhere
// (falling back to the legacy /etc/openidx-agent when only it holds an
// enrolled agent.json).
func defaultConfigDir() string {
	if runtime.GOOS == "windows" {
		base := os.Getenv("ProgramData")
		if base == "" {
			base = `C:\ProgramData`
		}
		return filepath.Join(base, "OpenIDX", "agent")
	}
	return pickUnixConfigDir(unixConfigDir, legacyUnixConfigDir)
}

// pickUnixConfigDir prefers current; it returns legacy only when current has
// no agent.json and legacy does, so a not-yet-migrated device keeps working.
func pickUnixConfigDir(current, legacy string) string {
	has := func(d string) bool {
		fi, err := os.Stat(filepath.Join(d, "agent.json"))
		return err == nil && !fi.IsDir()
	}
	if !has(current) && has(legacy) {
		return legacy
	}
	return current
}

// Version information injected via ldflags at build time.
var (
	Version   = "dev"
	BuildTime = "unknown"
	Commit    = "none"
)

var (
	configDir string
	verbose   bool
	logger    *zap.Logger
)

// fromDeepLink is set when this process was started by the OS for an
// openidx:// link. There is no console to read then, so the outcome is shown
// in a message box instead of printed.
var fromDeepLink bool

func main() {
	// The SCM waits only so long for a service to connect: dispatch first.
	if dir, ok := serviceRunArgs(os.Args[1:]); ok {
		wireBuildVersion()
		if err := runServiceFast(dir); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	wireBuildVersion()
	// Deep-link entry: the OS invokes `openidx-agent openidx://enroll?code=..&server=..`
	// (from a scanned QR / clicked link). Rewrite it into the enroll command.
	// On Windows the link arrives in the browser's unelevated process, and
	// enrolment writes a file only SYSTEM and administrators may write, so the
	// link is first handed to an elevated copy of this program.
	// openidx://justify?request=<entry> asks the signed-in person why they
	// need an entry and files the request (B8.11). It runs as the user,
	// unelevated: it reads the user's session, writes nothing machine-wide.
	if len(os.Args) > 1 && strings.HasPrefix(os.Args[1], "openidx://justify") {
		runJustifyLink(os.Args[1])
		return
	}
	if len(os.Args) > 1 && strings.HasPrefix(os.Args[1], "openidx://") {
		if args, ok := deepLinkToArgs(os.Args[1]); ok {
			fromDeepLink = true
			if handedOff, err := elevateForDeepLink(os.Args[1]); handedOff {
				if err != nil {
					notifyDeepLink("OpenIDX could not get administrator approval, so this device was not enrolled.\n\n" + err.Error())
					os.Exit(1)
				}
				return // the elevated copy enrols the device
			}
			os.Args = append([]string{os.Args[0]}, args...)
		}
	}
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// wireBuildVersion hands the build's version to the agent_version posture
// check. Every build stamps main.Version (the Makefile and the Windows
// workflow pass -X main.Version=...), and none ever stamped
// checks.AgentVersion, so the check reported "dev" from every release and
// failed any min_version the server asked for. The check keeps its own
// variable so a test can set it directly; this copies the one value into
// the other, once, before any command runs.
//
// A leading "v" is dropped: the workflow derives the version from the git
// tag ("v1.40.0"), while the check compares dotted numbers.
func wireBuildVersion() {
	if checks.AgentVersion != "dev" {
		return // stamped directly by -X; the explicit value wins
	}
	if v := strings.TrimPrefix(strings.TrimSpace(Version), "v"); v != "" && v != "dev" {
		checks.AgentVersion = v
	}
}

// deepLinkToArgs converts an openidx://enroll?code=..&server=.. deep-link into
// enroll command args. Returns false if it isn't a valid enroll link.
func deepLinkToArgs(raw string) ([]string, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Host != "enroll" {
		return nil, false
	}
	code := u.Query().Get("code")
	if code == "" {
		return nil, false
	}
	args := []string{"enroll", "--code", code}
	if s := u.Query().Get("server"); s != "" {
		args = append(args, "--server", s)
	}
	return args, true
}

// logLevel is the production logger's level, adjustable after the logger is
// built (the service raises or lowers it once it has reported Running).
var logLevel = zap.NewAtomicLevel()

// applyConfigLogLevel applies the installer's LOG_LEVEL from agent.json.
func applyConfigLogLevel() {
	if cfg, err := agent.LoadConfig(configDir); err == nil && cfg.LogLevel != "" {
		if lvl, perr := zap.ParseAtomicLevel(cfg.LogLevel); perr == nil {
			logLevel.SetLevel(lvl.Level())
		}
	}
}

var rootCmd = &cobra.Command{
	Use:   "openidx-agent",
	Short: "OpenIDX endpoint agent",
	Long: `openidx-agent is the endpoint agent for the OpenIDX Zero Trust Access Platform.
It enrolls devices, enforces access policies, and reports health status back to the platform.`,
	Version: fmt.Sprintf("%s (commit: %s, built: %s)", Version, Commit, BuildTime),
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		var err error
		if verbose {
			logger, err = zap.NewDevelopment()
		} else {
			pc := zap.NewProductionConfig()
			logLevel = pc.Level
			// The installer's LOG_LEVEL, persisted in agent.json at enrolment.
			// Not for `service run`: reading agent.json there means unsealing
			// it before svc.Run, and the SCM only waits so long for the
			// service to connect. The service applies it once it is Running.
			if cmd != serviceRunCmd {
				applyConfigLogLevel()
			}
			logger, err = pc.Build()
		}
		if err != nil {
			return fmt.Errorf("initializing logger: %w", err)
		}
		return nil
	},
	PersistentPostRun: func(cmd *cobra.Command, args []string) {
		if logger != nil {
			_ = logger.Sync()
		}
	},
}

var enrollCmd = &cobra.Command{
	Use:   "enroll",
	Short: "Enroll this endpoint with an OpenIDX server",
	Long: `Enroll this endpoint with an OpenIDX server using a one-time enrollment token.
The agent will contact the specified server, validate the token, and store the
resulting credentials in the config directory for subsequent runs.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		token, _ := cmd.Flags().GetString("token")
		code, _ := cmd.Flags().GetString("code")
		if token == "" {
			token = code // the enrollment-session code is the bearer token
		}
		if token == "" {
			return fmt.Errorf("either --token or --code is required")
		}
		server, _ := cmd.Flags().GetString("server")
		flagManifest, _ := cmd.Flags().GetString("manifest-url")
		opts, err := enrollOptionsFromFlags(cmd, server, token, flagManifest)
		if err != nil {
			return err
		}

		logger.Info("enrolling agent",
			zap.String("server", server),
			zap.String("config_dir", configDir),
			zap.Bool("keep_token", opts.KeepToken),
		)

		result, err := enrollment.EnrollWithOptions(logger, opts)
		if err != nil {
			if fromDeepLink {
				notifyDeepLink("Enrollment failed.\n\n" + err.Error())
			}
			return fmt.Errorf("enrollment failed: %w", err)
		}

		cfg := result.AgentConfig

		// A token from --token is the installer's fleet token (an enrolment
		// code is single-use and comes in --code). Seal it so the service can
		// enrol itself again if its credential is lost (Faz B8.4).
		if flagToken, _ := cmd.Flags().GetString("token"); flagToken != "" {
			if serr := agent.SaveSealedToken(configDir, flagToken); serr != nil {
				logger.Warn("could not seal the enrollment token; the device will not re-enrol on its own", zap.Error(serr))
			}
		}

		fmt.Printf("Enrollment successful!\n")
		fmt.Printf("  Server:    %s\n", cfg.ServerURL)
		fmt.Printf("  Agent ID:  %s\n", cfg.AgentID)
		fmt.Printf("  Device ID: %s\n", cfg.DeviceID)
		fmt.Printf("  Config:    %s\n", configDir)
		if result.ZitiIdentity != "" {
			fmt.Printf("  Ziti:      %s\n", result.ZitiIdentity)
		}

		// The service notices the enrolment on its own within half a minute;
		// starting it now spares the wait. Not installed is not a failure.
		if started, serr := winservice.StartIfInstalled(); serr != nil {
			logger.Warn("the agent service could not be started; it will pick the enrolment up when it next runs", zap.Error(serr))
		} else if started {
			fmt.Printf("  Service:   started\n")
		}
		if fromDeepLink {
			notifyDeepLink("This device is now enrolled with " + cfg.ServerURL + ".\n\n" +
				"Sign in from the OpenIDX icon in the taskbar to see your connections.")
		}

		return nil
	},
}

// enrollOptionsFromFlags collects the enroll command's flags.
func enrollOptionsFromFlags(cmd *cobra.Command, server, token, manifest string) (enrollment.Options, error) {
	// A string, not a bool: the MSI passes --keep-token=[KEEP_ENROLL_TOKEN],
	// which is empty when an installer clears the property, and an empty bool
	// would fail the whole enrolment.
	keepFlag, _ := cmd.Flags().GetString("keep-token")
	keep := false
	switch strings.ToLower(strings.TrimSpace(keepFlag)) {
	case "1", "true", "yes", "on":
		keep = true
	case "", "0", "false", "no", "off":
	default:
		return enrollment.Options{}, fmt.Errorf("--keep-token must be true or false, not %q", keepFlag)
	}
	tunnelFlag, _ := cmd.Flags().GetString("tunnel")
	proxy, _ := cmd.Flags().GetString("proxy-url")
	caPath, _ := cmd.Flags().GetString("server-ca")
	level, _ := cmd.Flags().GetString("log-level")
	o := enrollment.Options{
		ServerURL: server, Token: token, ConfigDir: configDir,
		ManifestURL: manifest, ManifestExplicit: cmd.Flags().Changed("manifest-url"),
		ProxyURL: strings.TrimSpace(proxy), KeepToken: keep,
	}
	switch strings.ToLower(strings.TrimSpace(tunnelFlag)) {
	case "":
	case "1", "true", "yes", "on":
		v := true
		o.Tunnel = &v
	case "0", "false", "no", "off":
		v := false
		o.Tunnel = &v
	default:
		return o, fmt.Errorf("--tunnel must be true or false, not %q", tunnelFlag)
	}
	if caPath = strings.TrimSpace(caPath); caPath != "" {
		pem, err := os.ReadFile(caPath) //nolint:gosec // operator-named file
		if err != nil {
			return o, fmt.Errorf("--server-ca: %w", err)
		}
		o.ServerCA = string(pem)
	}
	switch l := strings.ToLower(strings.TrimSpace(level)); l {
	case "", "debug", "info", "warn", "error":
		o.LogLevel = l
	default:
		return o, fmt.Errorf("--log-level must be debug, info, warn or error, not %q", level)
	}
	return o, nil
}

var runCmd = &cobra.Command{
	Use:   "run",
	Short: "Run the endpoint agent",
	Long: `Start the OpenIDX endpoint agent. The agent will load its enrollment credentials
from the config directory, establish a secure connection to the OpenIDX server, and
begin enforcing access policies and reporting health checks.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		logger.Info("starting agent",
			zap.String("config_dir", configDir),
		)

		a, err := agent.NewAgent(logger, configDir)
		if err != nil {
			return fmt.Errorf("creating agent: %w", err)
		}
		a.Version = strings.TrimPrefix(Version, "v")
		// A foreground run (systemd, launchd) runs fleet commands too: restart
		// exits for the unit's Restart=always, update_now runs one check.
		a.RunCommands = true
		a.CommandHooks = agent.CommandHooks{
			Restart: func() { _ = logger.Sync(); os.Exit(1) },
			UpdateNow: func() {
				go func() {
					cfg, err := agent.LoadConfig(configDir)
					if err != nil || cfg == nil {
						return
					}
					trust, obeyed, err := agent.UpdateTrust(cfg, configDir)
					if err != nil {
						logger.Warn("update not checked", zap.Error(err))
						return
					}
					res := updater.CheckTarget(context.Background(), allowedTarget(a.UpdateTarget(), obeyed), cfg.UpdateManifestURL, a.Version, trust)
					if res.State == "available" || res.State == "failed" {
						logger.Warn("update not installed", zap.String("state", res.State),
							zap.String("version", res.Version), zap.String("detail", res.Error))
					}
					a.SetUpdateResult(res)
				}()
			},
		}

		a.RegisterBuiltinChecks()
		a.LoadPlugins()

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		go func() {
			sig := <-sigCh
			logger.Info("received signal, shutting down", zap.String("signal", sig.String()))
			cancel()
		}()

		if err := a.Run(ctx); err != nil && err != context.Canceled {
			return fmt.Errorf("agent run failed: %w", err)
		}

		return nil
	},
}

var serveCmd = &cobra.Command{
	Use:   "serve",
	Short: "Run the headless control engine (local API for a desktop GUI)",
	Long: `Start the OpenIDX native-client engine and expose its local control API.

A desktop GUI connects to the control server to drive sign-in, enrollment,
posture, PAM, and Ziti dial from the same engine the CLI uses. The listener is a
0600 Unix domain socket on macOS/Linux, or a loopback TCP port guarded by a
bearer token on Windows. The engine blocks until interrupted.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		logger.Info("starting control engine", zap.String("config_dir", configDir))

		engine, err := control.NewEngine(configDir, logger)
		if err != nil {
			return fmt.Errorf("creating engine: %w", err)
		}
		srv, err := control.NewServer(engine, logger)
		if err != nil {
			return fmt.Errorf("creating control server: %w", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		go func() {
			sig := <-sigCh
			logger.Info("received signal, shutting down", zap.String("signal", sig.String()))
			cancel()
		}()

		logger.Info("control API ready", zap.String("addr", srv.Addr()))
		fmt.Printf("OpenIDX control engine listening at %s\n", srv.Addr())

		if err := srv.Serve(ctx); err != nil {
			return fmt.Errorf("control server failed: %w", err)
		}
		return nil
	},
}

var loginCmd = &cobra.Command{
	Use:   "login",
	Short: "Sign in to OpenIDX (browser PKCE flow) and cache the session",
	RunE: func(cmd *cobra.Command, args []string) error {
		server := resolveServer(cmd)
		if server == "" {
			return fmt.Errorf("no server: pass --server or enroll first")
		}
		// Name the enrolled device, so revoking it revokes this session too.
		t, err := sso.LoginWithDevice(cmd.Context(), server, enrolledAgentID())
		if err != nil {
			return fmt.Errorf("sign-in failed: %w", err)
		}
		if err := authstore.Save(configDir, t); err != nil {
			return fmt.Errorf("saving session: %w", err)
		}
		fmt.Println("Signed in.")
		return nil
	},
}

var logoutCmd = &cobra.Command{
	Use:   "logout",
	Short: "Sign out and clear the cached session",
	RunE: func(cmd *cobra.Command, args []string) error {
		// Revoke on the server first: deleting the local file makes this
		// machine look signed out while the refresh token it deleted stays
		// valid for its full lifetime. Reported, never fatal — the local
		// session is cleared either way.
		if tok, err := authstore.Load(configDir); err == nil && tok != nil && tok.RefreshToken != "" {
			if server := resolveServer(cmd); server != "" {
				if rerr := sso.Revoke(cmd.Context(), server, sso.DesktopClientID, tok.RefreshToken); rerr != nil {
					fmt.Printf("Warning: could not revoke the session on the server (%v); it will expire on its own.\n", rerr)
				}
			}
		}
		if err := authstore.Clear(configDir); err != nil {
			return err
		}
		fmt.Println("Signed out.")
		return nil
	},
}

// enrolledAgentID is the agent id this installation is enrolled as, or "" when
// it is not enrolled. A session that names its device can be revoked with it.
func enrolledAgentID() string {
	cfg, err := agent.LoadConfig(configDir)
	if err != nil || cfg == nil {
		return ""
	}
	return cfg.AgentID
}

var trayCmd = &cobra.Command{
	Use:   "tray",
	Short: "Run the OpenIDX system-tray app (Windows)",
	RunE: func(cmd *cobra.Command, args []string) error {
		// The Run key starts the tray with --autostart at every sign-in; a
		// person who turned "Start when I sign in" off in Settings gets a
		// tray that exits here, quietly. A tray started by hand always runs.
		autostart, _ := cmd.Flags().GetBool("autostart")
		if !tray.ShouldRun(autostart) {
			logger.Info("tray: autostart is off for this user; not starting")
			return nil
		}
		// An administrator hid the tray on this device (fleet set_options).
		if cfg, err := agent.LoadConfig(configDir); autostart && err == nil && cfg != nil && cfg.TrayHidden {
			logger.Info("tray: hidden on this device by its organization; not starting")
			return nil
		}
		// The same "v"-less form the agent_version check reports.
		tray.Version = strings.TrimPrefix(strings.TrimSpace(Version), "v")
		// An unenrolled device has no server yet. The tray still runs: it says
		// the device is not enrolled, and picks the server up from agent.json
		// once an enrolment link or code has been used. The Run key passes no
		// --server, so without this the tray never appeared on a fresh
		// install until a reboot after enrolment.
		return tray.Run(logger, configDir, resolveServer(cmd))
	},
}

// tunnelCleanupCmd is run by the MSI on uninstall, after the service stops.
var tunnelCleanupCmd = &cobra.Command{
	Use:    "tunnel-cleanup",
	Short:  "Remove the tunnel's leftover DNS (NRPT) rules and adapter (Windows)",
	Hidden: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		return tunnel.Cleanup()
	},
}

// serviceCmd groups Windows-service lifecycle subcommands.
var serviceCmd = &cobra.Command{
	Use:   "service",
	Short: "Manage the OpenIDX agent Windows service",
	Long:  "Install, uninstall, or run the OpenIDX agent as a Windows service (Windows only).",
}

var serviceRunCmd = &cobra.Command{
	Use:   "run",
	Short: "Run under the Windows Service control manager (invoked by the SCM)",
	RunE: func(cmd *cobra.Command, args []string) error {
		return winservice.Run(logger, configDir, Version, applyConfigLogLevel)
	},
}

var updateCmd = &cobra.Command{
	Use:   "update",
	Short: "Check for and (with --apply) install a newer OpenIDX client",
	RunE: func(cmd *cobra.Command, args []string) error {
		url, _ := cmd.Flags().GetString("manifest-url")
		cfg, cfgErr := agent.LoadConfig(configDir)
		if cfgErr != nil {
			cfg = nil
		} else if url == "" {
			url = cfg.UpdateManifestURL
		}
		// The organization's update ring, when the device is enrolled. Its
		// feed is the one an install reads, so it goes before the config's,
		// which such a device may not be able to reach.
		target, targetErr := serverUpdateTarget()
		if target != nil && target.ManifestURL != "" && !cmd.Flags().Changed("manifest-url") {
			url = target.ManifestURL
		}
		if url == "" {
			return fmt.Errorf("no update manifest URL: pass --manifest-url or set update_manifest_url in config")
		}
		trust, obeyed, err := agent.UpdateTrust(cfg, configDir)
		if err != nil {
			return err
		}
		target = allowedTarget(target, obeyed)
		fmt.Printf("Trusted update publisher: %s\n", trust.Describe())
		apply, _ := cmd.Flags().GetBool("apply")
		m, err := updater.Fetch(cmd.Context(), url, trust)
		switch {
		case err != nil && !apply:
			return err
		case err != nil:
			// Not the end of it: a pinned version has a manifest of its own.
			fmt.Printf("Cannot read the feed's latest: %v\n", err)
		case updater.Newer(Version, m.Version):
			fmt.Printf("Update available: %s -> %s\n", Version, m.Version)
		default:
			fmt.Printf("Feed's latest is %s; this build is %s.\n", m.Version, Version)
		}
		if !apply {
			fmt.Println("Run with --apply to install under the organization's update ring.")
			return nil
		}
		// Under the organization's update ring when the device is enrolled
		// and the server names one (Faz B8.5): pause, pin and downgrade.
		// Without the server's answer there is no ring to obey.
		if targetErr != nil {
			return fmt.Errorf("not installing: cannot read the organization's update ring: %w", targetErr)
		}
		res := updater.CheckTarget(cmd.Context(), target, url, strings.TrimPrefix(Version, "v"), trust)
		switch res.State {
		case "failed":
			return fmt.Errorf("update failed: %s", res.Error)
		case "held":
			fmt.Println("Updates are paused for this device by its organization.")
		case "available":
			return errors.New(res.Error)
		case "applying":
			fmt.Printf("Installing %s...\n", res.Version)
		default:
			fmt.Println("Nothing to install under the organization's update ring.")
		}
		return nil
	},
}

// capabilitiesCmd reports, as JSON, what this build can do at runtime — most
// importantly whether it can capture the screen for remote support. This makes
// the "video-less agent" state observable: CI verifies the packaged exe reports
// screen_capture=true, and an operator can check a deployed agent instead of
// guessing why a session shows no screen.
var capabilitiesCmd = &cobra.Command{
	Use:   "capabilities",
	Short: "Print this build's runtime capabilities (JSON), e.g. screen capture",
	RunE: func(cmd *cobra.Command, args []string) error {
		screenCapture := false
		if src, err := remotesupport.NewScreenSource(10); err == nil {
			screenCapture = remotesupport.SourceHasVideo(src)
			src.Close()
		}
		out := map[string]any{
			"version":        Version,
			"commit":         Commit,
			"screen_capture": screenCapture,
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	},
}

var pluginCmd = &cobra.Command{
	Use:   "plugin",
	Short: "Tools for publishing posture-check plugins",
}

// pluginDigestCmd prints what a plugin publisher signs. The agent never holds
// the publisher's private key, so it does not sign; it only states the exact
// bytes, and the publisher signs them with their own tooling (openssl, a
// hardware token, a signing service) to produce plugin.sig.
var pluginDigestCmd = &cobra.Command{
	Use:   "digest",
	Short: "Print the exact bytes a publisher signs to produce a plugin's plugin.sig",
	Long: `Print the signing input for the plugin folder given by --dir: the manifest's
name and version, the SHA-256 of manifest.json, and the executable's file name
and SHA-256. Sign these bytes, unchanged, with RSA PKCS#1 v1.5 over SHA-256 and
write the base64 result to plugin.sig in the same folder, for example:

  openidx-agent plugin digest --dir ./hello > input.txt
  openssl dgst -sha256 -sign key.pem input.txt | base64 -w0 > ./hello/plugin.sig

Run it on the platform the plugin is for: the executable's file name is part of
what is signed, and the names the agent looks for differ by platform.`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		dir, _ := cmd.Flags().GetString("dir")
		input, err := plugin.SigningInput(dir)
		if err != nil {
			return err
		}
		// Written as raw bytes, with nothing added: a trailing newline or a
		// re-encoding here would make every signature over it fail to verify.
		_, err = cmd.OutOrStdout().Write(input)
		return err
	},
}

var serviceInstallCmd = &cobra.Command{
	Use:   "install",
	Short: "Install and start the OpenIDX agent service (LocalSystem, auto-start)",
	RunE: func(cmd *cobra.Command, args []string) error {
		exe, err := os.Executable()
		if err != nil {
			return fmt.Errorf("resolving executable path: %w", err)
		}
		if err := winservice.Install(exe, configDir); err != nil {
			return err
		}
		logger.Info("service installed", zap.String("name", winservice.ServiceName))
		return nil
	},
}

var serviceUninstallCmd = &cobra.Command{
	Use:   "uninstall",
	Short: "Stop and remove the OpenIDX agent service",
	RunE: func(cmd *cobra.Command, args []string) error {
		if err := winservice.Uninstall(); err != nil {
			return err
		}
		logger.Info("service uninstalled", zap.String("name", winservice.ServiceName))
		return nil
	},
}

func init() {
	// Persistent flags available to all subcommands.
	rootCmd.PersistentFlags().StringVar(&configDir, "config-dir", defaultConfigDir(),
		"directory for agent configuration and credentials")
	rootCmd.PersistentFlags().BoolVarP(&verbose, "verbose", "v", false,
		"enable verbose (debug) logging")

	// enroll-specific flags.
	enrollCmd.Flags().String("token", "", "one-time enrollment token")
	enrollCmd.Flags().String("code", "", "enrollment session code from the Add-a-device wizard / deep-link")
	enrollCmd.Flags().String("server", "https://openidx.example.com", "OpenIDX server URL")
	enrollCmd.Flags().String("manifest-url", "", "update manifest URL to persist for self-update; an empty value turns self-update off (default: keep the device's current one, else this build's release channel)")
	enrollCmd.Flags().String("keep-token", "", "1/true to seal the (fleet) token in the config directory so the service can finish or redo the enrolment (DPAPI on Windows, a 0600 file elsewhere)")
	enrollCmd.Flags().Lookup("keep-token").NoOptDefVal = "true" // bare --keep-token
	enrollCmd.Flags().String("tunnel", "", "turn the bundled tunnel on or off for this device (true/false; default: leave as is)")
	enrollCmd.Flags().String("proxy-url", "", "explicit HTTP(S) proxy for reaching the server (default: system settings)")
	enrollCmd.Flags().String("server-ca", "", "path to a PEM CA certificate to trust for the server")
	enrollCmd.Flags().String("log-level", "", "agent log level to persist: debug, info, warn or error")
	// Either --token or --code is required; validated in RunE.

	serviceCmd.AddCommand(serviceRunCmd)
	serviceCmd.AddCommand(serviceInstallCmd)
	serviceCmd.AddCommand(serviceUninstallCmd)

	loginCmd.Flags().String("server", "", "OpenIDX server URL (defaults to the enrolled server)")
	trayCmd.Flags().String("server", "", "OpenIDX server URL (defaults to the enrolled server)")
	trayCmd.Flags().Bool("autostart", false, "started at sign-in by the Run key; honours the user's Start-when-I-sign-in preference")
	updateCmd.Flags().String("manifest-url", "", "version manifest URL (defaults to config update_manifest_url)")
	updateCmd.Flags().Bool("apply", false, "download and install the update if one is available")
	pluginDigestCmd.Flags().String("dir", "", "the plugin folder (holding manifest.json and the executable)")
	_ = pluginDigestCmd.MarkFlagRequired("dir")
	pluginCmd.AddCommand(pluginDigestCmd)

	rootCmd.AddCommand(enrollCmd)
	rootCmd.AddCommand(tunnelCleanupCmd)
	rootCmd.AddCommand(runCmd)
	rootCmd.AddCommand(serveCmd)
	rootCmd.AddCommand(serviceCmd)
	rootCmd.AddCommand(loginCmd)
	rootCmd.AddCommand(logoutCmd)
	rootCmd.AddCommand(trayCmd)
	rootCmd.AddCommand(updateCmd)
	rootCmd.AddCommand(capabilitiesCmd)
	rootCmd.AddCommand(pluginCmd)
}

// allowedTarget is target without its downgrade when agent.json, which names the
// server that asked for it, could have been written by another account. Going
// back to an older release is then the administrator's to do by hand.
func allowedTarget(target *updater.Target, obeyed bool) *updater.Target {
	if target == nil || obeyed || !target.AllowDowngrade {
		return target
	}
	kept := *target
	kept.AllowDowngrade = false
	return &kept
}

// serverUpdateTarget asks the server for this device's update block; nil when
// the device is not enrolled or the server sends none, an error when it is
// enrolled and the server's answer could not be had.
func serverUpdateTarget() (*updater.Target, error) {
	cfg, err := agent.LoadConfig(configDir)
	if err != nil || cfg == nil || cfg.AgentID == "" || cfg.AuthToken == "" {
		return nil, nil
	}
	t := transport.NewTransport(cfg.ServerURL, cfg.AuthToken, cfg.AgentID,
		cfg.ZitiIdentityFile, cfg.ZitiServiceName, zap.NewNop())
	transport.SetSigner(t, agent.RequestSigner(configDir, cfg.AgentID))
	data, err := t.GetConfig()
	if err != nil {
		return nil, err
	}
	var sc agent.ServerConfig
	if err := json.Unmarshal(data, &sc); err != nil {
		return nil, err
	}
	return sc.Update, nil
}
