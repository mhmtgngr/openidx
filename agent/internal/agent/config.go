package agent

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/openidx/openidx/agent/internal/checks"
	"github.com/openidx/openidx/agent/internal/plugin"
	"github.com/openidx/openidx/agent/internal/secretfile"
	"github.com/openidx/openidx/agent/internal/transport"
	"github.com/openidx/openidx/agent/internal/updater"
)

// AgentConfig holds the persisted configuration for a registered agent.
type AgentConfig struct {
	ServerURL        string `json:"server_url"`
	AgentID          string `json:"agent_id"`
	DeviceID         string `json:"device_id"`
	EnrolledAt       string `json:"enrolled_at"`
	AuthToken        string `json:"auth_token,omitempty"`
	ZitiIdentityFile string `json:"ziti_identity_file,omitempty"`
	ZitiServiceName  string `json:"ziti_service_name,omitempty"`
	PluginDir        string `json:"plugin_dir,omitempty"`
	// AllowUnsignedPlugins loads plugins from plugin_dir that carry no valid
	// plugin.sig. It is for a lab, where plugins are being written, not for a
	// fleet: a plugin runs with the service's privileges (SYSTEM on Windows) on
	// every check interval, and without the signature nothing says who wrote
	// it. It waives only the signature; the permission checks, the refusal of
	// built-in check names and the check before every run that the executable
	// has not changed since it was loaded still apply. Like plugin_dir it is
	// obeyed only when ConfigTrusted accepts this file. Default false.
	AllowUnsignedPlugins bool `json:"allow_unsigned_plugins,omitempty"`
	// UpdateManifestURL, when set, enables self-update: the service polls this
	// JSON manifest and applies a newer published MSI. Empty disables it.
	UpdateManifestURL string `json:"update_manifest_url,omitempty"`
	// UpdateTrustedCertPEM, when set, REPLACES the pinned OpenIDX release
	// publisher with the operator's own signing certificate (PEM), for an
	// on-premise install publishing its own builds to its own manifest URL.
	//
	// This is a trust anchor, not a preference: whoever it names can install
	// software on this machine. It belongs in this file because this file
	// already chooses the manifest URL — anyone who can write one can write the
	// other — and the file's permissions are what protect both: 0600 in a 0700
	// directory on Unix; on Windows an ACL that lets SYSTEM and Administrators
	// write and every signed-in user only read (secretfile.hardenShared), plus
	// ConfigTrusted, which the service runs before obeying either field. Empty
	// means the pinned publisher, which is the right answer for anyone
	// consuming OpenIDX releases.
	UpdateTrustedCertPEM string `json:"update_trusted_cert,omitempty"`
	// InsecureSkipVerify skips TLS verification for the signaling WebSocket
	// (dev/self-signed only). Defaults false. Mirrors the HTTP client posture.
	InsecureSkipVerify bool `json:"insecure_skip_verify,omitempty"`
	// PushEnrollToken / PushEnrollPath carry a pending push-MFA enrollment ticket
	// stamped at device enrollment (FastPass convergence). RegisterPushDevice
	// redeems it by POSTing the device's FCM token, then clears the token (single-
	// use, ~5-min TTL). Empty once redeemed or when the server did not issue one.
	PushEnrollToken string `json:"push_enroll_token,omitempty"`
	PushEnrollPath  string `json:"push_enroll_path,omitempty"`
	// DeviceKeyBound is true once the server holds this device's key
	// (agent/internal/devicekey), from enrolment or from the agent's own
	// registration. Until then the agent keeps offering it.
	DeviceKeyBound bool `json:"device_key_bound,omitempty"`
	// Tunnel configures the bundled OpenZiti tunneler (internal/tunnel), which
	// gives every application on the device the overlay services this device
	// may reach: the VPN replacement. Absent means off, unless the server's
	// org_network_policy.always_on turns it on.
	Tunnel *TunnelConfig `json:"tunnel,omitempty"`
	// ProxyURL is an explicit HTTP(S) proxy for the plain-HTTPS path (the
	// MSI's PROXY_URL). Empty means the system proxy settings.
	ProxyURL string `json:"proxy_url,omitempty"`
	// ServerCAPEM is an extra root trusted for the server's certificate (the
	// MSI's SERVER_CA), for a server behind a private CA.
	ServerCAPEM string `json:"server_ca,omitempty"`
	// ServerCAPEMAlias accepts the documented `server_ca_pem` spelling; it is
	// folded into ServerCAPEM on load and never written back.
	ServerCAPEMAlias string `json:"server_ca_pem,omitempty"`
	// LogLevel is debug, info, warn or error (the MSI's LOG_LEVEL).
	LogLevel string `json:"log_level,omitempty"`
	// TrayHidden is set by a fleet set_options command (B8.6) and keeps the
	// tray from starting at sign-in on this device.
	TrayHidden bool `json:"tray_hidden,omitempty"`
}

// NetworkOptions is the transport view of ProxyURL and ServerCAPEM.
func (c *AgentConfig) NetworkOptions() transport.NetworkOptions {
	return transport.NetworkOptions{ProxyURL: c.ProxyURL, CAPEM: c.ServerCAPEM}
}

// TunnelConfig is agent.json's "tunnel" object.
type TunnelConfig struct {
	// Enabled turns the tunnel on for this device. Default false: an owner
	// turns it on per organization (org_network_policy.always_on) or per
	// device here.
	Enabled bool `json:"enabled,omitempty"`
	// BinaryPath is the tunneler to run instead of the bundled one. Like
	// plugin_dir it chooses what the service runs as SYSTEM/root, so it is
	// obeyed only when ConfigTrusted accepts agent.json.
	BinaryPath string `json:"binary_path,omitempty"`
	// Mode is "child" (the agent runs the tunneler), "external" (the
	// openidx-tunnel systemd unit does) or "auto"/"" (child when the agent is
	// privileged, external otherwise).
	Mode string `json:"mode,omitempty"`
	// ProbeAddress is an optional host:port, reachable only through the
	// tunnel, dialled as a health check when the tunneler's IPC is silent.
	ProbeAddress string `json:"probe_address,omitempty"`
}

// CheckConfig is an alias for checks.CheckConfig so callers that import the
// agent package do not also need to import the checks package.
type CheckConfig = checks.CheckConfig

// ServerConfig holds the configuration delivered by the server to the agent.
type ServerConfig struct {
	Checks         []CheckConfig       `json:"checks"`
	ReportInterval string              `json:"report_interval"`
	RemoteSupport  *RemoteSupportBlock `json:"remote_support,omitempty"`
	// EnforcementPolicy is "block" for a device the server has suspended
	// (internal/access/agent_api.go HandleConfig), "enforce" otherwise. The
	// tray refuses privileged launches while it is "block".
	EnforcementPolicy string `json:"enforcement_policy,omitempty"`
	// EnrollmentStatus and DeviceTrusted are what the server says this device
	// is, for the tray (internal/devicestate). An older server sends neither.
	EnrollmentStatus string `json:"enrollment_status,omitempty"`
	DeviceTrusted    bool   `json:"device_trusted,omitempty"`
	// OrgNetworkPolicy is the organization's network policy, when the server
	// sends one. Optional: an older server sends nothing and the device's own
	// tunnel.enabled decides.
	OrgNetworkPolicy *OrgNetworkPolicy `json:"org_network_policy,omitempty"`
	// Update is the organization's update ring for this device (B8.5). Nil
	// from an older server: the compiled-in manifest URL decides.
	Update *updater.Target `json:"update,omitempty"`
	// Commands are fleet commands for this device (B8.6), delivered only to
	// a process that asked for them.
	Commands []Command `json:"commands,omitempty"`
	// Unclaimed is true while no person owns the device (B8.11): the tray
	// offers "Sign in to claim".
	Unclaimed bool `json:"unclaimed,omitempty"`
}

// OrgNetworkPolicy is the server's org_network_policy object, as the agent
// reads it from /agent/config or from the /agent/report response.
type OrgNetworkPolicy struct {
	// AlwaysOn, when true, turns the tunnel on whatever agent.json says.
	AlwaysOn *bool `json:"always_on,omitempty"`
	// SplitTunnel false asks for a full tunnel (every packet through the
	// overlay). The bundled tunneler intercepts only the overlay services, so
	// the agent runs split whatever this says and reports "full_tunnel" as a
	// gap when it is false.
	SplitTunnel *bool `json:"split_tunnel,omitempty"`
	// BlockDirectCorporateCIDRs refuses traffic to CorporateCIDRs that does
	// not go through the tunnel, where the platform has a hook for it
	// (internal/tunnel/directblock.go); elsewhere "block_direct" is reported
	// as a gap.
	BlockDirectCorporateCIDRs *bool    `json:"block_direct_corporate_cidrs,omitempty"`
	CorporateCIDRs            []string `json:"corporate_cidrs,omitempty"`
	// Version identifies the policy; the agent echoes the version it applied
	// in its tunnel status. A server older than the field sends none, and
	// then only AlwaysOn is read, as before.
	Version string `json:"version,omitempty"`

	// NameResolution "agent" asks this agent to answer the names in NamePins
	// itself (internal/tunnel/names.go); absent or anything else leaves the
	// names to the tunneler, as before. NamePins are the names this device may
	// dial, each with a stable overlay address and the overlay service behind
	// it; NamePinsVersion is their digest (they are per device, so they are not
	// part of Version).
	NameResolution  string        `json:"name_resolution,omitempty"`
	NamePins        []NamePinWire `json:"name_pins,omitempty"`
	NamePinsVersion string        `json:"name_pins_version,omitempty"`
}

// NamePinWire is one entry of OrgNetworkPolicy.NamePins.
type NamePinWire struct {
	Name    string `json:"name"`
	IP      string `json:"ip"`
	Service string `json:"service,omitempty"`
}

// RemoteSupportBlock is the in-flight remote-support session pointer the server
// embeds in the agent config when an admin has started a session for this
// device. When ConsentRequired is true, the person at the device must grant the
// session (via ConsentPath) before the admin can view/control.
type RemoteSupportBlock struct {
	SessionID       string          `json:"session_id"`
	Mode            string          `json:"mode"`
	WSPath          string          `json:"ws_path"`
	Recording       bool            `json:"recording"`
	ConsentRequired bool            `json:"consent_required"`
	ConsentStatus   string          `json:"consent_status"`
	ConsentPath     string          `json:"consent_path"`
	ICEServersRaw   json.RawMessage `json:"ice_servers,omitempty"`
	// ZitiService, when set by the server, is the Ziti overlay service the
	// device should dial to reach the signaling broker (zero-trust). Empty =
	// dial the public WSS via ServerURL.
	ZitiService string `json:"ziti_service,omitempty"`
	// Transport selects the media path: "webrtc" (default) or "relay" (VP8
	// frames streamed through the broker over the same WS — full-Ziti, no STUN).
	Transport string `json:"transport,omitempty"`
}

// DefaultServerConfig returns a ServerConfig populated with sensible defaults.
func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Checks: []CheckConfig{
			{
				Type:     "os_version",
				Severity: "high",
				Interval: "1h",
			},
			{
				Type:     "disk_encryption",
				Severity: "critical",
				Interval: "6h",
			},
			{
				Type:     "process_running",
				Severity: "medium",
				Interval: "15m",
			},
		},
		ReportInterval: "1h",
	}
}

const configFileName = "agent.json"

// ConfigPath is where agent.json lives for a given config dir.
func ConfigPath(dir string) string { return filepath.Join(dir, configFileName) }

// Save marshals the AgentConfig to JSON and writes it to agent.json inside dir.
// The directory is created with mode 0700 if it does not already exist.
// The file is written with mode 0600.
//
// It goes through secretfile because agent.json carries auth_token — the
// agent's own credential to the server — and on mobile that file sits in an app
// sandbox where the mode means nothing and the device keystore is the control.
// WriteShared rather than Write: both the Windows SERVICE and the user's tray
// load this file, so it must not take the per-user Windows layer. With no
// keystore registered, which is every desktop, WriteShared is byte-for-byte the
// os.WriteFile(0600) this has always been.
func (c *AgentConfig) Save(dir string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("creating config directory: %w", err)
	}

	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling agent config: %w", err)
	}

	if err := secretfile.WriteShared(ConfigPath(dir), data); err != nil {
		return fmt.Errorf("writing agent config: %w", err)
	}

	return nil
}

// ConfigTrusted reports why agent.json in dir must not be obeyed for the
// settings that choose what the agent runs (plugin_dir, update_manifest_url,
// update_trusted_cert) or turn TLS verification off, or nil when it is safe to. The file is read by the
// SYSTEM service, so an account that can write it chooses what SYSTEM runs
// next. The check is the one a plugin passes before it is executed: on
// Windows the owner and every ACE, on Unix the mode bits.
//
// The agent's own credential (auth_token, server_url) is still read from an
// untrusted file: a tampered server_url points the agent at an impostor, which
// gets the posture reports and the device token, but cannot run code here.
// Refusing to start at all would turn a tampered ACL into a silent outage.
func ConfigTrusted(dir string) error {
	return plugin.CheckTrustedPath(ConfigPath(dir))
}

// SkipsTLSVerify reports whether insecure_skip_verify is on and may be obeyed.
// Like the other settings ConfigTrusted guards, it counts only in a file nobody
// else could have written: with it, whoever is on the network path can answer as
// the server.
func (c *AgentConfig) SkipsTLSVerify(dir string) bool {
	return c.InsecureSkipVerify && ConfigTrusted(dir) == nil
}

// LoadConfig reads agent.json from dir and returns the parsed AgentConfig.
func LoadConfig(dir string) (*AgentConfig, error) {
	path := ConfigPath(dir)

	data, err := secretfile.Read(path)
	if err != nil {
		return nil, fmt.Errorf("reading agent config: %w", err)
	}

	var cfg AgentConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parsing agent config: %w", err)
	}
	if cfg.ServerCAPEM == "" {
		cfg.ServerCAPEM = cfg.ServerCAPEMAlias
	}
	cfg.ServerCAPEMAlias = ""

	return &cfg, nil
}
