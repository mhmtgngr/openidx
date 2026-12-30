package access

import (
	"strings"
	"testing"
)

// What an entry's settings may hand to guacd, over the connection parameters
// of the Guacamole manual for RDP, SSH, VNC, telnet and Kubernetes: nothing
// that moves the connection, writes on the broker or opens a way around a
// control of the entry. The rest passes.
func TestSettingsReachGuacdOnlyWhenTheyMayAndWhere(t *testing.T) {
	dropped := `
		hostname port username password domain private-key passphrase
		load-balance-info preconnection-id preconnection-blob disable-auth kdc-url kerberos-cache
		dest-host dest-port reverse-connect listen-timeout
		wol-send-packet wol-mac-addr wol-broadcast-addr wol-udp-port wol-wait-time
		enable-audio audio-servername enable-printing printer-name static-channels
		ignore-cert cert-tofu cert-fingerprints disable-copy disable-paste
		enable-drive drive-name drive-path create-drive-path disable-download disable-upload
		enable-sftp sftp-hostname sftp-port sftp-host-key sftp-username sftp-password sftp-private-key
		sftp-passphrase sftp-public-key sftp-directory sftp-root-directory sftp-server-alive-interval
		sftp-disable-download sftp-disable-upload sftp-timeout
		recording-path recording-name create-recording-path recording-write-existing recording-include-keys
		recording-include-clipboard
		typescript-path typescript-name create-typescript-path typescript-write-existing
		use-ssl ca-cert client-cert client-key namespace pod container exec-command`
	passed := `
		security client-name console initial-program server-layout timezone timeout
		color-depth force-lossless width height dpi resize-method read-only
		normalize-clipboard clipboard-encoding clipboard-buffer-size
		disable-audio enable-audio-input enable-touch console-audio
		remote-app remote-app-dir remote-app-args
		enable-wallpaper enable-theming enable-font-smoothing enable-full-window-drag
		enable-desktop-composition enable-menu-animations disable-bitmap-caching
		disable-offscreen-caching disable-glyph-caching
		host-key public-key server-alive-interval command locale terminal-type func-keys-and-keypad
		backspace color-scheme font-name font-size scrollback
		autoretry swap-red-blue cursor encodings compress-level quality-level disable-server-input
		username-regex password-regex login-success-regex login-failure-regex
		gateway-hostname gateway-port gateway-username gateway-password gateway-domain`
	settings := map[string]interface{}{}
	for _, k := range strings.Fields(dropped + " " + passed) {
		settings[k] = "v"
	}
	got := buildPamGuacParams("password", "", "", nil, settings, false, "", "")
	for k := range pamRecordingExcludeParams {
		settings[k] = "true"
		if p := buildPamGuacParams("password", "", "", nil, settings, true, "/rec", "n"); p[k] != "" {
			t.Errorf("a recorded session was sent %s", k)
		}
	}
	for _, k := range strings.Fields(dropped) {
		if _, ok := got[k]; ok {
			t.Errorf("setting %s reached guacd", k)
		}
	}
	for _, k := range strings.Fields(passed) {
		if got[k] != "v" {
			t.Errorf("setting %s did not reach guacd", k)
		}
	}
}
