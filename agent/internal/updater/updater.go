// Package updater implements cross-platform self-update: poll a version
// manifest, and when it advertises a newer artifact, download it, verify its
// SHA-256 against the manifest, and apply it with the platform-appropriate
// installer — msiexec on Windows, `installer` for a macOS .pkg, dpkg/rpm for
// Linux packages, or an atomic executable self-replace + re-exec for a bare
// binary/AppImage. The manifest URL is configured per-install; empty disables
// auto-update.
//
// On Linux a configured .../latest.json is read as the package's own manifest
// beside it (platform.go).
//
// Manifest format (JSON) — the url's file extension selects the install method:
//
//	{ "version": "1.2.0",
//	  "url": "https://.../OpenIDX-1.2.0.msi",   // or .pkg/.deb/.rpm/.AppImage/bare
//	  "sha256": "<64 hex chars>",
//	  "signature": "<base64 RSA PKCS#1 v1.5 over SHA-256>" }
//
// WHAT IS VERIFIED. Two independent things, and it took two rounds to get both:
//
//   - the ARTIFACT, against the SHA-256 the manifest pins. Mandatory. It used
//     to be optional — `if wantSHA != ""` — so a manifest that omitted sha256
//     installed an unverified artifact; a control the checked input can switch
//     off is not a control. Both URLs must also be https (loopback excepted,
//     see requireSecureURL), since over plain http the digest is rewritten
//     along with the artifact and protects nothing.
//
//   - the MANIFEST, against the pinned release publisher (see trust.go).
//     Mandatory. The digest alone could never say anything about WHO chose the
//     artifact, because the same document supplies the url and the digest that
//     matches it; the doc comment here used to record that as the next step.
//     It is done: Fetch refuses a manifest this agent's trusted publisher did
//     not sign, before a byte is downloaded.
//
// The order matters. Signature first, on the small document, over the network
// path an attacker most easily controls; then the download, whose digest is now
// a claim by a publisher rather than by whoever answered the request.
package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/openidx/openidx/agent/internal/plugin"
	"github.com/openidx/openidx/agent/internal/transport"
)

// maxArtifactBytes caps a download. The digest catches a substituted artifact,
// but only after it has been written: without a ceiling, a manifest pointing at
// an endless response fills the disk of every machine that polls it, and the
// agent runs on endpoints rather than servers. Generous by two orders of
// magnitude over the ~50 MB the real installers weigh.
const maxArtifactBytes = 1 << 30 // 1 GiB

// DefaultManifestURL is the official release channel, stamped into release
// builds with -ldflags "-X …/updater.DefaultManifestURL=…" (see
// windows-client-build.yml). An enrolment that is given no manifest URL records
// this one, so a device enrolled from the console's link updates itself like
// one installed with UPDATE_MANIFEST_URL. Empty in a development build, which
// therefore never replaces itself with a published release.
var DefaultManifestURL string

// Manifest describes the latest published release.
//
// Every field but Signature is covered by Signature (see signingInput); adding
// one without covering it fails TestTheSignatureCoversEveryManifestField,
// because a field outside the signature is a field an attacker can choose.
type Manifest struct {
	Version string `json:"version"`
	URL     string `json:"url"`
	SHA256  string `json:"sha256"`
	// Signature is base64 RSASSA-PKCS1-v1_5 over SHA-256 of signingInput,
	// made by the pinned release publisher. Verified by Verify, which Fetch
	// calls before returning; there is no path that returns an unverified
	// manifest.
	//
	// It does not cover Expires. Agents released before Expires existed read only this one; this
	// agent accepts it alone only for a version the server named (fetch).
	Signature string `json:"signature"`
	// Expires is when this manifest stops being an answer to "what is the
	// newest version", RFC 3339 in UTC. Without it, whoever controls the feed
	// could keep serving an old, correctly signed manifest and hold a fleet on
	// a version with a known defect.
	Expires string `json:"expires"`
	// SignatureV2 is Signature's scheme over signingInputV2: every field
	// above but Signature.
	SignatureV2 string `json:"signature_v2"`
}

// requireSecureURL rejects a URL this package must not fetch from.
//
// https, or http to a loopback address. The loopback exception is not a
// weakening: an attacker who can serve 127.0.0.1 is already running code on the
// machine and does not need the updater. It is there because the tests and a
// local artifact server need it, and an exception that is written down is safer
// than one improvised later.
func requireSecureURL(what, raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%s is not a URL: %w", what, err)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		host := u.Hostname()
		if host == "localhost" || host == "127.0.0.1" || host == "::1" {
			return nil
		}
		return fmt.Errorf("%s uses http://%s: the digest that protects the download "+
			"travels in the same channel, so plain http protects nothing. Use https", what, host)
	default:
		return fmt.Errorf("%s uses scheme %q; only https (or http to loopback) is fetched", what, u.Scheme)
	}
}

// validDigest reports whether s is a 64-character hex SHA-256.
//
// Shape-checked rather than merely non-empty: "sha256": "TODO" is not a digest,
// and comparing it against the real one would fail with a confusing mismatch
// instead of naming the manifest as malformed.
func validDigest(s string) bool {
	if len(s) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// Fetch retrieves, parses, validates and VERIFIES the version manifest. A
// manifest that does not pin a digest, that points anywhere this package will
// not fetch from, or that the trusted publisher did not sign, is rejected here
// — before anything is downloaded — so the refusal names the manifest rather
// than surfacing later as a failed install.
//
// trust is a required parameter and its zero value trusts nobody: a caller that
// has no anchor to offer gets a refusal, never a pass. See trust.go.
func Fetch(ctx context.Context, manifestURL string, trust Trust) (*Manifest, error) {
	return fetch(ctx, manifestURL, trust, "")
}

// fetch is Fetch, for a version the server named when pinned is not empty. A
// manifest for exactly that version is accepted on its first signature and
// whatever its age: the server chose the version over its own channel, so an
// old manifest is not a way to hold the device back, and a pin may name a
// release from before manifests expired.
func fetch(ctx context.Context, manifestURL string, trust Trust, pinned string) (*Manifest, error) {
	if err := requireSecureURL("manifest URL", manifestURL); err != nil {
		return nil, err
	}
	host := thisPlatform()
	manifestURL = manifestURLFor(manifestURL, host)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, manifestURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := transport.HTTPClient(0).Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch manifest: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("manifest returned %d", resp.StatusCode)
	}
	var m Manifest
	if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
		return nil, fmt.Errorf("decode manifest: %w", err)
	}
	if m.Version == "" || m.URL == "" {
		return nil, fmt.Errorf("manifest missing version/url")
	}
	if err := requireSecureURL("artifact URL", m.URL); err != nil {
		return nil, err
	}
	if !validDigest(strings.TrimSpace(m.SHA256)) {
		return nil, fmt.Errorf("manifest does not pin a valid sha256 (got %q): "+
			"the digest is what makes the downloaded installer safe to run, and this "+
			"agent will not install an artifact it cannot verify", m.SHA256)
	}
	m.SHA256 = strings.TrimSpace(m.SHA256)
	// The signature is checked LAST of the manifest's properties but BEFORE the
	// caller sees the manifest at all: the shape checks above produce precise
	// errors about a malformed document, and this one answers the different
	// question of whether the document is ours.
	verify := Verify
	if pinned != "" && sameVersion(m.Version, pinned) {
		verify = verifyPinned
	}
	if err := verify(&m, trust); err != nil {
		return nil, fmt.Errorf("manifest at %s: %w", manifestURL, err)
	}
	if err := checkArtifactPlatform(manifestURL, m.URL, host); err != nil {
		return nil, fmt.Errorf("manifest at %s: %w", manifestURL, err)
	}
	return &m, nil
}

// Newer reports whether candidate is a strictly higher version than current.
// A non-numeric current (e.g. "dev") is always considered older.
//
// Versions are X.Y.Z, optionally with a suffix after the first '-':
//   - all digits ("1.0.0-91", a development build counter): an extra numeric
//     segment, so it sorts after 1.0.0 and 1.0.0-92 after 1.0.0-91;
//   - anything else ("0.6.0-beta.1"): a pre-release, which sorts BEFORE its
//     release, so 0.6.0 replaces 0.6.0-beta.1 and beta.2 replaces beta.1.
//     Comparing the numbers alone made 0.6.0-beta.1 equal to 0.6.0, and a
//     device on the beta never took the stable release.
func Newer(current, candidate string) bool {
	if current == "dev" || current == "" {
		return true
	}
	return compareVersions(candidate, current) > 0
}

func compareVersions(a, b string) int {
	ac, ap := splitVersion(a)
	bc, bp := splitVersion(b)
	if c := compare(ac, bc); c != 0 {
		return c
	}
	switch {
	case ap == "" && bp == "":
		return 0
	case ap == "":
		return 1 // a release is newer than its pre-release
	case bp == "":
		return -1
	}
	return comparePrerelease(ap, bp)
}

// splitVersion returns the numeric core and the pre-release suffix ("" for
// none). A purely numeric suffix is a build counter and joins the core.
func splitVersion(v string) ([]int, string) {
	core, pre, _ := strings.Cut(v, "-")
	nums := segments(core)
	if pre != "" && allDigits(pre) {
		nums = append(nums, segments(pre)...)
		pre = ""
	}
	return nums, pre
}

// comparePrerelease orders dot-separated identifiers as semver does: numeric
// ones numerically and below alphanumeric ones, shorter lists first on a tie.
func comparePrerelease(a, b string) int {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(as) && i < len(bs); i++ {
		x, y := as[i], bs[i]
		xn, yn := allDigits(x), allDigits(y)
		switch {
		case xn && yn:
			if c := compare(segments(x), segments(y)); c != 0 {
				return c
			}
		case xn:
			return -1
		case yn:
			return 1
		default:
			if c := strings.Compare(x, y); c != 0 {
				return c
			}
		}
	}
	return compare([]int{len(as)}, []int{len(bs)})
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, ch := range s {
		if ch < '0' || ch > '9' {
			return false
		}
	}
	return true
}

func segments(v string) []int {
	parts := strings.FieldsFunc(v, func(r rune) bool { return r == '.' || r == '-' })
	nums := make([]int, 0, len(parts))
	for _, p := range parts {
		n, ok := 0, len(p) > 0
		for _, ch := range p {
			if ch < '0' || ch > '9' {
				ok = false
				break
			}
			n = n*10 + int(ch-'0')
		}
		if !ok {
			break
		}
		nums = append(nums, n)
	}
	return nums
}

func compare(a, b []int) int {
	max := len(a)
	if len(b) > max {
		max = len(b)
	}
	for i := 0; i < max; i++ {
		var av, bv int
		if i < len(a) {
			av = a[i]
		}
		if i < len(b) {
			bv = b[i]
		}
		if av != bv {
			if av < bv {
				return -1
			}
			return 1
		}
	}
	return 0
}

// artifactExt returns the download URL's file extension (lowercased, with the
// leading dot), which selects the install method. Query/fragment suffixes are
// stripped first; a URL with no extension yields ".bin" (treated as a bare
// binary for self-replace).
func artifactExt(url string) string {
	u := url
	if i := strings.IndexAny(u, "?#"); i >= 0 {
		u = u[:i]
	}
	ext := strings.ToLower(filepath.Ext(u))
	if ext == "" {
		return ".bin"
	}
	return ext
}

// downloadVerified downloads artifactURL to a file under dir and verifies its
// SHA-256 against wantSHA. Returns the file's path (caller removes it).
//
// There is no path through this function that returns a file it did not verify.
// An empty or malformed wantSHA is refused rather than treated as "no digest
// requested" — Fetch already rejects such a manifest, and a second caller that
// forgot to must fail here rather than hand an unchecked installer to msiexec.
//
// dir must be one only this process's account (and administrators) can write;
// see privateDir. The file's name is random, so nobody can place a file where
// the download will land.
func downloadVerified(ctx context.Context, dir, artifactURL, wantSHA string) (string, error) {
	wantSHA = strings.TrimSpace(wantSHA)
	if !validDigest(wantSHA) {
		return "", fmt.Errorf("refusing to download %s without a valid sha256 to check it against", artifactURL)
	}
	if err := requireSecureURL("artifact URL", artifactURL); err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, artifactURL, nil)
	if err != nil {
		return "", err
	}
	resp, err := transport.HTTPClient(0).Do(req)
	if err != nil {
		return "", fmt.Errorf("download: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download returned %d", resp.StatusCode)
	}

	f, err := os.CreateTemp(dir, "openidx-update-*"+artifactExt(artifactURL))
	if err != nil {
		return "", err
	}
	h := sha256.New()
	// One byte past the cap so a response that reaches it is reported as too
	// large rather than silently truncated into a digest mismatch, which would
	// name the wrong cause.
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, maxArtifactBytes+1))
	f.Close()
	if err != nil {
		os.Remove(f.Name())
		return "", err
	}
	if n > maxArtifactBytes {
		os.Remove(f.Name())
		return "", fmt.Errorf("artifact exceeds %d bytes; refusing to fill the disk", maxArtifactBytes)
	}

	got := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(got, wantSHA) {
		os.Remove(f.Name())
		return "", fmt.Errorf("checksum mismatch: got %s want %s", got, wantSHA)
	}
	return f.Name(), nil
}

// CheckAndApply fetches the manifest, verifies the trusted publisher signed it,
// and if it advertises a newer version than currentVersion, downloads the
// artifact, verifies its digest, and applies it with the platform installer.
// Returns whether an update was applied and the new version. Every refusal above
// — an http URL, a missing or malformed digest, an unsigned or wrongly-signed
// manifest, a digest mismatch — reaches the caller as an error and installs
// nothing.
func CheckAndApply(ctx context.Context, manifestURL, currentVersion string, trust Trust) (applied bool, newVersion string, err error) {
	m, err := Fetch(ctx, manifestURL, trust)
	if err != nil {
		return false, "", err
	}
	if !Newer(currentVersion, m.Version) {
		return false, m.Version, nil
	}
	dir, err := privateDir()
	if err != nil {
		return false, m.Version, err
	}
	path, err := downloadVerified(ctx, dir, m.URL, m.SHA256)
	if err != nil {
		return false, m.Version, err
	}
	// The artifact is applied from the path it was verified at, after a second
	// digest check. It used to be renamed to a predictable path under the temp
	// directory first, with the rename's error discarded: a file placed there
	// in advance by anyone who could write the temp directory (every user, for
	// C:\Windows\Temp) made the rename fail silently, and msiexec then ran that
	// file as SYSTEM. The directory is private now and the name is random, and
	// the re-check closes the window between the download and the install.
	verifyHook(path)
	if err := verifyFile(path, m.SHA256); err != nil {
		os.Remove(path)
		return false, m.Version, err
	}
	if err := applyFn(path); err != nil {
		return false, m.Version, err
	}
	return true, m.Version, nil
}

// applyFn is apply, swapped in tests that must not run an installer.
var applyFn = apply

// verifyHook runs between the download and the second digest check. It does
// nothing outside tests, which use it to stand in for a file rewritten in
// that window.
var verifyHook = func(string) {}

// verifyFile re-reads path and compares its SHA-256 to wantSHA.
func verifyFile(path, wantSHA string) error {
	f, err := os.Open(path) //nolint:gosec // path is the file this package just downloaded into its private directory
	if err != nil {
		return fmt.Errorf("re-open artifact: %w", err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return fmt.Errorf("re-read artifact: %w", err)
	}
	if got := hex.EncodeToString(h.Sum(nil)); !strings.EqualFold(got, strings.TrimSpace(wantSHA)) {
		return fmt.Errorf("artifact changed between download and install: got %s want %s", got, wantSHA)
	}
	return nil
}

// privateDir is the directory downloads land in: a subdirectory of the temp
// directory (TMPDIR, which the packaged update unit sets) that only this
// process's account and administrators can write.
// It is created if missing and its permissions are set every time; a
// directory that cannot be made private, or that somebody else owns, is
// refused, because a download placed where another account can replace it is
// not a verified download.
func privateDir() (string, error) {
	dir := filepath.Join(os.TempDir(), "openidx-updates")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create update directory: %w", err)
	}
	if err := makePrivate(dir); err != nil {
		return "", fmt.Errorf("make %s private: %w", dir, err)
	}
	if err := plugin.CheckTrustedPath(dir); err != nil {
		return "", fmt.Errorf("refusing to download into %s: %w", dir, err)
	}
	return dir, nil
}
