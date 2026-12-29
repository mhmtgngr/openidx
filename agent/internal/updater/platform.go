package updater

import (
	"fmt"
	"net/url"
	"os/exec"
	"path"
	"runtime"
	"strings"
)

// Which manifest and which artifact are this machine's.
//
// A release's latest.json names the Windows installer. Each Linux package has
// a manifest of its own beside it, in the same format and signed the same way:
// latest-linux-<goarch>-<deb|rpm>.json (scripts/linux-agent-manifests.sh).

// platform is what a manifest's artifact has to be for: the operating system,
// the architecture, and on Linux the package format ("" when the machine has
// neither package manager).
type platform struct{ goos, goarch, format string }

// thisPlatform is the running machine, swapped in tests.
var thisPlatform = func() platform {
	p := platform{goos: runtime.GOOS, goarch: runtime.GOARCH}
	if p.goos == "linux" {
		p.format = packageFormat(exec.LookPath)
	}
	return p
}

// packageFormat picks the format as packaging/install.sh does: deb where dpkg
// and apt-get are, else rpm where rpm and dnf, yum or zypper are.
func packageFormat(look func(string) (string, error)) string {
	has := func(name string) bool { _, err := look(name); return err == nil }
	switch {
	case has("dpkg") && has("apt-get"):
		return "deb"
	case has("rpm") && (has("dnf") || has("yum") || has("zypper")):
		return "rpm"
	}
	return ""
}

// linuxPackageSuffix is how nfpm ends the file name of a package.
var linuxPackageSuffix = map[string]string{
	"amd64/deb": "_amd64.deb",
	"arm64/deb": "_arm64.deb",
	"amd64/rpm": ".x86_64.rpm",
	"arm64/rpm": ".aarch64.rpm",
}

const linuxManifestPrefix = "latest-linux-"

// manifestURLFor is the manifest a machine reads when configured with raw: on
// Linux, the package's own manifest beside latest.json. A URL that does not
// end in latest.json, and every URL on another system or on a machine no
// package is published for, is used as it is.
func manifestURLFor(raw string, p platform) string {
	if p.goos != "linux" || linuxPackageSuffix[p.goarch+"/"+p.format] == "" {
		return raw
	}
	u, err := url.Parse(raw)
	if err != nil || path.Base(u.Path) != "latest.json" {
		return raw
	}
	name := linuxManifestPrefix + p.goarch + "-" + p.format + ".json"
	u.Path = strings.TrimSuffix(u.Path, "latest.json") + name
	if u.RawPath != "" {
		u.RawPath = strings.TrimSuffix(u.RawPath, "latest.json") + name
	}
	return u.String()
}

// checkArtifactPlatform refuses a manifest whose artifact is for another
// platform. The signature says who wrote a manifest, not which of the
// publisher's manifests is being served under this name.
//
// A manifest read under a package manifest's name must name the package of
// this format and architecture. Under any other name, a Linux package for
// another machine is refused: on every other system (macOS would put the file
// in place of its executable, Windows hand it to msiexec), and on Linux when
// the name says another architecture or format.
func checkArtifactPlatform(manifestURL, artifactURL string, p platform) error {
	mu, err := url.Parse(manifestURL)
	if err != nil {
		return err
	}
	au, err := url.Parse(artifactURL)
	if err != nil {
		return err
	}
	name := path.Base(au.Path)
	refused := fmt.Errorf("the manifest names %q, which is not the agent package for this machine "+
		"(%s/%s, package format %q)", name, p.goos, p.goarch, p.format)
	if p.goos != "linux" {
		if ext := artifactExt(name); ext == ".deb" || ext == ".rpm" {
			return refused
		}
		return nil
	}
	if strings.HasPrefix(path.Base(mu.Path), linuxManifestPrefix) {
		suffix := linuxPackageSuffix[p.goarch+"/"+p.format]
		if suffix == "" || !strings.HasPrefix(name, "openidx-agent") || !strings.HasSuffix(name, suffix) {
			return refused
		}
		return nil
	}
	for target, suffix := range linuxPackageSuffix {
		arch, format, _ := strings.Cut(target, "/")
		if strings.HasSuffix(name, suffix) && (arch != p.goarch || (p.format != "" && format != p.format)) {
			return refused
		}
	}
	return nil
}
