#!/usr/bin/env bash
# Guard: the Windows agent can be released, and installed agents can find it.
#
# WHY: two defects kept every agent fix of September and October 2026 away from
# the machines it was for.
#
#   1. The agent was released only by pushing an agent-v* tag, and a session
#      whose git credential is scoped to branches gets 403 on refs/tags/*. So
#      the agent went unreleased for eleven weeks while its fixes merged:
#      agent-v0.2.9 (2026-07-20) stayed the newest MSI anyone could install.
#   2. Every default pointed at releases/latest/download/: the MSI's suggested
#      update_manifest_url, the install script's fallbacks, the docs. GitHub's
#      "latest" is the newest release of ANY kind, and the server is released far
#      more often than the agent, so that URL named a server release with no
#      latest.json and no MSI. Every agent's update check answered 404, and the
#      unstamped install script downloaded nothing.
#
# So this checks that:
#   a. windows-client-build.yml can be dispatched as a release, creates the
#      tag it publishes, and publishes under that tag rather than the ref;
#   b. an agent release never takes "latest" from the server line;
#   c. each release replaces the assets of the agent-latest channel release;
#   d. release builds carry that channel as their default manifest URL;
#   e. nothing under agent/ or in the workflow points a URL at
#      releases/latest/download again;
#   f. the published install script carries no enrollment token. The repository
#      is public, so its release assets are too, and agent-v0.3.0 shipped a
#      reusable token stamped from a repository variable: anyone who downloaded
#      the script could enrol a machine into the organization.
#
#   i. a release publishes SHA256SUMS, its cosign signature and provenance, on
#      the release and on the channel, and install.sh and the PowerShell
#      installers still check a download against them.
#
#   h. only a release reads the signing key, in the release-signing environment.
#      The package repository's key is read by package-repo only, a release job
#      in the same environment; build-msi asks only whether there is one.
#      The code-signing key is in the env of the signing steps alone, each of
#      which removes the key file it writes, and no third-party tool is
#      installed once the first of them has run. A signing step loads no
#      PowerShell profile (pwsh -NoProfile) and no BASH_ENV, which an earlier
#      install could have written.
#   k. what is downloaded into a release is pinned: nfpm by SHA-256, the
#      Chocolatey packages by version.
#   g. install/upgrade/uninstall smoke jobs (msi-smoke, nfpm-smoke on
#      debian:bookworm and rockylinux:9) still gate the packages.
#
#   j. a release signs a manifest for each Linux package and publishes them on
#      the release and on the channel, the monthly refresh signs those again,
#      and the Linux builds of a release carry the channel URL.
#
# Usage: check-agent-release.sh [--enforce]   (non-zero on a finding either way)
#        check-agent-release.sh --manifest latest.json [--version X.Y.Z]
#          validates a published, versioned latest.json: semver version (equal
#          to --version when given), an https URL under releases/download/
#          agent-v<version>/ naming OpenIDX-<version>.msi, a 64-hex sha256 and
#          a non-empty base64 signature, plus an expiry in the future and the
#          signature_v2 that covers it. A file named
#          latest-linux-<goarch>-<deb|rpm>.json must name that package instead.
#
# OPENIDX_REPO_ROOT overrides the repository root (used by the .test.sh).
set -euo pipefail

if [ "${1:-}" = "--manifest" ]; then
  mf="${2:-}"; want="${4:-}"
  [ "${3:-}" = "--version" ] || want=""
  [ -f "$mf" ] || { echo "check-agent-release: no manifest at '$mf'" >&2; exit 1; }
  bad=0
  base="$(basename "$mf")"
  m() { echo "check-agent-release: $base: $1" >&2; bad=1; }
  # PowerShell writes UTF-8 with a BOM; strip it before parsing.
  json="$(sed '1s/^\xEF\xBB\xBF//' "$mf")"
  field() { python3 -c 'import json,sys; print(json.loads(sys.stdin.read()).get(sys.argv[1],""))' "$1" <<<"$json" 2>/dev/null || true; }
  python3 -c 'import json,sys; json.loads(sys.stdin.read())' <<<"$json" 2>/dev/null || { m "not JSON"; exit 1; }
  v="$(field version)"; u="$(field url)"; h="$(field sha256)"; sg="$(field signature)"
  ex="$(field expires)"; s2="$(field signature_v2)"
  # X.Y.Z, or a pre-release X.Y.Z-beta.N that feeds the agent-beta channel.
  [[ "$v" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?$ ]] || m "version '$v' is not X.Y.Z or X.Y.Z-pre"
  [ -z "$want" ] || [ "$v" = "$want" ] || m "version is $v, release is $want"
  asset="OpenIDX-${v//./\\.}\.msi" what="OpenIDX-$v.msi"
  case "$base" in
  latest-linux-amd64-deb.json) asset='openidx-agent[A-Za-z0-9._-]+_amd64\.deb' what='amd64 .deb' ;;
  latest-linux-arm64-deb.json) asset='openidx-agent[A-Za-z0-9._-]+_arm64\.deb' what='arm64 .deb' ;;
  latest-linux-amd64-rpm.json) asset='openidx-agent[A-Za-z0-9._-]+\.x86_64\.rpm' what='x86_64 .rpm' ;;
  latest-linux-arm64-rpm.json) asset='openidx-agent[A-Za-z0-9._-]+\.aarch64\.rpm' what='aarch64 .rpm' ;;
  esac
  [[ "$u" =~ ^https://[^/]+/.+/releases/download/agent-v${v//./\\.}/${asset}$ ]] ||
    m "url '$u' is not the versioned agent-v$v/$what asset (never releases/latest)"
  [[ "$h" =~ ^[0-9a-f]{64}$ ]] || m "sha256 '$h' is not 64 lowercase hex"
  { [ -n "$sg" ] && base64 -d >/dev/null 2>&1 <<<"$sg"; } || m "signature is missing or not base64"
  { [ -n "$s2" ] && base64 -d >/dev/null 2>&1 <<<"$s2"; } || m "signature_v2 is missing or not base64; agents refuse the manifest"
  { [[ "$ex" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ ]] && [[ "$ex" > "$(date -u +%Y-%m-%dT%H:%M:%SZ)" ]]; } ||
    m "expires '$ex' is not a future UTC time"
  [ "$bad" -eq 0 ] && echo "check-agent-release: $base ok ($v)"
  exit "$bad"
fi

ROOT="${OPENIDX_REPO_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
wf="$ROOT/.github/workflows/windows-client-build.yml"

fail=0
finding() {
  printf 'check-agent-release: %s\n' "$1" >&2
  fail=1
}

if [ ! -f "$wf" ]; then
  finding "no workflow at $wf"
  exit 1
fi
body="$(cat "$wf")"

# a. Dispatchable as a release, creating its own tag, publishing under it.
grep -qE '^      release:$' <<<"$body" ||
  finding "windows-client-build.yml takes no 'release' dispatch input, so only a pushed agent-v* tag can release the agent"
grep -qF 'tag="agent-v$INPUT_VERSION"' <<<"$body" ||
  finding "the dispatched release does not name its agent-v<version> tag"
grep -qF 'tag_name: ${{ steps.ver.outputs.tag }}' <<<"$body" ||
  finding "the release is not published under the resolved tag; on a dispatch github.ref_name is the branch"
grep -qF 'GH_REF_NAME: ${{ github.ref_name }}' <<<"$body" &&
  finding "a release step still reads github.ref_name, which on a dispatch names the branch, not the tag"

# b. Never "latest".
grep -qE '^ +make_latest: false$' <<<"$body" ||
  finding "agent releases are not published with make_latest: false, so each one would take 'latest' from the server line"

# c. The channel.
grep -qE '^ +AGENT_CHANNEL: agent-latest$' <<<"$body" ||
  finding "the workflow names no agent-latest release channel"
grep -qF 'gh release upload "$AGENT_CHANNEL" --clobber' <<<"$body" ||
  finding "a release does not replace the agent-latest channel's assets, so agents polling it never see it"
# Every line of that upload but its last ends in a backslash. One missing ran
# the next file name as a command (agent-v0.6.0-beta.2: "Uninstall-OpenIDXAgent.ps1:
# syntax error") after the versioned release was out but before the channel moved.
# A dist/ line without a trailing backslash followed by another dist/ line is
# exactly that break.
if awk '/gh release upload "\$AGENT_CHANNEL" --clobber/{f=1;next}
        f && /^[[:space:]]+dist\//{ if (prev_open) bad=1; prev_open = ($0 !~ /\\[[:space:]]*$/); next }
        f{exit}
        END{exit bad?0:1}' <<<"$body"; then
  finding "the agent channel upload breaks its line continuation: a file is run as a command"
fi

# d. Release builds know their channel. They are stamped with
# AGENT_STAMP_MANIFEST: the box mirror when the repo variable
# AGENT_CHANNEL_MANIFEST names one, else the GitHub channel.
grep -qE '^ +AGENT_STAMP_MANIFEST: \$\{\{ vars\.AGENT_CHANNEL_MANIFEST \|\| ' <<<"$body" ||
  finding "AGENT_STAMP_MANIFEST is not the repo variable falling back to the GitHub channel"
grep -qF 'updater.DefaultManifestURL=$AGENT_STAMP_MANIFEST' <<<"$body" ||
  finding "release builds are not stamped with the channel, so a device enrolled from the console's link never updates"
grep -qF 'DefaultManifestURL=$AGENT_STAMP_MANIFEST' <<<"$(grep -A3 'CHANNEL_ARG=(' "$wf" || true)" ||
  finding "the release MSI does not default UPDATE_MANIFEST_URL to the channel"

# i. Checksums, their signature and provenance; and the installers read them.
grep -qF '> dist/SHA256SUMS' <<<"$body" ||
  finding "the release writes no SHA256SUMS, so the installers refuse every package of it"
grep -qF 'cosign sign-blob --yes' <<<"$body" ||
  finding "SHA256SUMS is not signed"
grep -qF 'cosign attest-blob --yes --type slsaprovenance1' <<<"$body" ||
  finding "the release attests no provenance"
grep -qE '^      id-token: write' <<<"$body" ||
  finding "the release job has no id-token permission, so keyless signing fails"
release_files="$(awk '/^      - name: Publish release$/{f=1;next} f&&/^      - name:/{exit} f' <<<"$body")"
channel="$(awk '/gh release upload "\$AGENT_CHANNEL" --clobber/{f=1;print;next} f&&/^[[:space:]]+dist\//{print;next} f{exit}' <<<"$body")"
for a in SHA256SUMS SHA256SUMS.sig SHA256SUMS.pem install.sh; do
  grep -qE "^ +dist/${a//./\\.}$" <<<"$release_files" || finding "the release does not publish dist/$a"
  grep -qE "(^| )dist/${a//./\\.}( |$)" <<<"$channel" || finding "the agent channel is not given dist/$a"
done
grep -qE '^ +dist/provenance/\*\.sigstore\.json$' <<<"$release_files" ||
  finding "the release does not publish the provenance bundles"
grep -qF 'cosign verify-blob' "$ROOT/agent/packaging/install.sh" 2>/dev/null &&
  grep -qF '[ "$got" = "$listed" ] ||' "$ROOT/agent/packaging/install.sh" ||
  finding "install.sh no longer checks its download against SHA256SUMS and its signature"
for s in Install-OpenIDXAgent.ps1 trust-and-install-openidx-agent.ps1; do
  grep -qE '^ +Assert-ReleaseChecksum -File \$msi ' "$ROOT/agent/scripts/$s" 2>/dev/null ||
    finding "$s no longer checks its download against SHA256SUMS"
done

# j. The Linux packages have manifests of their own.
grep -qF 'bash scripts/linux-agent-manifests.sh ' <<<"$body" ||
  finding "the release writes no manifest for the Linux packages, so no Linux agent learns of it"
grep -qE '^ +dist/latest-linux-\*\.json$' <<<"$release_files" ||
  finding "the release does not publish dist/latest-linux-*.json"
grep -qE '(^| )dist/latest-linux-\*\.json( |$)' <<<"$channel" ||
  finding "the agent channel is not given dist/latest-linux-*.json"
grep -qF 'latest.json | latest-linux-*.json) ;;' "$ROOT/.github/workflows/agent-channel-refresh.yml" 2>/dev/null ||
  finding "the monthly refresh does not sign the Linux manifests again, so they expire"
grep -qF 'UPDATE_MANIFEST_URL="$UPDATE_MANIFEST_URL"' <<<"$body" ||
  finding "the Linux builds are not given the channel URL, so a packaged agent knows of no release"

refresh="$ROOT/.github/workflows/agent-channel-refresh.yml"
grep -qF 'bash scripts/newest-agent-release.sh "$channel"' "$refresh" 2>/dev/null &&
  grep -qF 'agent/packaging/openidx-codesign.cer 90 "$newest"' "$refresh" ||
  finding "the monthly refresh does not hold a channel to its newest release, so an old manifest can be renewed"

# Only a release reads the signing key, in the release-signing environment.
gate="(startsWith(github.ref, 'refs/tags/agent-v') || (github.event_name == 'workflow_dispatch' && inputs.release))"
grep -qF "environment: \${{ $gate && 'release-signing' || '' }}" <<<"$body" ||
  finding "a release does not run in the release-signing environment, so nobody approves the use of the key"
while IFS= read -r l; do
  grep -qF "$gate && secrets." <<<"$l" ||
    finding "a build that is not a release reads the signing key: ${l#"${l%%[![:space:]]*}"}"
done < <(grep -E 'secrets\.WINDOWS_CERT_' <<<"$body" || true)

repojob="$(awk '/^  package-repo:$/{f=1;next} f&&/^  [a-z#]/{exit} f' "$wf")"
grep -qxF "    if: $gate && needs.build-msi.outputs.repo_key == 'true'" <<<"$repojob" ||
  finding "package-repo is not limited to releases with a repository key"
grep -qxF "    environment: release-signing" <<<"$repojob" ||
  finding "package-repo does not run in the release-signing environment, so nobody approves the use of the key"
reads="$(grep -F 'secrets.AGENT_REPO_GPG_' "$wf" | grep -vxF "      repo_key: \${{ secrets.AGENT_REPO_GPG_KEY != '' }}" || true)"
[ "$reads" = "$(grep -F 'secrets.AGENT_REPO_GPG_' <<<"$repojob" || true)" ] ||
  finding "a job other than package-repo reads the package repository's signing key"

# Every step of a job sees the job's env, so the key and its password are only
# ever in a step's own, and a step that writes cert.pfx removes it again.
grep -qE '^      WINDOWS_CERT_(PFX_BASE64|PASSWORD):' <<<"$body" &&
  finding "the signing key is in a job-level env, where third-party installers and tests read it"
msijob="$(awk '/^  build-msi:$/{f=1;next} f&&/^  [a-z#]/{exit} f' "$wf")"
problem="$(awk -v noprofileshell="        shell: pwsh -NoProfile -command \". '{0}'\"" -v emptyenv="          BASH_ENV: ''" '
  function done_step() {
    if (writes && !removes) print "the step \"" step "\" leaves cert.pfx on disk for later steps"
    if (signs && !noprofile && !(bash && noenv))
      print "the step \"" step "\" has the signing key and runs a profile or BASH_ENV an earlier step could write"
    writes = removes = signs = noprofile = bash = noenv = 0
  }
  /^      - / { done_step(); step = $0; sub(/^      - (name: )?/, "", step) }
  /^          WINDOWS_CERT_(PFX_BASE64|PASSWORD): .*secrets\./ { keyed = signs = 1 }
  $0 == noprofileshell { noprofile = 1 }
  /^        shell: bash$/ { bash = 1 }
  $0 == emptyenv { noenv = 1 }
  /WriteAllBytes\(\$pfxPath|>"\$pfx"/ { writes = 1 }
  /Remove-Item \$pfxPath|trap .*rm -f .*"\$pfx"/ { removes = 1 }
  keyed && /^[^#]*(choco install|vcpkg" install|dotnet tool install|wix extension add|uses: sigstore\/)/ {
    print "the step \"" step "\" installs a third-party tool after a step was given the signing key" }
  END { done_step() }
' <<<"$msijob")"
while IFS= read -r l; do
  [ -z "$l" ] || finding "$l"
done <<<"$problem"

# k. Pinned downloads.
grep -qE "^ +NFPM_SHA256: '[0-9a-f]{64}'$" <<<"$body" &&
  grep -qF 'echo "$NFPM_SHA256  /tmp/nfpm.tar.gz" | sha256sum -c -' <<<"$body" ||
  finding "nfpm is unpacked without checking its pinned SHA-256, and what it writes is signed as a release"
if grep -E '^ +choco install' <<<"$body" | grep -qvE 'choco install -y [a-z0-9.-]+ --version [0-9][0-9A-Za-z.-]*$'; then
  finding "a Chocolatey package is installed without one pinned version"
fi

# e. No URL at releases/latest/download for the agent.
if hits=$(grep -rnE 'https://github\.com/[^[:space:]"]*/releases/latest/download/' \
            "$ROOT/agent" "$wf" 2>/dev/null); then
  while IFS= read -r h; do
    finding "points at releases/latest/download, which is a server release: ${h#"$ROOT"/}"
  done <<<"$hits"
fi

# f. No enrollment token in a published asset.
stamp="$(awk '/^      - name: Stamp install script$/{f=1;print;next} f&&/^      - name:/{exit} f' "$wf")"
if [ -z "$stamp" ]; then
  finding "the workflow has no 'Stamp install script' step, so nothing shows the published script is token-free"
else
  grep -qF "Replace('__ENROLL_TOKEN__'" <<<"$stamp" &&
    finding "the install script is stamped with an enrollment token; the release asset is public"
  grep -qE '\$\{\{ *(vars|secrets)\.[A-Za-z0-9_]*TOKEN' <<<"$stamp" &&
    finding "the stamp step reads a token from vars/secrets; nothing it reads may reach a public asset"
  grep -qF 'a published script must carry no enrollment token' <<<"$stamp" ||
    finding "the stamp step no longer fails when the script's -Token default stops being the placeholder"
fi
grep -qE '^ +\[string\]\$EnrollToken +=  *"__ENROLL_TOKEN__",$' "$ROOT/agent/scripts/Install-OpenIDXAgent.ps1" ||
  finding "Install-OpenIDXAgent.ps1's -EnrollToken default is not the __ENROLL_TOKEN__ placeholder"

# g. The packages are installed, upgraded and removed before they ship.
for job in 'msi-smoke:' 'nfpm-smoke:'; do
  grep -qE "^  ${job}\$" <<<"$body" || finding "the workflow has no ${job%:} job; nothing installs the package before release"
done
grep -qF 'image: debian:bookworm' <<<"$body" || finding "nfpm-smoke does not install the .deb on debian:bookworm"
grep -qF 'image: rockylinux:9' <<<"$body" || finding "nfpm-smoke does not install the .rpm on rockylinux:9"

if [ "$fail" -eq 0 ]; then
  echo "check-agent-release: ok — the agent is releasable by dispatch, agents poll the agent-latest channel, and no token is published"
fi
exit "$fail"
