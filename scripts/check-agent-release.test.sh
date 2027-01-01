#!/usr/bin/env bash
# Self-test for check-agent-release.sh: each case undoes one half of the fix in
# a copy of the repository and asserts the guard notices.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GUARD="$ROOT/scripts/check-agent-release.sh"

pass=0; fail=0
expect() { # expect <ok|red> <name> ; tree staged in $T
  local want="$1" name="$2" out rc
  out="$(OPENIDX_REPO_ROOT="$T" bash "$GUARD" 2>&1)"; rc=$?
  if { [ "$want" = ok ] && [ $rc -eq 0 ]; } || { [ "$want" = red ] && [ $rc -ne 0 ]; }; then
    echo "  ok   $name"; pass=$((pass+1))
  else
    echo "  FAIL $name (rc=$rc, wanted $want)"; echo "$out" | sed 's/^/       /'; fail=$((fail+1))
  fi
}

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

stage() { # a pristine copy of what the guard reads
  T="$TMP/repo"; rm -rf "$T"; mkdir -p "$T/.github/workflows"
  cp "$ROOT/.github/workflows/windows-client-build.yml" "$T/.github/workflows/"
  cp "$ROOT/.github/workflows/agent-channel-refresh.yml" "$T/.github/workflows/"
  cp -r "$ROOT/agent" "$T/agent"
}
WF() { echo "$T/.github/workflows/windows-client-build.yml"; }

stage
expect ok "the real tree passes"

stage
sed -i 's/^      release:$/      unused:/' "$(WF)"
expect red "no release dispatch input"

stage
sed -i 's/tag="agent-v$INPUT_VERSION"/tag="$INPUT_VERSION"/' "$(WF)"
expect red "dispatch names no agent-v tag"

stage
sed -i 's/tag_name: ${{ steps.ver.outputs.tag }}/tag_name: ${{ github.ref_name }}/' "$(WF)"
expect red "published under the ref, not the tag"

stage
sed -i '0,/GH_REF_NAME: ${{ steps.ver.outputs.tag }}/s//GH_REF_NAME: ${{ github.ref_name }}/' "$(WF)"
expect red "a release step reads github.ref_name"

stage
sed -i 's/make_latest: false/make_latest: true/' "$(WF)"
expect red "an agent release takes latest"

stage
sed -i 's/gh release upload "$AGENT_CHANNEL" --clobber/echo skip/' "$(WF)"
expect red "the channel is not updated"

stage
sed -i 's/updater.DefaultManifestURL=$AGENT_STAMP_MANIFEST/updater.Unused=$AGENT_STAMP_MANIFEST/' "$(WF)"
expect red "release builds carry no channel"

stage
sed -i 's/(-d "DefaultManifestURL=$AGENT_STAMP_MANIFEST")/()/' "$(WF)"
expect red "the MSI does not default to the channel"

stage
sed -i 's#dist/Install-OpenIDXAgent.ps1 \\$#dist/Install-OpenIDXAgent.ps1#' "$(WF)"
expect red "the channel upload drops a line continuation"

stage
sed -i 's/AGENT_STAMP_MANIFEST: ${{ vars.AGENT_CHANNEL_MANIFEST || /AGENT_STAMP_MANIFEST: ${{ /' "$(WF)"
expect red "the stamp ignores the box mirror variable"

stage
sed -i 's#releases/download/agent-latest/latest.json#releases/latest/download/latest.json#' "$T/agent/scripts/Install-OpenIDXAgent.ps1"
expect red "the install script points at releases/latest again"

stage
sed -i "s/\$src.Replace('__SERVER_URL__', \$server)/\$src.Replace('__ENROLL_TOKEN__', \$env:T).Replace('__SERVER_URL__', \$server)/" "$(WF)"
expect red "the install script is stamped with a token again"

stage
sed -i 's/^          DEFAULT_SERVER_IP: ${{ vars.AGENT_DEFAULT_SERVER_IP }}$/&\n          DEFAULT_ENROLL_TOKEN: ${{ vars.AGENT_DEFAULT_ENROLL_TOKEN }}/' "$(WF)"
expect red "the stamp step reads a token variable"

stage
sed -i 's/a published script must carry no enrollment token/ok/' "$(WF)"
expect red "the stamp step no longer asserts the placeholder"

stage
sed -i 's/= "__ENROLL_TOKEN__",/= "0123456789abcdef",/' "$T/agent/scripts/Install-OpenIDXAgent.ps1"
expect red "the script's own -Token default is a literal"

stage
sed -i 's/^  msi-smoke:$/  msi-gone:/' "$(WF)"
expect red "the MSI smoke job is gone"

stage
sed -i 's/image: rockylinux:9/image: fedora:40/' "$(WF)"
expect red "nfpm-smoke no longer covers rockylinux:9"

stage
sed -i 's/WINDOWS_CERT_PFX_BASE64: ${{ .*/WINDOWS_CERT_PFX_BASE64: ${{ secrets.WINDOWS_CERT_PFX_BASE64 }}/' "$(WF)"
expect red "a pull request build reads the signing key"

stage
sed -i 's/^      SIGNING: .*/&\n      WINDOWS_CERT_PASSWORD: x/' "$(WF)"
expect red "the key is back in the job env"

stage
sed -i '/finally { Remove-Item \$pfxPath/s/Remove-Item \$pfxPath/Write-Host/' "$(WF)"
expect red "a signing step leaves cert.pfx behind"

stage
sed -i 's/trap .rm -f "$key" "$pfx". EXIT/trap "rm -f x" EXIT/' "$(WF)"
expect red "the Linux signing step leaves cert.pfx behind"

for s in 'Sign openidx-agent.exe' 'Sign MSI' 'Generate and sign latest.json'; do
  stage
  sed -i "/^      - name: $s\$/,/^        shell:/s/^        shell: .*/        shell: pwsh/" "$(WF)"
  expect red "$s loads the PowerShell profile"
done

stage
sed -i '/^          BASH_ENV: /d' "$(WF)"
expect red "the Linux signing step runs BASH_ENV"

stage
sed -i 's/^      - name: Upload artifacts$/      - name: Sign more\n        env:\n          WINDOWS_CERT_PASSWORD: ${{ (startsWith(github.ref, '"'"'refs\/tags\/agent-v'"'"') || (github.event_name == '"'"'workflow_dispatch'"'"' \&\& inputs.release)) \&\& secrets.WINDOWS_CERT_PASSWORD }}\n        run: echo\n&/' "$(WF)"
expect red "a new signing step with the default shell"

stage
sed -i 's/^      - name: Upload artifacts$/      - run: choco install -y extra --version 1.0\n&/' "$(WF)"
expect red "a third-party tool is installed after the key is used"

stage
sed -i 's/sha256sum -c -$/cat/' "$(WF)"
expect red "nfpm is not checked"

stage
sed -i 's/choco install -y mingw --version .*/choco install -y mingw/' "$(WF)"
expect red "a Chocolatey package floats"

stage
sed -i 's/openidx-codesign.cer 90 "$newest"/openidx-codesign.cer 90 "$served"/' "$T/.github/workflows/agent-channel-refresh.yml"
expect red "the refresh renews whatever the channel serves"

stage
sed -i '/^    environment: .*release-signing/d' "$(WF)"
expect red "a release runs outside the release-signing environment"

stage
sed -i "s/^    if: (\(startsWith.*\)) && needs.build-msi.outputs.repo_key == 'true'/    if: needs.build-msi.outputs.repo_key == 'true'/" "$(WF)"
expect red "package-repo runs outside a release"

stage
sed -i '/^    environment: release-signing$/d' "$(WF)"
expect red "package-repo runs outside the release-signing environment"

stage
sed -i "s/^      repo_key: .*/      repo_key: \${{ secrets.AGENT_REPO_GPG_KEY }}/" "$(WF)"
expect red "build-msi hands on the package repository's key"

stage
sed -i 's#> dist/SHA256SUMS$#> dist/sums.txt#' "$(WF)"
expect red "the release writes no SHA256SUMS"

stage
sed -i 's/cosign sign-blob --yes/echo skip/' "$(WF)"
expect red "SHA256SUMS is not signed"

stage
sed -i 's/cosign attest-blob --yes/echo skip/' "$(WF)"
expect red "no provenance"

stage
sed -i '/^      id-token: write/d' "$(WF)"
expect red "no id-token permission"

stage
sed -i '/^            dist\/SHA256SUMS.sig$/d' "$(WF)"
expect red "the signature is not published on the release"

stage
sed -i 's# dist/SHA256SUMS.pem$##' "$(WF)"
expect red "the channel gets no certificate"

stage
sed -i '/^            dist\/provenance\//d' "$(WF)"
expect red "the provenance is not published"

stage
sed -i 's/cosign verify-blob/true/' "$T/agent/packaging/install.sh"
expect red "install.sh checks no signature"

stage
sed -i 's/\[ "$got" = "$listed" \] ||/true ||/' "$T/agent/packaging/install.sh"
expect red "install.sh ignores SHA256SUMS"

for s in Install-OpenIDXAgent.ps1 trust-and-install-openidx-agent.ps1; do
  stage
  sed -i '/^ *Assert-ReleaseChecksum -File \$msi /d' "$T/agent/scripts/$s"
  expect red "$s ignores SHA256SUMS"
done

stage
sed -i 's#bash scripts/linux-agent-manifests.sh #echo #' "$(WF)"
expect red "no manifests for the Linux packages"

stage
sed -i '/^            dist\/latest-linux-\*\.json$/d' "$(WF)"
expect red "the release does not publish the Linux manifests"

stage
sed -i 's#^            dist/latest-linux-\*\.json \\$#            \\#' "$(WF)"
expect red "the channel gets no Linux manifests"

stage
sed -i 's/latest\.json | latest-linux-\*\.json)/latest.json)/' "$T/.github/workflows/agent-channel-refresh.yml"
expect red "the refresh leaves the Linux manifests to expire"

stage
sed -i 's/UPDATE_MANIFEST_URL="$UPDATE_MANIFEST_URL"/X=1/' "$(WF)"
expect red "the Linux builds carry no channel"

# --manifest mode
mexpect() { # mexpect <ok|red> <name> <json> [version]
  local want="$1" name="$2" rc
  local f="$TMP/${MNAME:-latest.json}"
  printf '%s' "$3" >"$f"
  if [ -n "${4:-}" ]; then bash "$GUARD" --manifest "$f" --version "$4" >/dev/null 2>&1; rc=$?
  else bash "$GUARD" --manifest "$f" >/dev/null 2>&1; rc=$?; fi
  if { [ "$want" = ok ] && [ $rc -eq 0 ]; } || { [ "$want" = red ] && [ $rc -ne 0 ]; }; then
    echo "  ok   $name"; pass=$((pass+1))
  else echo "  FAIL $name (rc=$rc)"; fail=$((fail+1)); fi
}
H=$(printf '%064d' 0 | tr 0 a)
GOOD='{"version":"1.2.3","url":"https://github.com/o/r/releases/download/agent-v1.2.3/OpenIDX-1.2.3.msi","sha256":"'$H'","signature":"c2ln","expires":"2999-01-01T00:00:00Z","signature_v2":"c2lnMg=="}'
mexpect ok  "a versioned latest.json passes" "$GOOD" 1.2.3
mexpect ok  "with a UTF-8 BOM" "$(printf '\357\273\277')$GOOD"
mexpect red "version differs from the release" "$GOOD" 1.2.4
mexpect red "url under releases/latest" "${GOOD/releases\/download\/agent-v1.2.3/releases\/latest\/download}"
mexpect red "url names another version" "${GOOD/OpenIDX-1.2.3.msi/OpenIDX-1.2.2.msi}"
BETA='{"version":"1.2.3-beta.1","url":"https://github.com/o/r/releases/download/agent-v1.2.3-beta.1/OpenIDX-1.2.3-beta.1.msi","sha256":"'$H'","signature":"c2ln","expires":"2999-01-01T00:00:00Z","signature_v2":"c2lnMg=="}'
mexpect ok  "a beta latest.json passes" "$BETA" 1.2.3-beta.1
mexpect red "a version with a stray suffix" "${GOOD/\"1.2.3\"/\"1.2.3-\"}"
mexpect red "short sha256" "${GOOD/$H/abc}"
mexpect red "no signature" "${GOOD/\"c2ln\"/\"\"}"
mexpect red "no signature over the expiry" "${GOOD/c2lnMg==/}"
mexpect red "no expiry" "${GOOD/2999-01-01T00:00:00Z/}"
mexpect red "an expiry in the past" "${GOOD/2999/2020}"

DEB="${GOOD/OpenIDX-1.2.3.msi/openidx-agent_1.2.3_amd64.deb}"
MNAME=latest-linux-amd64-deb.json mexpect ok  "a Linux manifest naming its package" "$DEB" 1.2.3
MNAME=latest-linux-arm64-deb.json mexpect red "a Linux manifest naming another architecture" "$DEB" 1.2.3
MNAME=latest-linux-amd64-rpm.json mexpect red "a Linux manifest naming another format" "$DEB" 1.2.3
MNAME=latest-linux-amd64-deb.json mexpect red "a Linux manifest naming the MSI" "$GOOD" 1.2.3
mexpect red "latest.json naming a Linux package" "$DEB" 1.2.3

echo "check-agent-release.test: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
