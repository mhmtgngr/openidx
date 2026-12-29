#!/usr/bin/env bash
# agent-mirror.sh: copy one agent-v* release into the box's update mirror.
#
# Agents fetch updates from the OpenIDX box. This script (run on
# the box) downloads a release's latest.json and the MSI it names from GitHub,
# and each latest-linux-<arch>-<deb|rpm>.json and the package it names,
# checks each manifest's signature against the pinned release publisher
# (agent/internal/updater/release-publisher.cer, and -next.cer when present)
# and each file against the signed sha256, then installs them into
# $DEST/agent/<channel>/, with the release's SHA256SUMS, its signature and
# certificate, which Install-OpenIDXAgent.ps1 reads beside the MSI. The access service serves them at
# /downloads/agent/<channel>/latest.json, re-signed with the box URL
# (internal/access/agent_mirror.go). docs/runbooks/agent-updates.md.
#
#   scripts/agent-mirror.sh agent-v1.2.3            # stable
#   scripts/agent-mirror.sh agent-v1.3.0-beta.1     # beta (from the tag)
#
# Settings (environment):
#   DEST       downloads dir (default deployments/downloads; AGENT_DOWNLOADS_DIR)
#   CHANNEL    stable|beta (default: beta for *-beta.* tags, else stable)
#   GH_REPO    owner/repo (default mhmtgngr/openidx)
#   GH_BASE    release download base (default https://github.com/$GH_REPO/releases/download)
#   CERTS      space-separated DER certs to trust (default the pinned ones)
set -euo pipefail

die() { printf 'agent-mirror: ERROR: %s\n' "$*" >&2; exit 1; }
say() { printf 'agent-mirror: %s\n' "$*"; }

TAG=${1:-${AGENT_MIRROR_TAG:-}}
[[ "$TAG" =~ ^agent-v[0-9]+\.[0-9]+\.[0-9]+([.+-][0-9A-Za-z.+-]*)?$ ]] || die "usage: $0 agent-vX.Y.Z (got '${TAG}')"
VER=${TAG#agent-v}
here=$(cd "$(dirname "$0")/.." && pwd)
DEST=${DEST:-${AGENT_DOWNLOADS_DIR:-$here/deployments/downloads}}
GH_REPO=${GH_REPO:-mhmtgngr/openidx}
GH_BASE=${GH_BASE:-https://github.com/$GH_REPO/releases/download}
if [ -z "${CHANNEL:-}" ]; then
  case "$VER" in *-beta.*) CHANNEL=beta ;; *) CHANNEL=stable ;; esac
fi
case "$CHANNEL" in stable|beta) ;; *) die "CHANNEL must be stable or beta" ;; esac
if [ -z "${CERTS:-}" ]; then
  CERTS="$here/agent/internal/updater/release-publisher.cer"
  next="$here/agent/internal/updater/release-publisher-next.cer"
  [ -s "$next" ] && CERTS="$CERTS $next"
fi
for c in curl openssl jq sha256sum base64; do command -v "$c" >/dev/null || die "$c is required"; done

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# verify_manifest <file>: the manifest is this release's and a pinned publisher
# signed it. Sets murl, msha (lowercase) and asset, the file it names.
verify_manifest() {
  local f=$1 n mver rawsha msig c ok=""
  n=${f##*/}
  mver=$(jq -er '.version' "$f") || die "$n has no version"
  murl=$(jq -er '.url' "$f") || die "$n has no url"
  rawsha=$(jq -er '.sha256' "$f") || die "$n has no sha256"
  msha=$(tr 'A-F' 'a-f' <<<"$rawsha")
  msig=$(jq -er '.signature' "$f") || die "$n is unsigned"
  [ "$mver" = "$VER" ] || die "$n is for $mver, not $VER"
  [[ "$msha" =~ ^[0-9a-f]{64}$ ]] || die "$n sha256 is not hex"
  asset=${murl##*/}

  # Canonical signing input: byte for byte updater.signingInput.
  printf 'openidx-agent-update-manifest/v1\nversion=%s\nurl=%s\nsha256=%s\n' \
    "$mver" "$murl" "$rawsha" >"$work/input"
  printf '%s' "$msig" | base64 -d >"$work/sig" 2>/dev/null || die "$n signature is not base64"
  for c in $CERTS; do
    [ -s "$c" ] || continue
    openssl x509 -inform DER -in "$c" -checkend 0 -noout >/dev/null 2>&1 || { say "skipping expired or unreadable $c"; continue; }
    openssl x509 -inform DER -in "$c" -pubkey -noout >"$work/pub.pem" 2>/dev/null || continue
    if openssl dgst -sha256 -verify "$work/pub.pem" -signature "$work/sig" "$work/input" >/dev/null 2>&1; then
      ok=$c; break
    fi
  done
  [ -n "$ok" ] || die "$n is not signed by the pinned release publisher ($CERTS)"
  say "$n signature verified against $(basename "$ok")"
}

# fetch_asset: download the file the manifest names and check its sha256.
fetch_asset() {
  local got
  say "fetching $asset"
  curl -fsSL --proto '=https,file' -o "$work/$asset" "$GH_BASE/$TAG/$asset" || die "no $asset on $TAG"
  got=$(sha256sum "$work/$asset" | cut -d' ' -f1)
  [ "$got" = "$msha" ] || die "$asset sha256 $got does not match the signed $msha"
  say "sha256 verified"
}

say "fetching $TAG/latest.json"
curl -fsSL --proto '=https,file' -o "$work/latest.json" "$GH_BASE/$TAG/latest.json" || die "no latest.json on $TAG"
verify_manifest "$work/latest.json"
msi=$asset
[[ "$msi" =~ ^[A-Za-z0-9._-]+\.msi$ ]] || die "latest.json names '$msi', not an MSI"
fetch_asset
assets=("$msi") shas=("$msha")

# The Linux packages' manifests. A release from before them has none; one that
# has some but not all is not mirrored.
linux=() missing=()
for target in amd64-deb:_amd64.deb arm64-deb:_arm64.deb amd64-rpm:.x86_64.rpm arm64-rpm:.aarch64.rpm; do
  name="latest-linux-${target%%:*}.json" suffix=${target#*:}
  # Absent is a 404 (37 for a file://). Any other failure is not an answer, and
  # taking it for one would remove the manifests already mirrored.
  rc=0
  code=$(curl -sSL --fail --proto '=https,file' -w '%{http_code}' -o "$work/$name" "$GH_BASE/$TAG/$name" 2>/dev/null) || rc=$?
  if [ "$rc" -eq 37 ] || [ "$code" = 404 ]; then
    missing+=("$name")
    continue
  fi
  [ "$rc" -eq 0 ] || die "cannot fetch $name of $TAG (curl exit $rc, HTTP $code)"
  verify_manifest "$work/$name"
  { [[ "$asset" =~ ^openidx-agent[A-Za-z0-9._-]+$ ]] && [[ "$asset" == *"$suffix" ]]; } ||
    die "$name names '$asset', not the $suffix package"
  fetch_asset
  linux+=("$name") assets+=("$asset") shas+=("$msha")
done
if [ "${#linux[@]}" -eq 0 ]; then
  say "WARNING: $TAG publishes no Linux manifests; Linux agents will not update from this mirror"
elif [ "${#missing[@]}" -ne 0 ]; then
  die "$TAG is missing ${missing[*]}"
fi

sums=""
if curl -fsSL --proto '=https,file' -o "$work/SHA256SUMS" "$GH_BASE/$TAG/SHA256SUMS"; then
  for i in "${!assets[@]}"; do
    listed=$(awk -v n="${assets[$i]}" '{ f = $2; sub(/^\*/, "", f); if (f == n) { print tolower($1); exit } }' "$work/SHA256SUMS")
    [ "$listed" = "${shas[$i]}" ] || die "SHA256SUMS does not list ${assets[$i]} with the signed sha256"
  done
  for f in SHA256SUMS.sig SHA256SUMS.pem; do
    curl -fsSL --proto '=https,file' -o "$work/$f" "$GH_BASE/$TAG/$f" || die "$TAG has SHA256SUMS but no $f"
  done
  sums="SHA256SUMS SHA256SUMS.sig SHA256SUMS.pem"
else
  say "WARNING: $TAG publishes no SHA256SUMS; Install-OpenIDXAgent.ps1 will not install from this mirror"
fi

out="$DEST/agent/$CHANNEL"
mkdir -p "$out"
for f in "${assets[@]}"; do
  install -m 0644 "$work/$f" "$out/$f.tmp" && mv -f "$out/$f.tmp" "$out/$f"
done
# A release without checksums or Linux manifests must not be left beside an
# older one's.
rm -f -- "$out/SHA256SUMS" "$out/SHA256SUMS.sig" "$out/SHA256SUMS.pem" "$out"/latest-linux-*.json
for f in $sums; do
  install -m 0644 "$work/$f" "$out/$f.tmp" && mv -f "$out/$f.tmp" "$out/$f"
done
# The manifests last, so a served one never names a file not yet there.
for f in ${linux[@]+"${linux[@]}"} latest.json; do
  install -m 0644 "$work/$f" "$out/$f.tmp" && mv -f "$out/$f.tmp" "$out/$f"
done
# Older builds are kept for rollback (pin + re-mirror); prune beyond the newest 3
# of each kind.
for suffix in .msi _amd64.deb _arm64.deb .x86_64.rpm .aarch64.rpm; do
  # shellcheck disable=SC2012
  ls -1t "$out"/*"$suffix" 2>/dev/null | tail -n +4 | while read -r old; do rm -f -- "$old"; done || true
done
say "mirrored $TAG into $out ($CHANNEL)"
