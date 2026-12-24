#!/usr/bin/env bash
# Guard: every BrowZer image that a deployment file names is pinned by digest.
#
# The BrowZer bootstrapper ran from ghcr.io/openziti/ziti-browzer-bootstrapper:latest.
# Its upstream was archived on 2026-12-07, so nothing will move the tag again,
# but a tag still lets the next pull change the code that terminates the
# browser's TLS and injects the runtime, and nothing in CI ever started it. A
# reference by digest names one build. `:latest` is refused even with a digest
# after it, because it says nothing the digest does not.
#
# Scope: every YAML file under deployments/ (compose files, chart values and
# examples) whose `image:` names a repository with "browzer" in its path.
# Helm values that split an image into repository/tag are not read; the chart
# names no BrowZer image today, and a new one in that shape needs this guard
# extended.
#
# Default: report and exit 0. --enforce: exit 1 on any offender.
# BROWZER_PIN_ROOT overrides the tree (the self-test uses a fixture).
set -uo pipefail
cd "$(dirname "$0")/.."

ROOT="${BROWZER_PIN_ROOT:-.}"
ENFORCE=0; [ "${1:-}" = "--enforce" ] && ENFORCE=1
offenders=0
checked=0

flag() { echo "offender: $1"; offenders=$((offenders+1)); }

while IFS= read -r file; do
  while IFS= read -r line; do
    # "<line number>:<image value>" for each image: line, quotes removed.
    lineno=${line%%:*}
    img=${line#*:}
    img=$(printf '%s' "$img" | sed -e 's/^[[:space:]]*-\{0,1\}[[:space:]]*image:[[:space:]]*//' -e 's/[[:space:]]*#.*$//' -e 's/^["'\'']//' -e 's/["'\'']*[[:space:]]*$//')
    case "$img" in
      *[Bb][Rr][Oo][Ww][Zz][Ee][Rr]*) ;;
      *) continue ;;
    esac
    checked=$((checked+1))
    if printf '%s' "$img" | grep -Eq ':latest(@|$)'; then
      flag "$file:$lineno: $img — a BrowZer image on :latest; pin it by digest"
    elif ! printf '%s' "$img" | grep -Eq '@sha256:[0-9a-f]{64}$'; then
      flag "$file:$lineno: $img — a BrowZer image without a sha256 digest"
    fi
  done < <(grep -n -E '^[[:space:]]*-?[[:space:]]*image:' "$file" 2>/dev/null)
done < <(find "$ROOT/deployments" -type f \( -name '*.yml' -o -name '*.yaml' \) 2>/dev/null | sort)

echo "browzer-image-pin: $offenders offender(s) across $checked BrowZer image reference(s)"
if [ "$ENFORCE" = 1 ] && [ "$offenders" -gt 0 ]; then exit 1; fi
exit 0
