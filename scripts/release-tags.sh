#!/usr/bin/env bash
#
# release-tags.sh — which names a release may take.
#
# An image tag such as `2`, `2.0` or `stable` is a promise about what someone
# gets who pulls it, and so is GitHub's "latest" release. Two kinds of release
# must not move them:
#
#   * a release candidate (v2.0.0-rc.1), which nobody asked for by pulling
#     `stable`;
#   * a fix on an older line (v2.0.5 after v2.1.0), which would take `2` and
#     `stable` back to the older minor.
#
# Usage: release-tags.sh vX.Y.Z[-suffix]
#   Reads the existing release tags, one per line, on standard input:
#     git tag --list 'v*' | scripts/release-tags.sh v2.0.5
#   Prints the image tags the release takes, one per line. `stable` is among
#   them exactly when it is also GitHub's "latest" release.
set -euo pipefail
export LC_ALL=C

version="${1:-}"
[[ "$version" =~ ^v([0-9]+)\.([0-9]+)\.([0-9]+)(-[0-9A-Za-z.-]+)?$ ]] || {
  echo "release-tags: '$version' is not vX.Y.Z or vX.Y.Z-suffix" >&2
  exit 2
}
major="${BASH_REMATCH[1]}" minor="${BASH_REMATCH[2]}" pre="${BASH_REMATCH[4]}"

printf '%s\n' "$version" "${version#v}"
[ -z "$pre" ] || exit 0

# Finished releases only: a candidate for a later release is not a later release.
releases="$(grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' || true)"
newest() { # newest <prefix> ; is this release the newest that starts with it?
  local top
  top="$(printf '%s\n' "$releases" "$version" | awk -v p="$1" 'index($0, p) == 1' | sort -V | tail -1)"
  [ "$top" = "$version" ]
}
if newest "v$major.$minor."; then printf '%s\n' "v$major.$minor" "$major.$minor"; fi
if newest "v$major."; then printf '%s\n' "v$major" "$major"; fi
if newest "v"; then echo stable; fi
