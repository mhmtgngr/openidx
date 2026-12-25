#!/usr/bin/env bash
#
# release-notes.sh — the text of a GitHub Release, or a refusal to release.
#
# A minor or major release from v2.0 on has a page people read before they
# upgrade, docs/docs/releases/vX.Y.md, and every release has its section in
# CHANGELOG.md. Both used to depend on someone remembering: eight releases in a
# row shipped with their changes still listed as unreleased. release.yml runs
# this before it publishes anything, so a release without them does not happen.
#
# Usage: release-notes.sh vX.Y.Z[-suffix]     prints the notes
#
# A candidate (vX.Y.Z-rc.N) needs the page but not the CHANGELOG section, which
# is cut with the release itself. RELEASE_ROOT overrides the tree (the test).
set -euo pipefail

root="${RELEASE_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
version="${1:-}"
[[ "$version" =~ ^v([0-9]+)\.([0-9]+)\.([0-9]+)(-[0-9A-Za-z.-]+)?$ ]] || {
  echo "release-notes: '$version' is not vX.Y.Z or vX.Y.Z-suffix" >&2
  exit 2
}
major="${BASH_REMATCH[1]}" line="v${BASH_REMATCH[1]}.${BASH_REMATCH[2]}" patch="${BASH_REMATCH[3]}" pre="${BASH_REMATCH[4]}"
bare="${version#v}"
repo="https://github.com/${GITHUB_REPOSITORY:-mhmtgngr/openidx}"
page="docs/docs/releases/$line.md"
die() { echo "release-notes: $*" >&2; exit 1; }

section=""
if [ -z "$pre" ]; then
  section="$(awk -v h="## [$bare]" 'index($0, h) == 1 { on = 1; next } on && /^## \[/ { exit } on && /^\[[^]]+\]: / { exit } on { print }' "$root/CHANGELOG.md")"
  grep -q '[^[:space:]]' <<<"$section" ||
    die "CHANGELOG.md has no [$bare] section; run scripts/changelog-assemble.sh $bare"
  left="$(find "$root/changelog.d" -maxdepth 1 -name '*.md' ! -name README.md 2>/dev/null | head -1)"
  [ -z "$left" ] || die "changelog.d still holds ${left##*/}; run scripts/changelog-assemble.sh before the release"
fi

if [ "$major" -ge 2 ] && [ ! -f "$root/$page" ]; then
  die "no $page: a minor or major release has a page that says what changes and how to upgrade"
fi

if [ -n "$pre" ]; then
  printf '> **This is a release candidate, for testing.** `stable` and the shorter image tags do not point at it.\n\n'
fi
if [ -f "$root/$page" ] && { [ "$patch" = 0 ] || [ -n "$pre" ]; }; then
  # Its title is the release's; links between pages of the site become absolute.
  sed -e '1{/^# /d;}' -e "s#](\.\./\([a-zA-Z0-9_/.-]*\)#]($repo/blob/$version/docs/docs/\1#g" "$root/$page"
  if [ -z "$pre" ]; then printf '\nEvery change: [CHANGELOG.md](%s/blob/%s/CHANGELOG.md).\n' "$repo" "$version"; fi
else
  printf '%s\n' "$section" | sed '/./,$!d'
  if [ -f "$root/$page" ]; then
    printf '\nUpgrading from an earlier line: [the notes of %s](%s/blob/%s/%s).\n' "$line" "$repo" "$version" "$page"
  fi
fi
