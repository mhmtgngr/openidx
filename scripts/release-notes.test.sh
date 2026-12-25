#!/usr/bin/env bash
# A release has its notes, or it is refused before anything is published.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT
mkdir -p "$W/changelog.d" "$W/docs/docs/releases"
echo readme >"$W/changelog.d/README.md"
cat >"$W/CHANGELOG.md" <<'C'
# Changelog

## [Unreleased]

## [2.0.1] - 2027-02-01

### Fixed
- patch-line

## [2.0.0] - 2027-01-01

### Added
- major-line

## [1.53.1] - 2026-12-01

### Security
- old-line

[Unreleased]: https://x/compare/v2.0.1...HEAD
C
printf '# OpenIDX v2.0\n\npage-line [k](../deployment/kubernetes.md#upgrade)\n' >"$W/docs/docs/releases/v2.0.md"
fail=0
check() { # check <name> <version> <ok|refused> <must contain> [must not contain]
  local out rc=0
  out="$(RELEASE_ROOT="$W" GITHUB_REPOSITORY=o/r "$here/release-notes.sh" "$2" 2>&1)" || rc=$?
  if [ "$3" = "$([ $rc = 0 ] && echo ok || echo refused)" ] && grep -qF -- "$4" <<<"$out" &&
    { [ -z "${5:-}" ] || ! grep -qF -- "$5" <<<"$out"; }; then echo "  ok   $1"; else
    echo "  FAIL $1 (rc=$rc)"; sed 's/^/       /' <<<"$out"; fail=1
  fi
}
check "a major release shows its page" v2.0.0 ok "page-line" "# OpenIDX v2.0"
check "links leave the site" v2.0.0 ok "https://github.com/o/r/blob/v2.0.0/docs/docs/deployment/kubernetes.md#upgrade"
check "a patch shows its own changes only" v2.0.1 ok "patch-line" "major-line"
check "the last section stops at the links" v1.53.1 ok "old-line" "compare/"
check "a candidate needs no CHANGELOG section" v2.0.0-rc.1 ok "release candidate"
check "a candidate needs the page" v2.1.0-rc.1 refused "no docs/docs/releases/v2.1.md"
check "a release without a CHANGELOG section is refused" v2.0.2 refused "no [2.0.2] section"
check "not a version" 2.0.0 refused "is not vX.Y.Z"
echo "- x" >"$W/changelog.d/late.md"
check "a fragment left behind is refused" v2.0.1 refused "late.md"
check "a candidate may have fragments" v2.0.0-rc.1 ok "page-line"
rm "$W/changelog.d/late.md" "$W/docs/docs/releases/v2.0.md"
check "a release without its page is refused" v2.0.0 refused "no docs/docs/releases/v2.0.md"
check "1.x needs no page" v1.53.1 ok "old-line"
exit "$fail"
