#!/usr/bin/env bash
# check-actions-pinned.sh refuses a tag, and only what it should.
set -uo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT
fail=0
sha=0123456789abcdef0123456789abcdef01234567

t() { # name expected_rc allowlist step...
  local name="$1" want="$2" allow="$3"; shift 3
  rm -rf "$W/.github"; mkdir -p "$W/.github/workflows"
  { printf 'jobs:\n  a:\n    steps:\n'; printf '      %s\n' "$@"; } >"$W/.github/workflows/a.yml"
  OPENIDX_GITHUB_DIR="$W/.github" OPENIDX_ACTIONS_ALLOWLIST="$allow" \
    bash "$root/scripts/check-actions-pinned.sh" >/dev/null 2>&1
  local rc=$?
  if [ "$rc" = "$want" ]; then echo "  ok   $name"; else echo "  FAIL $name (rc=$rc, wanted $want)"; fail=1; fi
}

t "a commit with its version passes" 0 "" "- uses: o/r@$sha # v4"
t "a sub-path action pinned passes" 0 "" "- uses: o/r/init@$sha # v4.1.0"
t "a local action needs no pin" 0 "" "- uses: ./.github/actions/x" "- uses: o/r@$sha # v4"
t "a tag is refused" 1 "" "- uses: o/r@v4"
t "a branch is refused" 1 "" "- uses: o/r@master"
t "a short commit is refused" 1 "" "- uses: o/r@0123456 # v4"
t "a commit with no version is refused" 1 "" "- uses: o/r@$sha"
t "a quoted tag is refused" 1 "" "- uses: 'o/r@v4'"
t "a flow-style step is refused" 1 "" "- {uses: o/r@v4}"
t "an image by tag is refused" 1 "" "- uses: docker://alpine:3"
t "a reusable workflow on a branch is refused" 1 "" "- uses: o/r/.github/workflows/x.yml@main"
t "an allowlisted tag passes" 0 "o/r@v4" "- uses: o/r@v4"
t "the allowlist covers only its own ref" 1 "o/r@v4" "- uses: o/r@v4" "- uses: o/r@v5"
t "a stale allowlist entry is refused" 1 "o/r@v4" "- uses: o/r@$sha # v4"
t "finding no uses at all is refused" 1 "" "- run: true"

# A composite action is read too.
rm -rf "$W/.github"; mkdir -p "$W/.github/actions/x"
printf 'runs:\n  using: composite\n  steps:\n    - uses: o/r@v4\n' >"$W/.github/actions/x/action.yml"
if OPENIDX_GITHUB_DIR="$W/.github" bash "$root/scripts/check-actions-pinned.sh" >/dev/null 2>&1; then
  echo "  FAIL a tag in a composite action passed"; fail=1
else
  echo "  ok   a tag in a composite action is refused"
fi

if bash "$root/scripts/check-actions-pinned.sh" >/dev/null 2>&1; then
  echo "  ok   the repository is clean"
else
  echo "  FAIL the repository has an unpinned action"; fail=1
fi
exit "$fail"
