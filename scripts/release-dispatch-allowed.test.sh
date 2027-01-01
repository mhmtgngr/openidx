#!/usr/bin/env bash
# Self-test for release-dispatch-allowed.sh, in a repository of its own.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPT="$ROOT/scripts/release-dispatch-allowed.sh"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
git init -q "$TMP"
git -C "$TMP" -c user.name=t -c user.email=t@example.com commit -q --allow-empty -m x
git -C "$TMP" tag v1.0.0

pass=0; fail=0
unset GITHUB_RUN_ATTEMPT GITHUB_SHA # set in CI
expect() { # expect <ok|red> <ref> <version>
  local want="$1" ref="$2" version="$3" rc
  (cd "$TMP" && GITHUB_REF="$ref" bash "$SCRIPT" "$version" >/dev/null 2>&1); rc=$?
  if { [ "$want" = ok ] && [ $rc -eq 0 ]; } || { [ "$want" = red ] && [ $rc -ne 0 ]; }; then
    echo "  ok   $want $ref $version"; pass=$((pass+1))
  else
    echo "  FAIL $ref $version (rc=$rc, wanted $want)"; fail=$((fail+1))
  fi
}

expect ok  refs/heads/main v1.1.0
expect red refs/heads/release/2.0 v2.0.1
expect ok  refs/heads/main v1.0.0-rc.1
expect red refs/heads/evil v1.1.0
expect red refs/heads/mainline v1.1.0
expect red refs/heads/release/ v1.1.0
expect red refs/tags/v1.0.0 v1.1.0
expect red "" v1.1.0
expect red refs/heads/main v1.0.0
expect red refs/heads/release/1.0 v1.0.0

# A re-run finds the tag its first attempt created.
head="$(git -C "$TMP" rev-parse HEAD)"
git -C "$TMP" -c user.name=t -c user.email=t@example.com tag -a -m x v1.0.1
git -C "$TMP" -c user.name=t -c user.email=t@example.com commit -q --allow-empty -m y
next="$(git -C "$TMP" rev-parse HEAD)"
rerun() { # rerun <ok|red> <attempt> <sha> <ref> <version>
  GITHUB_RUN_ATTEMPT="$2" GITHUB_SHA="$3" expect "$1" "$4" "$5"
}
rerun ok  2 "$head" refs/heads/main v1.0.0
rerun ok  3 "$head" refs/heads/main v1.0.1
rerun red 1 "$head" refs/heads/main v1.0.0
rerun red 2 "$next" refs/heads/main v1.0.0
rerun red 2 "" refs/heads/main v1.0.0
rerun red 2 "$head" refs/heads/evil v1.0.0
rerun ok  2 "$next" refs/heads/main v1.1.0

echo "release-dispatch-allowed.test: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
