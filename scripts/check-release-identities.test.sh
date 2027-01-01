#!/usr/bin/env bash
# Self-test for check-release-identities.sh.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GUARD="$ROOT/scripts/check-release-identities.sh"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

pass=0; fail=0
expect() { # expect <ok|red> <name> <line in a document>
  local want="$1" name="$2" rc
  printf '%s\n' "$3" >"$TMP/doc.md"
  OPENIDX_REPO_ROOT="$TMP" bash "$GUARD" >/dev/null 2>&1; rc=$?
  if { [ "$want" = ok ] && [ $rc -eq 0 ]; } || { [ "$want" = red ] && [ $rc -ne 0 ]; }; then
    echo "  ok   $name"; pass=$((pass+1))
  else
    echo "  FAIL $name (rc=$rc, wanted $want)"; fail=$((fail+1))
  fi
}

p="--certificate-identity-regexp '^https://github.com/mhmtgngr/openidx/\.github/workflows"
expect ok  "release.yml, anchored"        "$p/release\.yml@refs/(heads/main|tags/v.*)\$' \\"
expect ok  "docker.yml, anchored"         "$p/docker\.yml@refs/tags/v.*\$' \\"
expect ok  "the agent, anchored"          "$p/windows-client-build\.yml@refs/(heads/main|tags/agent-v.*)\$' \\"
expect red "release.yml at any ref"       "$p/release\.yml@' \\"
expect red "docker.yml at any ref"        "$p/docker\.yml@' \\"
expect red "the agent at any ref"         "$p/windows-client-build\.yml@' \\"
expect red "either workflow, one pattern" "$p/(release|docker)\.yml@' \\"
expect red "release.yml from release/*"   "$p/release\.yml@refs/(heads/main|heads/release/.+|tags/v.*)\$' \\"
expect red "docker.yml from a branch"     "$p/docker\.yml@refs/(heads/main|tags/v.*)\$' \\"
expect red "a script variable at any ref" 'signed_by="^https://github.com/$repository/\.github/workflows/release\.yml@"'
expect red "nothing to check"             "no identity here"

# The tree as it stands.
if bash "$GUARD" >/dev/null 2>&1; then
  echo "  ok   the repository"; pass=$((pass+1))
else
  echo "  FAIL the repository"; fail=$((fail+1))
fi

echo "check-release-identities.test: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
