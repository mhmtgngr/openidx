#!/usr/bin/env bash
# Self-test for newest-agent-release.sh.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPT="$ROOT/scripts/newest-agent-release.sh"

pass=0; fail=0
expect() { # expect <version, or "none"> <channel> <tags…>
  local want="$1" channel="$2" got
  shift 2
  got="$(printf '%s\n' "$@" | bash "$SCRIPT" "$channel" 2>/dev/null)" || got=none
  if [ "$got" = "$want" ]; then
    echo "  ok   $channel: $want"; pass=$((pass+1))
  else
    echo "  FAIL $channel of '$*': got $got, wanted $want"; fail=$((fail+1))
  fi
}

tags=(v9.9.9 agent-latest agent-beta agent-v0.9.0 agent-v0.10.0 agent-v0.11.0-beta.2 agent-v0.11.0-beta.10 agent-v0.2.9)
expect 0.10.0         agent-latest "${tags[@]}"
expect 0.11.0-beta.10 agent-beta "${tags[@]}"
expect 1.0.0          agent-latest agent-v1.0.0-rc.1 agent-v1.0.0
expect none           agent-beta agent-v1.0.0
expect none           agent-latest v1.0.0
expect none           agent-nightly agent-v1.0.0

echo "newest-agent-release.test: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
