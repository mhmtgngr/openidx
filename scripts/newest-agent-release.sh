#!/usr/bin/env bash
# The version an agent channel should be serving: the newest agent release
# published to it. agent-beta takes the -beta. versions and agent-latest the
# rest, as windows-client-build.yml publishes them.
#
# Usage: newest-agent-release.sh <agent-latest|agent-beta> < release-tags
# Reads one release tag per line; other tags are ignored. Fails when the
# channel has no release.
set -euo pipefail

channel="${1:?agent-latest or agent-beta}"
case "$channel" in
agent-latest | agent-beta) ;;
*) echo "newest-agent-release: unknown channel '$channel'" >&2; exit 2 ;;
esac

python3 -c '
import re, sys
beta = sys.argv[1] == "agent-beta"
found = []
for tag in sys.stdin.read().split():
    m = re.fullmatch(r"agent-v(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.]+))?", tag)
    if not m or ("-beta." in tag) != beta:
        continue
    pre = m.group(4)
    # A version without a suffix is newer than its own pre-releases.
    order = (1,) if pre is None else (0, [(0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split(".")])
    found.append(((int(m.group(1)), int(m.group(2)), int(m.group(3))), order, tag[len("agent-v"):]))
if not found:
    sys.exit("newest-agent-release: no agent release for " + sys.argv[1])
print(max(found)[2])
' "$channel"
