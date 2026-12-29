#!/usr/bin/env bash
#
# check-actions-pinned.sh — every GitHub Action is used at a commit, not a tag.
#
# A tag or a branch is a name its owner can move. The jobs here hold registry and
# signing credentials, so whoever moves `@v4` chooses what runs with them (#960).
# A use is written
#
#     uses: owner/repo@<40-hex commit> # vX
#
# and the version comment is what Renovate reads to move the commit
# (helpers:pinGitHubActionDigests in renovate.json). Actions in this repository
# (`./...`) have nothing to pin. A `docker://` use names its image by digest.
#
# Checks every workflow and composite action under .github/.
#
# Usage: check-actions-pinned.sh
#   OPENIDX_GITHUB_DIR overrides the directory and OPENIDX_ACTIONS_ALLOWLIST
#   the list below (both used by the .test.sh).
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Actions that may stay on a tag because no commit is known for them yet, one
# `owner/repo@ref` each, separated by spaces. An entry that no longer matches an
# unpinned use fails the check, so the list only shrinks. It is empty.
ALLOWLIST=""

python3 - "${OPENIDX_GITHUB_DIR:-$root/.github}" "${OPENIDX_ACTIONS_ALLOWLIST-$ALLOWLIST}" <<'PY'
import pathlib, re, sys, yaml

directory = pathlib.Path(sys.argv[1])
allowed, used = set(sys.argv[2].split()), set()
findings, count = [], 0

def uses(node):
    """Every `uses:` value in a parsed file, however the YAML spells it."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "uses" and isinstance(value, str):
                yield value
            else:
                yield from uses(value)
    elif isinstance(node, list):
        for item in node:
            yield from uses(item)

for path in sorted(p for p in directory.rglob("*") if p.suffix in (".yml", ".yaml")):
    text = path.read_text(encoding="utf-8")
    lines = text.split("\n")
    name = path.relative_to(directory.parent)
    for value in uses(yaml.safe_load(text)):
        if value.startswith("./"):
            continue
        count += 1
        if value.startswith("docker://"):
            pinned = re.search(r"@sha256:[0-9a-f]{64}$", value)
        else:
            pinned = re.search(r"@[0-9a-f]{40}$", value)
        if not pinned:
            if value in allowed:
                used.add(value)
            else:
                findings.append(f"{name}: {value} is not pinned to a commit")
        elif not value.startswith("docker://"):
            # The comment is not part of the value, so it is read from the lines.
            at = re.compile(r"uses:\s*[\"']?" + re.escape(value) + r"[\"']?(\s*#\s*v\d\S*)?\s*$")
            matches = [m for m in map(at.search, lines) if m]
            if not matches or not all(m.group(1) for m in matches):
                findings.append(f"{name}: {value} needs its version after it, as `# vX`")

for entry in sorted(allowed - used):
    findings.append(f"allowlist entry {entry} matches no unpinned use; remove it")

if not count:
    findings.append(f"no `uses:` found under {directory}, so nothing was checked")
if findings:
    print("check-actions-pinned:", file=sys.stderr)
    for finding in sorted(set(findings)):
        print(f"  {finding}", file=sys.stderr)
    sys.exit(1)
print(f"check-actions-pinned: {count} use(s) of actions, all pinned ({len(used)} allowlisted)")
PY
