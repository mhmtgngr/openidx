#!/usr/bin/env bash
#
# check-docs-only-jobs.sh — a pull request that changes only documentation must
# not run the whole CI.
#
# It once ran 33 jobs, most of which had nothing to read (#967). Every job added
# later without a condition brings that back, one at a time. This counts the jobs
# such a pull request starts, from the workflows themselves, and fails at ten.
#
# A workflow counts unless its `paths` or `paths-ignore` excludes the change. In
# one that counts, a job is skipped when its `if` asks for an output of another
# job (that is how change detection gates it) or for another event.
#
# Usage: check-docs-only-jobs.sh   OPENIDX_WORKFLOW_DIR overrides the directory.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
python3 - "${OPENIDX_WORKFLOW_DIR:-$root/.github/workflows}" <<'PY'
import glob, re, sys, yaml

LIMIT, CHANGED = 10, "docs/docs/guide/concepts.md"

def matches(pattern):
    rx = re.escape(pattern).replace(r"\*\*/", "(.*/)?").replace(r"\*\*", ".*").replace(r"\*", "[^/]*")
    return re.fullmatch(rx, CHANGED) is not None

jobs = []
files = sorted(glob.glob(sys.argv[1] + "/*.yml"))
if not files:
    sys.exit("check-docs-only-jobs: no workflows in " + sys.argv[1])
for f in files:
    doc = yaml.safe_load(open(f, encoding="utf-8"))
    on = doc.get(True, doc.get("on"))
    if isinstance(on, str): on = {on: None}
    if isinstance(on, list): on = dict.fromkeys(on)
    if "pull_request" not in on: continue
    pr = on["pull_request"] or {}
    if "paths" in pr and not any(matches(p) for p in pr["paths"]): continue
    if any(matches(p) for p in pr.get("paths-ignore", [])): continue
    for name, job in doc["jobs"].items():
        cond = str(job.get("if", ""))
        if re.search(r"needs\.[\w-]+\.outputs", cond) or "!= 'pull_request'" in cond: continue
        if "event_name ==" in cond and "pull_request" not in cond: continue
        n = 1
        matrix = (job.get("strategy") or {}).get("matrix")
        if isinstance(matrix, dict):
            axes = [v for k, v in matrix.items() if k not in ("include", "exclude") and isinstance(v, list)]
            for v in axes: n *= len(v)
            if not axes: n = len(matrix.get("include", [])) or 1
        jobs += ["%s: %s" % (f.rsplit("/", 1)[-1], name)] * n
print("check-docs-only-jobs: a documentation change runs %d job(s)" % len(jobs))
if len(jobs) >= LIMIT:
    print("\n".join("  " + j for j in jobs))
    sys.exit("check-docs-only-jobs: it must stay under %d. Give the new job a condition\n"
             "(needs.detect-changes.outputs.code_changed == 'true' in ci.yml) or the workflow a paths filter." % LIMIT)
PY
