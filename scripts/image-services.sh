#!/usr/bin/env bash
# The images a release publishes, one per line: the build matrix of docker.yml.
# Its release-tag job signs and re-tags from this list, so an image added to the
# matrix cannot be left without its version tags (#960).
#
# Usage: image-services.sh [docker.yml]
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
python3 - "${1:-$root/.github/workflows/docker.yml}" <<'PY'
import sys, yaml

doc = yaml.safe_load(open(sys.argv[1], encoding="utf-8"))
services = [leg["service"] for leg in doc["jobs"]["build"]["strategy"]["matrix"]["include"]]
if not services:
    sys.exit("image-services: the build matrix names no service")
print("\n".join(services))
PY
