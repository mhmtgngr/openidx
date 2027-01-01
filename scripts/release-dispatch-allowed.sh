#!/usr/bin/env bash
# A dispatched release runs from main, and names a version whose tag does not
# exist yet. release.yml asks before it builds or publishes anything: otherwise
# any branch could be released and signed, and a published version overwritten.
# No other branch is allowed, release/* included: nothing here makes it
# protected. An LTS fix is released by pushing its tag.
#
# A re-run (GITHUB_RUN_ATTEMPT above 1) may find the tag its first attempt
# created, and continues when that tag is the commit being released.
#
# Usage: release-dispatch-allowed.sh <version>
# Reads GITHUB_REF, GITHUB_SHA and GITHUB_RUN_ATTEMPT; run it in a clone that has
# the tags.
set -euo pipefail

version="${1:?a release tag, e.g. v1.54.0}"
ref="${GITHUB_REF:?GITHUB_REF is not set}"

if [ "$ref" != refs/heads/main ]; then
  echo "::error::a release is dispatched from main, and this run is on '$ref'" >&2
  exit 1
fi

if tagged="$(git rev-parse --verify --quiet "refs/tags/$version^{commit}")"; then
  if [ "${GITHUB_RUN_ATTEMPT:-1}" -gt 1 ] && [ "$tagged" = "${GITHUB_SHA:-}" ]; then
    echo "the tag $version is this commit: continuing the re-run"
    exit 0
  fi
  echo "::error::the tag $version already exists; a published version is not released again" >&2
  exit 1
fi
