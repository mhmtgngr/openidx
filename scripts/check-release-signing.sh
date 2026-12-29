#!/usr/bin/env bash
# Guard: a mobile release artifact must not claim a signature it does not have.
#
# Flutter's generated Android project signs the *release* build type with the
# *debug* keystore. A build that does nothing further still produces
# `app-release.apk`, and publishing that as
# `openidx-client-android-arm64-v8a-v1.34.0.apk`
# tells an operator "release build" while meaning "debug key" — an APK the Play
# Store rejects, and one that permanently blocks a properly signed build from
# replacing it on any device that installed it, because the signing key changed.
#
# So client-mobile-release.yml must, together:
#   1. configure signing from ANDROID_KEYSTORE_BASE64 before building,
#   2. verify with apksigner that the built APK is not debug-signed,
#   3. suffix the filename when it could not sign, and
#   4. publish the suffix in the asset names it attaches to the release.
#
# Any one of those missing puts the pairing back. This checks all four.
#
# It also checks what else the release promises: one APK per ABI, each attached
# under both its names; a Play bundle (.aab) only from a signed run, and checked;
# files named after the client, not the agent; and an iOS archive that says it
# is unsigned.
#
# Usage: check-release-signing.sh [--enforce]
#   --enforce  exit non-zero on a finding (the CI mode; the default too)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORKFLOW="${OPENIDX_RELEASE_WORKFLOW:-$ROOT/.github/workflows/client-mobile-release.yml}"

fail=0
finding() {
  printf 'check-release-signing: %s\n' "$1" >&2
  fail=1
}

if [ ! -f "$WORKFLOW" ]; then
  finding "no release workflow at $WORKFLOW"
  exit 1
fi

body="$(cat "$WORKFLOW")"

# 1. The keystore secret has to be read somewhere in the job.
grep -q 'ANDROID_KEYSTORE_BASE64' <<<"$body" ||
  finding "the workflow never reads ANDROID_KEYSTORE_BASE64, so it can only ever debug-sign"

# Comments are not steps: the checks below read the workflow without them, one
# step at a time, so one step's check cannot stand in for another's.
code="$(grep -v '^ *#' <<<"$body")"
step_with() { # step_with <text>: the workflow steps that contain it
  awk -v want="$1" '
    /^      - / { if (index(step, want)) print step; step = "" }
    { step = step $0 "\n" }
    END { if (index(step, want)) print step }
  ' <<<"$code"
}

# 2. A signed build must be proven signed, not assumed: every APK of it.
apk_check="$(step_with 'apksigner')"
[ -n "$apk_check" ] ||
  finding "nothing runs apksigner, so a silently-skipped signing patch would ship as if signed"
grep -q 'CN=Android Debug' <<<"$apk_check" ||
  finding "the apksigner check does not reject the Android debug certificate by name"
for abi in armeabi-v7a arm64-v8a x86_64; do
  grep 'for abi in' <<<"$apk_check" | grep -qw -- "$abi" ||
    finding "the apksigner check does not cover the $abi APK"
done

# 3. When it cannot sign, the filename has to say so.
grep -q -- '-debugsigned' <<<"$body" ||
  finding "no -debugsigned suffix: an unsigned build would ship under the plain release name"

# 4. …and the suffix must reach the names actually attached to the release.
#    A suffix computed and then dropped from the `files:` list is the same lie.
#    There is one APK per ABI, each under a versioned and a version-less name.
grep -qE 'flutter build apk .*--split-per-abi' <<<"$code" ||
  finding "the APKs are not built with --split-per-abi"
files="$(sed -n '/^ *files: |/,/^ *[a-z_]*:/p' <<<"$body")"
suffix='${{ steps.apk.outputs.suffix }}.apk'
for abi in armeabi-v7a arm64-v8a x86_64; do
  for name in "openidx-client-android-$abi-"'${{ github.ref_name }}' "openidx-client-android-$abi"; do
    grep -qF "dist/$name$suffix" <<<"$files" ||
      finding "release asset dist/$name is not attached with steps.apk.outputs.suffix"
  done
done
if grep '\.apk' <<<"$files" | grep -qvF 'steps.apk.outputs.suffix'; then
  finding "an APK is attached without steps.apk.outputs.suffix"
fi

# 5. A debug-signed bundle is of no use to Play, so the .aab is built only when
#    signing is configured, and its signer is read like the APKs'.
if grep -q 'flutter build appbundle' <<<"$code"; then
  grep -qF "if: steps.signing.outputs.signed == 'true'" <<<"$(step_with 'flutter build appbundle')" ||
    finding "the .aab is built even when no upload key is configured"
  grep -q 'CN=Android Debug' <<<"$(step_with 'keytool -printcert -jarfile')" ||
    finding "nothing checks that the .aab is not debug-signed"
  grep -qF '^Owner:' <<<"$(step_with 'keytool -printcert -jarfile')" ||
    finding "nothing checks that the .aab is signed at all"
fi

# 6. The files are the client's. openidx-agent-* is another app's name.
if grep -qE 'openidx-agent-(android|ios)' <<<"$code"; then
  finding "a mobile client artifact is named after the agent"
fi

# 7. iOS ships unsigned; the artifact name has to admit it.
if grep 'openidx-client-ios.*\.ipa' <<<"$code" | grep -qv 'unsigned'; then
  finding "an iOS artifact is published without 'unsigned' in its name"
fi

if [ "$fail" -ne 0 ]; then
  echo "check-release-signing: FAIL" >&2
  exit 1
fi
echo "check-release-signing: ok — the mobile artifact names track the keys that signed them"
