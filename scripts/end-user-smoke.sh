#!/usr/bin/env bash
# end-user-smoke.sh — what a person with no role but their own account can do in
# a running install, and what they cannot.
#
# Usage:
#   ADMIN_TOKEN_FILE=<file> scripts/end-user-smoke.sh <console-url>
#
# The file holds an administrator's access token (lite-smoke.sh writes one to
# LITE_SMOKE_TOKEN_OUT; where STEPUP_GATE enforces, it must come from a sign-in
# with a second factor: admin-second-factor.sh). The script creates a user, signs in as them through the
# console's flow, files an access request, has the administrator deny it, and
# deletes the user. It matters most with OPA enforcing (OPA_AUTHZ_MODE), where
# the policy, not the service, decides who reaches these routes.
#
# Requires curl, jq, openssl and python3.
set -euo pipefail

URL="${1:?usage: end-user-smoke.sh <console-url>}"
URL="${URL%/}"
ADMIN="$(cat "${ADMIN_TOKEN_FILE:?ADMIN_TOKEN_FILE must name a file with an administrator access token}")"
CLIENT_ID="admin-console"
REDIRECT_URI="$URL/login"
FAIL=0
STATUS=""
BODY=""

call() { # call TOKEN METHOD PATH [JSON] -> sets STATUS and BODY
  local args=(-s --max-time 20 -w '\n%{http_code}' -X "$2" -H "Authorization: Bearer $1" -H 'Content-Type: application/json')
  [ $# -lt 4 ] || args+=(--data "$4")
  BODY="$(curl "${args[@]}" "$URL$3" || printf '\n000')"
  STATUS="${BODY##*$'\n'}"
  BODY="${BODY%$'\n'*}"
}
expect() { # expect WANTED WHAT
  if [[ " $1 " == *" $STATUS "* ]]; then
    echo "  PASS $2 ($STATUS)"
  else
    echo "  FAIL $2: answered $STATUS, expected $1: $(printf '%s' "$BODY" | head -c 200)"
    FAIL=$((FAIL + 1))
  fi
}
query() { python3 -c 'import sys,urllib.parse;print(urllib.parse.parse_qs(urllib.parse.urlsplit(sys.argv[1]).query).get(sys.argv[2],[""])[0])' "$1" "$2"; }

name="smoke-$(openssl rand -hex 4)"
password="Aa1!$(openssl rand -hex 12)"
echo "A person with no role, against $URL"
call "$ADMIN" POST /api/v1/identity/users "$(jq -nc --arg n "$name" \
  '{userName:$n,username:$n,enabled:true,email:($n+"@example.com"),emails:[{value:($n+"@example.com"),primary:true}],name:{givenName:"Smoke",familyName:"User"},first_name:"Smoke",last_name:"User"}')"
expect 201 "the administrator creates $name"
user_id="$(printf '%s' "$BODY" | jq -r '.id // empty')"
[ -n "$user_id" ] || exit 1
trap 'call "$ADMIN" DELETE "/api/v1/identity/users/$user_id" || true' EXIT
call "$ADMIN" POST "/api/v1/identity/users/$user_id/set-password" "$(jq -nc --arg p "$password" '{password:$p}')"
expect "200 204" "the administrator sets their temporary password"

verifier="$(openssl rand -hex 32)"
challenge="$(printf '%s' "$verifier" | openssl dgst -binary -sha256 | openssl base64 -A | tr '+/' '-_' | tr -d '=')"
location="$(curl -s -o /dev/null --max-time 20 -w '%{redirect_url}' -G "$URL/oauth/authorize" \
  --data-urlencode response_type=code --data-urlencode "client_id=$CLIENT_ID" \
  --data-urlencode "redirect_uri=$REDIRECT_URI" --data-urlencode 'scope=openid profile email' \
  --data-urlencode "code_challenge=$challenge" --data-urlencode code_challenge_method=S256)"
answer="$(jq -nc --arg u "$name" --arg p "$password" --arg s "$(query "$location" login_session)" \
  '{username:$u,password:$p,login_session:$s}' \
  | curl -s --max-time 30 "$URL/oauth/login" -H 'Content-Type: application/json' --data-binary @-)"
held="$(printf '%s' "$answer" | jq -r '.password_change_session // empty')"
if [ -z "$held" ]; then
  echo "  FAIL the sign-in asks for a new password: $(printf '%s' "$answer" | jq -c 'del(.code,.redirect_url,.access_token)' | head -c 200)"
  exit 1
fi
echo "  PASS the sign-in asks for a new password"
answer="$(jq -nc --arg s "$held" --arg p "$password" --arg n "Bb2!$(openssl rand -hex 12)" \
  '{password_change_session:$s,current_password:$p,new_password:$n}' \
  | curl -s --max-time 30 "$URL/oauth/login/change-password" -H 'Content-Type: application/json' --data-binary @-)"
code="$(printf '%s' "$answer" | jq -r '.code // empty')"
[ -n "$code" ] || code="$(query "$(printf '%s' "$answer" | jq -r '.redirect_url // empty')" code)"
USER_TOKEN="$(curl -s --max-time 30 "$URL/oauth/token" --data-urlencode grant_type=authorization_code \
  --data-urlencode "code=$code" --data-urlencode "client_id=$CLIENT_ID" \
  --data-urlencode "redirect_uri=$REDIRECT_URI" --data-urlencode "code_verifier=$verifier" | jq -r '.access_token // empty')"
if [ -z "$USER_TOKEN" ]; then
  echo "  FAIL they sign in: $(printf '%s' "$answer" | jq -c 'del(.code,.redirect_url,.access_token)' | head -c 200)"
  exit 1
fi
echo "  PASS they sign in"

for path in /api/v1/applications /api/v1/me/organizations /api/v1/notifications \
  /api/v1/governance/requests /api/v1/governance/my-approvals /api/v1/governance/reviews; do
  call "$USER_TOKEN" GET "$path"
  expect 200 "they read $path"
done
call "$USER_TOKEN" POST /api/v1/governance/requests \
  '{"resource_type":"application","resource_name":"Smoke test","justification":"end-user smoke test"}'
expect "200 201" "they file an access request"
request_id="$(printf '%s' "$BODY" | jq -r '.id // .request.id // empty')"
call "$USER_TOKEN" GET "/api/v1/governance/requests/$request_id"
expect 200 "they read it back"
call "$USER_TOKEN" POST "/api/v1/governance/requests/$request_id/approve" '{}'
expect "403 409" "they cannot approve it themselves"
call "$ADMIN" POST "/api/v1/governance/requests/$request_id/deny" '{"comments":"smoke test"}'
expect 200 "the administrator denies it"

while read -r method path; do
  call "$USER_TOKEN" "$method" "$path" '{}'
  expect 403 "they are refused $method $path"
done <<'REFUSED'
GET /api/v1/governance/policies
POST /api/v1/governance/policies
POST /api/v1/governance/entitlements/rebuild
POST /api/v1/applications
GET /api/v1/provisioning/rules
GET /api/v1/identity/users
REFUSED

[ "$FAIL" -eq 0 ] || { echo "$FAIL failed"; exit 1; }
echo "  all passed"
