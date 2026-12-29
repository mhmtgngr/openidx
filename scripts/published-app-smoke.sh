#!/usr/bin/env bash
# published-app-smoke.sh — publish an application on a running install and check
# who reaches it through the built-in proxy.
#
# Usage:
#   ADMIN_TOKEN_FILE=<file> APP_SMOKE_DOMAIN=<apps domain> \
#   APP_SMOKE_UPSTREAM=<url> APP_SMOKE_CACERT=<file> APP_SMOKE_CONNECT=<address[:port]> \
#     scripts/published-app-smoke.sh <console-url>
#
#   ADMIN_TOKEN_FILE   an administrator's access token (lite-smoke.sh writes one;
#                      where STEPUP_GATE enforces, admin-second-factor.sh's).
#   APP_SMOKE_DOMAIN   the install's apps domain (ACCESS_APPS_DOMAIN).
#   APP_SMOKE_UPSTREAM where the install reaches the demo application, which
#                      serves scripts/lib/smoke-upstream.conf.
#   APP_SMOKE_CACERT   the certificate the application hosts answer with.
#   APP_SMOKE_CONNECT  where the application hosts listen (default 127.0.0.1:443).
#                      No DNS entry is needed for them.
#
# It creates two people and one published application, then removes them:
#   - a request without a session is sent to sign in;
#   - the assigned person signs in on the application's host and gets the
#     application's content; the X-Forwarded-User, X-Forwarded-Email,
#     X-Org-Slug and X-Org-ID headers they send do not reach the application;
#   - a person who is not assigned is refused (403);
#   - a name under the apps domain that nothing is published on is refused (404);
#   - the kill switch ends the assigned person's access within 5 seconds, and
#     leaves the other person's session in place.
#
# Requires curl, jq, openssl and python3.
set -euo pipefail

URL="${1:?usage: published-app-smoke.sh <console-url>}"
URL="${URL%/}"
ADMIN="$(cat "${ADMIN_TOKEN_FILE:?ADMIN_TOKEN_FILE must name a file with an administrator access token}")"
DOMAIN="${APP_SMOKE_DOMAIN:?APP_SMOKE_DOMAIN is the apps domain of the install}"
UPSTREAM="${APP_SMOKE_UPSTREAM:?APP_SMOKE_UPSTREAM is the address of the demo application}"
CACERT="${APP_SMOKE_CACERT:?APP_SMOKE_CACERT is the certificate of the application hosts}"
CONNECT="${APP_SMOKE_CONNECT:-127.0.0.1:443}"
[[ "$CONNECT" == *:* ]] || CONNECT="$CONNECT:443"

suffix="$(openssl rand -hex 4)"
HOST="smoke-$suffix.$DOMAIN"
WORK="$(mktemp -d)"
FAIL=0
STATUS=""
BODY=""
app_id=""
user_ids=()

query() { python3 -c 'import sys,urllib.parse;print(urllib.parse.parse_qs(urllib.parse.urlsplit(sys.argv[1]).query).get(sys.argv[2],[""])[0])' "$1" "$2"; }
now_ms() { python3 -c 'import time;print(int(time.time()*1000))'; }
pass() { echo "  PASS $1"; }
fail() { echo "  FAIL $1: answered $STATUS: $(printf '%s' "$BODY" | head -c 200)"; FAIL=$((FAIL + 1)); }
die() { echo "  FAIL $1: answered $STATUS: $(printf '%s' "$BODY" | head -c 200)"; exit 1; }

admin() { # admin METHOD PATH [JSON] -> sets STATUS and BODY
  local args=(-s --max-time 20 -w '\n%{http_code}' -X "$1" -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json')
  [ $# -lt 3 ] || args+=(--data "$3")
  BODY="$(curl "${args[@]}" "$URL$2" || printf '\n000')"
  STATUS="${BODY##*$'\n'}"
  BODY="${BODY%$'\n'*}"
}

# browse URL [curl args...] -> a request to an application host; sets STATUS,
# BODY and LOCATION.
browse() {
  local address="$1" name
  shift
  name="${address#https://}"
  name="${name%%/*}"
  : > "$WORK/headers"
  BODY="$(curl -s --max-time 20 --noproxy '*' --cacert "$CACERT" --connect-to "$name:443:$CONNECT" \
    -D "$WORK/headers" -w '\n%{http_code}' "$@" "$address" || printf '\n000')"
  STATUS="${BODY##*$'\n'}"
  BODY="${BODY%$'\n'*}"
  LOCATION="$(tr -d '\r' < "$WORK/headers" | awk 'tolower($1)=="location:"{print $2}')"
}

# oauth PATH JSON -> the answer's body, waiting out the sign-in rate limit.
oauth() {
  local out
  for _ in 1 2 3 4; do
    out="$(printf '%s' "$2" | curl -s --max-time 30 -w '\n%{http_code}' "$URL$1" \
      -H 'Content-Type: application/json' --data-binary @- || printf '\n000')"
    [ "${out##*$'\n'}" = "429" ] || break
    sleep 20
  done
  printf '%s' "${out%$'\n'*}"
}

new_person() { # new_person NAME -> sets USER_ID and PASSWORD
  PASSWORD="Aa1!$(openssl rand -hex 12)"
  admin POST /api/v1/identity/users "$(jq -nc --arg n "$1" \
    '{userName:$n,username:$n,enabled:true,email:($n+"@example.com"),emails:[{value:($n+"@example.com"),primary:true}],name:{givenName:"Smoke",familyName:"User"},first_name:"Smoke",last_name:"User"}')"
  [ "$STATUS" = "201" ] || die "create $1"
  USER_ID="$(printf '%s' "$BODY" | jq -r '.id')"
  user_ids+=("$USER_ID")
  admin POST "/api/v1/identity/users/$USER_ID/set-password" "$(jq -nc --arg p "$PASSWORD" '{password:$p}')"
  [[ "$STATUS" == 20[04] ]] || die "set the password of $1"
}

# sign_in NAME PASSWORD -> signs in as a browser does, starting on the
# application's host; the session cookie lands in $WORK/NAME.jar.
sign_in() {
  local jar="$WORK/$1.jar" authorize session answer held callback
  browse "https://$HOST/" -H 'Accept: text/html' -c "$jar" -b "$jar"
  [[ "$STATUS" == 302 && "$LOCATION" == /access/.auth/login\?* ]] || die "$1 is sent to sign in"
  browse "https://$HOST$LOCATION" -c "$jar" -b "$jar"
  authorize="$LOCATION"
  [[ "$STATUS" == 302 && "$authorize" == "$URL/oauth/authorize?"* ]] || die "$1 is sent to $URL/oauth/authorize"
  session="$(query "$(curl -s -o /dev/null --max-time 20 -w '%{redirect_url}' "$authorize")" login_session)"
  answer="$(oauth /oauth/login "$(jq -nc --arg u "$1" --arg p "$2" --arg s "$session" \
    '{username:$u,password:$p,login_session:$s}')")"
  held="$(printf '%s' "$answer" | jq -r '.password_change_session // empty')"
  if [ -n "$held" ]; then
    answer="$(oauth /oauth/login/change-password "$(jq -nc --arg s "$held" --arg p "$2" --arg n "Bb2!$(openssl rand -hex 12)" \
      '{password_change_session:$s,current_password:$p,new_password:$n}')")"
  fi
  callback="$(printf '%s' "$answer" | jq -r '.redirect_url // empty')"
  BODY="$(printf '%s' "$answer" | jq -c '{error, error_description, mfa_required}')"
  [[ "$callback" == "https://$HOST/access/.auth/callback?"* ]] || die "$1 signs in"
  browse "$callback" -c "$jar" -b "$jar"
  [ "$STATUS" = "302" ] || die "$1 returns to the application's host"
}

cleanup() {
  local id
  [ -z "$app_id" ] || admin DELETE "/api/v1/access/apps/$app_id" || true
  for id in ${user_ids[@]+"${user_ids[@]}"}; do admin DELETE "/api/v1/identity/users/$id" || true; done
  rm -rf "$WORK"
}
trap cleanup EXIT

echo "A published application, https://$HOST"
# For 30 seconds after the access service starts, a target is refused with 503
# while the platform's own names are looked up. A refusal that outlasts that is
# a failure: nothing could be published on this install.
give_up=$(($(now_ms) + 60000))
while :; do
  admin POST /api/v1/access/apps "$(jq -nc --arg n "smoke-$suffix" --arg t "$UPSTREAM" '{name:$n,target_url:$t}')"
  [[ "$STATUS" == 503 && "$BODY" == *"until the platform's addresses are known"* ]] || break
  [ "$(now_ms)" -lt "$give_up" ] || break
  sleep 3
done
[ "$STATUS" = "201" ] || die "register the application"
app_id="$(printf '%s' "$BODY" | jq -r '.id')"
admin POST "/api/v1/access/apps/$app_id/publish-app" "$(jq -nc --arg h "$HOST" '{public_host:$h}')"
[ "$STATUS" = "200" ] || die "publish the application"
client_id="$(printf '%s' "$BODY" | jq -r '.tile_id // empty')"
admin GET "/api/v1/applications?limit=100"
application="$(printf '%s' "$BODY" | jq -r --arg c "$client_id" '.[] | select(.client_id == $c) | .id')"
[ -n "$application" ] || die "the published application is listed"
pass "the administrator publishes it"

new_person "smoke-in-$suffix"
assigned="smoke-in-$suffix" assigned_id="$USER_ID" assigned_password="$PASSWORD"
new_person "smoke-out-$suffix"
other="smoke-out-$suffix" other_password="$PASSWORD"
admin POST "/api/v1/identity/portal/applications/$application/assignments" \
  "$(jq -nc --arg p "$assigned_id" '{principal_type:"user",principal_id:$p}')"
[ "$STATUS" = "201" ] || die "assign $assigned"
pass "one person is assigned to it"

browse "https://$HOST/" -H 'Accept: text/html'
if [[ "$STATUS" == 302 && "$LOCATION" == /access/.auth/login\?* ]]; then
  pass "a browser without a session is sent to sign in"
else
  fail "a browser without a session"
fi
browse "https://$HOST/" -H 'Accept: application/json'
if [[ "$STATUS" == 401 && "$BODY" == *session_required* ]]; then
  pass "a request without a session is answered 401"
else
  fail "a request without a session"
fi

sign_in "$assigned" "$assigned_password"
browse "https://$HOST/" -b "$WORK/$assigned.jar" -H 'X-Forwarded-User: intruder' \
  -H 'X-Forwarded-Email: intruder@example.com' -H 'X-Org-Slug: intruder' -H 'X-Org-ID: intruder'
if [[ "$STATUS" == 200 && "$BODY" == *openidx-smoke-upstream* ]]; then
  pass "the assigned person opens it and gets the application's content"
else
  fail "the assigned person opens it"
fi
# The application answers with what it received, so the first line shows that
# the second is read from a working echo.
if grep -qx "user=$assigned_id" <<< "$BODY" && ! grep -q intruder <<< "$BODY"; then
  pass "the application is told who they are, and none of the headers they sent"
else
  fail "the headers the application received"
fi

sign_in "$other" "$other_password"
browse "https://$HOST/" -b "$WORK/$other.jar" -H 'Accept: application/json'
if [[ "$STATUS" == 403 && "$BODY" != *openidx-smoke-upstream* ]]; then
  pass "a person who is not assigned is refused (403)"
else
  fail "a person who is not assigned"
fi

browse "https://nothing-$suffix.$DOMAIN/" -b "$WORK/$assigned.jar"
if [[ "$STATUS" == 404 && "$BODY" != *openidx-smoke-upstream* ]]; then
  pass "a host nothing is published on is refused (404)"
else
  fail "a host nothing is published on"
fi

pressed="$(now_ms)"
admin POST "/api/v1/access/users/$assigned_id/kill-switch" '{"reason":"published application smoke test"}'
[ "$STATUS" = "200" ] || die "the kill switch"
while :; do
  browse "https://$HOST/" -b "$WORK/$assigned.jar" -H 'Accept: application/json'
  took=$(($(now_ms) - pressed))
  [ "$STATUS" = "200" ] && [ "$took" -le 5000 ] || break
  sleep 0.5
done
if [ "$STATUS" = "401" ] && [ "$took" -le 5000 ]; then
  pass "the kill switch ends their access (${took} ms)"
else
  fail "the kill switch, ${took} ms after the press"
fi
browse "https://$HOST/" -b "$WORK/$other.jar" -H 'Accept: application/json'
if [ "$STATUS" = "403" ]; then
  pass "the other person's session is still there"
else
  fail "the other person after the kill switch"
fi

[ "$FAIL" -eq 0 ] || { echo "$FAIL failed"; exit 1; }
echo "  all passed"
