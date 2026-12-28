# shellcheck shell=bash
# Shared by scripts/lite-up.sh and scripts/prod-up.sh, which source it. The caller
# defines compose() (docker compose with its files), die(), note(), WAIT_SECONDS,
# ADMIN_ID, PROGRAM (its own name) and, for the admin password, reset_password.

# Ready means: every service of the active profiles has a container; each
# long-running one is running and healthy (or has no health check), and each
# setup job (restart: no) has exited 0.
wait_until_healthy() {
note "Waiting for every service to report healthy (up to ${WAIT_SECONDS}s)"
expected="$(compose config --services | sort)"
deadline=$((SECONDS + WAIT_SECONDS))
while :; do
  pending=""       # "service:state" words, for the message
  failed=""
  troubled=""      # service names, for the logs
  for svc in $expected; do
    mapfile -t ids < <(compose ps -a -q "$svc" 2>/dev/null || true)
    states=""
    if [ "${#ids[@]}" -gt 0 ] && [ -n "${ids[0]}" ]; then
      states="$(docker inspect -f '{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}} {{.State.ExitCode}} {{.RestartCount}} {{.HostConfig.RestartPolicy.Name}}' "${ids[@]}" 2>/dev/null || true)"
    fi
    if [ -z "$states" ]; then
      pending="$pending $svc:no-container"
      continue
    fi
    while read -r status health code restarts policy; do
      if [ "$policy" = "no" ] || [ -z "$policy" ]; then
        # A setup job: done when it has exited 0.
        case "$status" in
          exited) [ "$code" = "0" ] || { failed="$failed $svc:exit-$code"; troubled="$troubled $svc"; } ;;
          *) pending="$pending $svc:$status" ;;
        esac
      elif [ "$restarts" -ge 3 ] || [ "$status" = "dead" ]; then
        failed="$failed $svc:restarted-$restarts-times"
        troubled="$troubled $svc"
      else
        case "$status/$health" in
          running/healthy|running/none) ;;
          *) pending="$pending $svc:$status/$health"; troubled="$troubled $svc" ;;
        esac
      fi
    done <<< "$states"
  done
  if [ -z "$pending" ] && [ -z "$failed" ]; then
    break
  fi
  if [ -n "$failed" ] || [ "$SECONDS" -ge "$deadline" ]; then
    echo >&2
    [ -z "$failed" ] || echo "$PROGRAM: failed:$failed" >&2
    [ -z "$pending" ] || echo "$PROGRAM: not ready after ${WAIT_SECONDS}s:$pending" >&2
    while read -r svc; do
      [ -n "$svc" ] || continue
      echo "--- last log lines of $svc ---" >&2
      compose logs --no-color --tail 30 "$svc" >&2 || true
    done < <(tr ' ' '\n' <<< "$troubled" | sort -u)
    exit 1
  fi
  sleep 5
done
note "Every service is healthy"
}

# The seeded admin arrives with the published password Admin@123. It is
# replaced once: when password_changed_at is still empty, which nothing but a
# real password change sets (a hash upgrade at sign-in leaves it alone). So a
# second run leaves a password the admin chose untouched, and a new volume
# gets a new password.
#
# The hash is bcrypt from pgcrypto, created in a scratch schema and dropped in
# the same transaction; the first sign-in upgrades it to Argon2id. The
# password travels on psql's standard input and as a bound parameter, so it is
# in no command line and not in the statement text the server would log on an
# error.
new_password() {
  local out="" chunk
  while :; do
    chunk="$(LC_ALL=C tr -dc 'A-Za-z0-9' <<< "$(head -c 4096 /dev/urandom | LC_ALL=C tr -d '\0')")"
    out="$out$chunk"
    [ "${#out}" -ge 24 ] || continue
    local p="${out:0:6}-${out:6:6}-${out:12:6}-${out:18:6}"
    # The console's password policy: upper, lower, digit and a symbol.
    if [[ "$p" =~ [A-Z] && "$p" =~ [a-z] && "$p" =~ [0-9] ]]; then
      printf '%s' "$p"
      return 0
    fi
    out=""
  done
}

# Sets password_line, what to tell the operator.
set_first_admin_password() {
admin_password="$(new_password)"
force=false
[ "$reset_password" -eq 1 ] && force=true
result="$(compose exec -T postgres psql -U openidx -d openidx -X -qAt -v ON_ERROR_STOP=1 <<SQL
BEGIN;
SET LOCAL app.bypass_rls = 'on';
SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'pgcrypto') AS had_pgcrypto \gset
\if :had_pgcrypto
SELECT n.nspname AS crypto_schema FROM pg_extension e JOIN pg_namespace n ON n.oid = e.extnamespace WHERE e.extname = 'pgcrypto' \gset
\else
CREATE SCHEMA openidx_lite_pw;
CREATE EXTENSION pgcrypto WITH SCHEMA openidx_lite_pw;
\set crypto_schema openidx_lite_pw
\endif
INSERT INTO mfa_policies (name, description, enabled, priority, conditions, required_methods, grace_period_hours, org_id)
SELECT 'Administrators: second factor',
       'Set at installation: an administrator signs in with an authenticator app, a passkey or a push device.',
       true, 10, '{"roles": ["admin", "super_admin"]}', '["totp", "webauthn", "push"]', 72, u.org_id
  FROM users u
 WHERE u.id = '$ADMIN_ID' AND u.password_changed_at IS NULL
   AND NOT EXISTS (SELECT 1 FROM mfa_policies p WHERE p.org_id = u.org_id);
DELETE FROM mfa_policy_grace WHERE user_id = '$ADMIN_ID' AND $force;
UPDATE users
   SET password_hash = :"crypto_schema".crypt(\$1, :"crypto_schema".gen_salt('bf', 12)),
       password_changed_at = now(),
       password_must_change = false,
       failed_login_count = 0,
       locked_until = NULL
 WHERE id = '$ADMIN_ID'
   AND (password_changed_at IS NULL OR \$2::boolean)
RETURNING 'admin-password-set'
\bind '$admin_password' '$force'
\g
\if :had_pgcrypto
\else
DROP EXTENSION pgcrypto;
DROP SCHEMA openidx_lite_pw;
\endif
COMMIT;
SQL
)" || die "could not set the admin password (the database refused; see above)"

password_line=""
if grep -qx 'admin-password-set' <<< "$result"; then
  if [ -n "${OPENIDX_ADMIN_PASSWORD_FILE:-}" ]; then
    ( umask 077 && printf '%s\n' "$admin_password" > "$OPENIDX_ADMIN_PASSWORD_FILE" )
    password_line="  Password  written to $OPENIDX_ADMIN_PASSWORD_FILE"
  else
    password_line="  Password  $admin_password
            Shown this once and stored nowhere: note it now, then change it
            in the console (My Security). Lost it? ./scripts/$PROGRAM.sh --reset-admin-password"
  fi
else
  password_line="  Password  the one set on an earlier run (not shown again).
            Lost it? ./scripts/$PROGRAM.sh --reset-admin-password"
fi
unset admin_password
}
