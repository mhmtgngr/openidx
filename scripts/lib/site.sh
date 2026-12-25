# shellcheck shell=bash
# The names of the site an operator script acts on, sourced by the scripts that
# run on the edge host. The product names no site: these come from the
# environment, or from the settings the services themselves run with.
#
#   site_host     the console's public host: OIDX_SITE_HOST, else the host of
#                 OAUTH_ISSUER (environment, then $ENVF)
#   apps_domain   the domain the published applications are under:
#                 ACCESS_APPS_DOMAIN (environment, then $ENVF), else site_host
#                 without its first label
#
# Each prints the name, or says what to set and returns 1.
ENVF="${ENVF:-$HOME/.config/oidx/common.env}"

_site_setting() { # <name>: the environment's value, else the env file's
  local v="${!1:-}"
  if [ -z "$v" ] && [ -r "$ENVF" ]; then
    v=$(sed -n "s/^\(export \)\{0,1\}$1=//p" "$ENVF" | tail -1 | tr -d "\"'\r")
  fi
  printf '%s' "$v"
}

site_host() {
  local h="${OIDX_SITE_HOST:-}"
  if [ -z "$h" ]; then
    h=$(_site_setting OAUTH_ISSUER)
    h=${h#*://}; h=${h%%/*}; h=${h%%:*}
  fi
  if [ -z "$h" ]; then
    echo "ERROR: which site? Set OIDX_SITE_HOST (openidx.example.com), or OAUTH_ISSUER in $ENVF" >&2
    return 1
  fi
  printf '%s\n' "$h"
}

apps_domain() {
  local d; d=$(_site_setting ACCESS_APPS_DOMAIN)
  if [ -z "$d" ]; then d=$(site_host) || return 1; d=${d#*.}; fi
  printf '%s\n' "$d"
}
