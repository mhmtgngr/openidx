#!/bin/sh
# Entrypoint of nginx-proxy in docker-compose.prod.yml.
#
# Renders the application-host block (apps.conf.template) when ACCESS_APPS_DOMAIN
# is set, then starts nginx. With the domain unset nothing is rendered and nginx
# starts with the same configuration as before the block existed.
#
# The values are substituted into nginx configuration, so each one is checked
# against a strict pattern first. A failure stops the edge at start with the
# reason, because nginx would refuse a missing certificate in the same way.
set -eu

TEMPLATE=/etc/openidx/apps.conf.template
mkdir -p /etc/nginx/openidx-apps
rm -f /etc/nginx/openidx-apps/apps.conf

check_path() {
  name=$1
  value=$2
  if ! printf '%s\n' "$value" | grep -Eq '^/[A-Za-z0-9._/-]+$'; then
    echo "apps-entrypoint: $name must be an absolute path of letters, digits, dot, underscore, slash or hyphen, got: $value" >&2
    exit 1
  fi
  if [ ! -r "$value" ]; then
    echo "apps-entrypoint: $name names $value, which this container cannot read; place the operator's certificate in the directory mounted at /etc/openidx/apps-tls (OPENIDX_APPS_TLS_DIR)" >&2
    exit 1
  fi
}

if [ -n "${ACCESS_APPS_DOMAIN:-}" ]; then
  if ! printf '%s\n' "$ACCESS_APPS_DOMAIN" | grep -Eq '^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$'; then
    echo "apps-entrypoint: ACCESS_APPS_DOMAIN must be a lower-case domain name such as apps.example.com, got: $ACCESS_APPS_DOMAIN" >&2
    exit 1
  fi
  check_path OPENIDX_APPS_TLS_CERT "${OPENIDX_APPS_TLS_CERT:-}"
  check_path OPENIDX_APPS_TLS_KEY "${OPENIDX_APPS_TLS_KEY:-}"

  envsubst '${ACCESS_APPS_DOMAIN} ${OPENIDX_APPS_TLS_CERT} ${OPENIDX_APPS_TLS_KEY}' \
    < "$TEMPLATE" > /etc/nginx/openidx-apps/apps.conf
fi

exec nginx -g 'daemon off;'
