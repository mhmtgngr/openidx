#!/bin/sh
# Starts the production edge: writes the site for DOMAIN, picks its certificate,
# and hands over to apps-entrypoint.prod.sh (application hosts, then nginx).
#
# The certificate is the first of these that is in place:
#   1. fullchain.pem and privkey.pem in OPENIDX_TLS_DIR (yours);
#   2. Let's Encrypt's, from the certbot service (--profile letsencrypt);
#   3. one from the install's internal CA. Browsers warn about it; it is there
#      so that the edge starts, and answers certbot's challenge, before 1 or 2.
# A loop looks again every minute and reloads nginx when the answer changes, so
# a certificate that arrives later or is renewed needs no restart.
set -eu

TEMPLATE="${SITE_TEMPLATE:-/etc/openidx/site.conf.template}"
OUT="${SITE_OUT:-/etc/nginx/conf.d/openidx.conf}"
ACTIVE="${EDGE_ACTIVE_DIR:-/etc/nginx/openidx-tls}"
OWN="${EDGE_OWN_DIR:-/etc/openidx/tls}"
LETSENCRYPT="${EDGE_LETSENCRYPT_DIR:-/etc/letsencrypt/live}"
FALLBACK="${EDGE_FALLBACK_DIR:-/internal-tls/edge}"

if ! printf '%s\n' "${DOMAIN:-}" | grep -Eq '^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$'; then
  echo "edge-entrypoint: DOMAIN must be a lower-case domain name such as openidx.example.com, got: ${DOMAIN:-nothing}" >&2
  exit 1
fi

# pick copies the certificate to use to ACTIVE; true when that changed it.
pick() {
  if [ -s "$OWN/fullchain.pem" ] && [ -s "$OWN/privkey.pem" ]; then
    from="your certificate" cert="$OWN/fullchain.pem" key="$OWN/privkey.pem"
  elif [ -s "$LETSENCRYPT/$DOMAIN/fullchain.pem" ] && [ -s "$LETSENCRYPT/$DOMAIN/privkey.pem" ]; then
    from="Let's Encrypt" cert="$LETSENCRYPT/$DOMAIN/fullchain.pem" key="$LETSENCRYPT/$DOMAIN/privkey.pem"
  else
    from="the internal CA (browsers will warn)" cert="$FALLBACK/tls.crt" key="$FALLBACK/tls.key"
  fi
  if cmp -s "$cert" "$ACTIVE/fullchain.pem" && cmp -s "$key" "$ACTIVE/privkey.pem"; then
    return 1
  fi
  mkdir -p "$ACTIVE"
  (umask 077 && cp "$key" "$ACTIVE/privkey.pem" && cp "$cert" "$ACTIVE/fullchain.pem")
  echo "edge-entrypoint: serving $DOMAIN with the certificate from $from"
}

pick || true
rm -f "$(dirname "$OUT")/default.conf"
# shellcheck disable=SC2016 # the names are for envsubst, not this shell
envsubst '${DOMAIN}' <"$TEMPLATE" >"$OUT"

if [ "${1:-}" = "--render-only" ]; then
  exit 0
fi

(
  while sleep 60; do
    if pick; then
      nginx -s reload || echo "edge-entrypoint: nginx did not reload; it keeps the certificate it has" >&2
    fi
  done
) &

exec /bin/sh /etc/openidx/apps-entrypoint.prod.sh
