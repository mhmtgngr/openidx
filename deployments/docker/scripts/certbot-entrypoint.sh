#!/bin/sh
# Obtains and renews the edge's Let's Encrypt certificate (--profile letsencrypt).
#
# The nginx service answers the challenge on port 80, and picks the certificate
# up by itself within a minute, so nothing here reloads it. A failed attempt is
# tried again an hour later: Let's Encrypt allows five failures per hour.
set -u

DOMAIN="${CERTBOT_DOMAIN:?CERTBOT_DOMAIN is not set}"
EMAIL="${CERTBOT_EMAIL:?CERTBOT_EMAIL is not set}"
WEBROOT="/var/www/certbot"
LIVE="${CERTBOT_LIVE_DIR:-/etc/letsencrypt/live}"

set -- certonly --webroot --webroot-path "$WEBROOT" --email "$EMAIL" --agree-tos \
  --non-interactive --keep-until-expiring --cert-name "$DOMAIN" --domain "$DOMAIN"
for name in $(echo "${CERTBOT_EXTRA_DOMAINS:-}" | tr ',' ' '); do
  set -- "$@" --domain "$name"
done
if [ "${CERTBOT_STAGING:-false}" = "true" ]; then
  echo "certbot: using Let's Encrypt's staging environment; browsers do not trust its certificates"
  set -- "$@" --staging
fi

trap 'exit 0' INT TERM
while :; do
  # --keep-until-expiring makes this a renewal check when a certificate exists.
  if certbot "$@" && [ -s "$LIVE/$DOMAIN/fullchain.pem" ]; then
    wait_seconds=43200
  else
    echo "certbot: no certificate for $DOMAIN; does the name point here, with port 80 open? Next attempt in an hour" >&2
    wait_seconds=3600
  fi
  [ "${CERTBOT_ONCE:-false}" = "true" ] && exit 0
  sleep "$wait_seconds" &
  wait $!
done
