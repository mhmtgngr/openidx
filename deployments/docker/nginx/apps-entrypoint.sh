#!/bin/sh
# Renders the application-host server block (apps.lite.conf.template) into
# conf.d, for the lite install's console nginx. The official nginx image runs
# every /docker-entrypoint.d/*.sh before it starts nginx; compose mounts this
# file there as 40-openidx-apps.sh.
#
# OPENIDX_APPS_DOMAIN unset: remove any earlier rendering and write nothing, so
# the console's nginx serves the console's names only, as before.
# OPENIDX_APPS_DOMAIN set: refuse a value that is not a lower-case host name
# with a dot, and a missing certificate or key, so nginx does not start on a
# half-configured edge. Then render the template with the domain and the
# certificate directory.
#
# OPENIDX_APPS_TEMPLATE, OPENIDX_APPS_OUTPUT and OPENIDX_APPS_CERT_DIR have the
# container's paths as defaults; tests set them to point elsewhere.
set -eu

template="${OPENIDX_APPS_TEMPLATE:-/etc/openidx/apps.conf.template}"
output="${OPENIDX_APPS_OUTPUT:-/etc/nginx/conf.d/apps.conf}"
cert_dir="${OPENIDX_APPS_CERT_DIR:-/etc/openidx/apps-tls}"
domain="${OPENIDX_APPS_DOMAIN:-}"

if [ -z "$domain" ]; then
    rm -f "$output"
    exit 0
fi

valid=1
case "$domain" in
    *[!a-z0-9.-]*) valid=0 ;;
    .*|*.|*..*) valid=0 ;;
    *.*) ;;
    *) valid=0 ;;
esac
if [ "$valid" -ne 1 ]; then
    echo "openidx apps: OPENIDX_APPS_DOMAIN must be a lower-case host name with a dot, such as apps.example.com" >&2
    exit 1
fi

for f in fullchain.pem privkey.pem; do
    if [ ! -s "$cert_dir/$f" ]; then
        echo "openidx apps: $cert_dir/$f is missing or empty; set OPENIDX_APPS_TLS_CERT and OPENIDX_APPS_TLS_KEY to the operator's certificate and key" >&2
        exit 1
    fi
done

tmp="$output.tmp"
sed -e "s|@APPS_DOMAIN@|$domain|g" -e "s|@APPS_CERT_DIR@|$cert_dir|g" "$template" > "$tmp"
mv "$tmp" "$output"
