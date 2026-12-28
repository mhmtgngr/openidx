#!/bin/sh
# Issues the certificates of the production install's internal network: one CA,
# and one certificate each for the OpenIDX services, PostgreSQL, the Redis
# instances and the edge's first start. Runs before everything else on every `up`.
#
# Safe to run again: a certificate that is in place, covers the names below and
# has more than 30 days left is kept. A renewed one is read when the containers
# start, so the guide says to recreate them.
#
# /ca  holds the CA's private key. Only this job mounts it.
# /tls holds what the services mount, read-only.
set -eu

CA_DIR="${CA_DIR:-/ca}"
TLS_DIR="${TLS_DIR:-/tls}"
DOMAIN="${DOMAIN:?DOMAIN is not set}"
KEEP_SECONDS=2592000 # 30 days

umask 077
mkdir -p "$CA_DIR" "$TLS_DIR"
chmod 755 "$TLS_DIR"

if [ ! -s "$CA_DIR/ca.key" ] || ! openssl x509 -checkend "$KEEP_SECONDS" -noout -in "$CA_DIR/ca.crt" >/dev/null 2>&1; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
    -keyout "$CA_DIR/ca.key" -out "$CA_DIR/ca.crt" -subj "/CN=OpenIDX internal CA" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
  echo "internal-certgen: new CA"
fi

# trust/ is a directory of its own because SSL_CERT_DIR names it: Go adds what
# is in there to the system's roots, so public addresses keep working.
mkdir -p "$TLS_DIR/trust"
cp "$CA_DIR/ca.crt" "$TLS_DIR/trust/ca.crt"
chmod 755 "$TLS_DIR/trust"
chmod 644 "$TLS_DIR/trust/ca.crt"

# issue NAME OWNER HOST... : a server certificate for the hosts, whose key only
# OWNER can read: a user, or a group written as :GID.
issue() {
  name="$1" owner="$2"
  shift 2
  dir="$TLS_DIR/$name"
  san=""
  for host in "$@"; do san="$san${san:+,}DNS:$host"; done

  # Set on every run, so that a changed owner needs no new certificate.
  own() {
    chown "$owner" "$dir/tls.key"
    case "$owner" in :*) chmod 440 "$dir/tls.key" ;; *) chmod 400 "$dir/tls.key" ;; esac
  }

  if [ -s "$dir/tls.key" ] && [ "$(cat "$dir/names" 2>/dev/null)" = "$san" ] &&
    openssl x509 -checkend "$KEEP_SECONDS" -noout -in "$dir/tls.crt" >/dev/null 2>&1 &&
    openssl verify -CAfile "$CA_DIR/ca.crt" "$dir/tls.crt" >/dev/null 2>&1; then
    own
    echo "internal-certgen: $name kept"
    return 0
  fi

  mkdir -p "$dir"
  rm -f "$dir/tls.key" # read-only, so it cannot be written over
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=%s\n' \
    "$san" >"$CA_DIR/ext"
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout "$dir/tls.key" -out "$CA_DIR/csr" -subj "/CN=openidx-$name" 2>/dev/null
  openssl x509 -req -in "$CA_DIR/csr" -CA "$CA_DIR/ca.crt" -CAkey "$CA_DIR/ca.key" -CAcreateserial \
    -days 825 -extfile "$CA_DIR/ext" -out "$dir/tls.crt" 2>/dev/null
  rm -f "$CA_DIR/csr" "$CA_DIR/ext"
  own
  chmod 644 "$dir/tls.crt"
  chmod 755 "$dir"
  printf '%s' "$san" >"$dir/names" # last: without it the next run starts over
  echo "internal-certgen: $name issued for $*"
}

# The services' user has no fixed number: the image build picks one. They join
# group 10001 instead (group_add in docker-compose.prod.yml). 999 is `redis` in
# its image, 0 is nginx's master.
issue services ":${SERVICES_GID:-10001}" localhost identity-service governance-service provisioning-service \
  audit-service admin-api oauth-service access-service
issue redis "${REDIS_UID:-999}" localhost redis redis-ratelimit redis-revocation
# 70 is `postgres` in postgres:16-alpine.
issue postgres "${POSTGRES_UID:-70}" localhost postgres openidx-postgres
issue edge "${EDGE_UID:-0}" "$DOMAIN"
