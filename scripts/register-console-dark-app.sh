#!/usr/bin/env bash
# NO LONGER USABLE. This script registered the admin console as a BrowZer dark
# app: a proxy_routes row whose ziti_service_name is openidx-console.
#
# openidx-console is a service name OpenIDX keeps for the install
# (reservedZitiServiceName, internal/access/ziti_scope.go). The access-service
# reconciler does not converge any route that claims a reserved name, so the
# route was never served over the overlay, whatever CONSOLE_UPSTREAM was. The
# script now writes nothing and exits non-zero.
#
# The dark service openidx-console itself does not need a route: the reconciler
# creates it (hosted on 127.0.0.1:8443) when DARK_MODE_TIER1 or DARK_MODE_TIER2
# is on.
set -euo pipefail

cat >&2 <<'MSG'
ERROR: register-console-dark-app.sh is no longer usable and has written nothing.
The route it registered claims the service name openidx-console, which is
reserved for the install: the access-service reconciler does not converge a
route with a reserved name.
The dark service openidx-console is created by the reconciler itself when
DARK_MODE_TIER1 or DARK_MODE_TIER2 is on; it needs no route.
MSG
exit 1
