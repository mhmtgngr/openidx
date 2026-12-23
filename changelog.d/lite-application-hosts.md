### Added
- **The lite install can serve published applications at their own host names.** With `OPENIDX_APPS_DOMAIN` and the operator's wildcard certificate (`OPENIDX_APPS_TLS_CERT`, `OPENIDX_APPS_TLS_KEY`), the console's nginx answers `*.<domain>` over TLS and passes each request to access-service with its original Host. The block has its own body limit (1 GB), passes event streams and WebSocket upgrades unbuffered, and does not inherit the console's headers or compression. Unset, nothing changes.

### Security
- **A name no application owns gets no answer on the application port.** The connection is closed (444); nothing is proxied.
- **The application edge drops client-sent organization and forwarding headers.** `X-Org-Slug` and `Forwarded` from the client are removed; `X-Forwarded-For`, `X-Forwarded-Proto`, `X-Forwarded-Host` and `X-Real-IP` are set by the edge, so the access decision reads the edge's values only.

### Upgrade notes
- Nothing changes until `OPENIDX_APPS_DOMAIN` is set. The lite compose file now publishes `127.0.0.1:8443` (`OPENIDX_APPS_PORT`) by default; nothing listens on it until the domain is set.
- The certificate is the operator's: the product has no ACME client, and a wildcard certificate needs a DNS-01 challenge or a certificate you already hold. Its key must be readable by UID 1001, the user the console's nginx runs as.
- Sign-in on an application host returns to `https://<app>/access/.auth/callback`. Publish port 443 (`OPENIDX_APPS_PORT=443`), or put a load balancer that forwards 443 in front; a non-default port in the return address does not match the registered callback.
- The Helm chart and the production compose file do not change in this release; application hosts there come in later slices.
