### Added
- **Applications on the Helm chart have an apps domain.** `ingress.appHosts` (off
  by default) renders an Ingress whose one rule, `*.<domain>`, reaches the access
  service, the proxy that serves applications published through the overlay. A
  name outside the domain is not routed by it. The rule allows 1 GB uploads and
  15-minute idle timeouts for event streams and WebSockets. It has its own
  upstream, a Service `<fullname>-access-service-apps` on the access-service pods.

### Changed
- **The application-host rule removes the client's organization headers.** The
  access service takes the organization from `X-Org-Slug` first, and nothing in
  front of it sets that header on this path, so the rule removes `X-Org-Slug` and
  `X-Org-ID` before proxying. A header the client sent does not reach the
  decision.
- **The application-host rule answers `/metrics` with 404,** on every name under
  the apps domain, so the access service's metrics are not served there. An
  application's own `/metrics` path is not reachable through the rule either.

### Upgrade notes
- Nothing changes on an install that leaves `ingress.appHosts` unset: the default
  render, and the production and CI renders, are byte-for-byte what they were.
- To serve applications on an apps domain, set `ingress.appHosts.domain` and
  `ingress.appHosts.tlsSecretName`, and set `accessService.ziti.identitySecret` to
  the Secret holding the overlay identity. The chart refuses to render the rule
  without the identity Secret, because an identity in an emptyDir is lost on a
  restart.
- The chart also refuses the rule unless `config.defaultOrgFallback` is `true`.
  The access service takes an application host's organization from its route, but
  signing in does not yet work on the OAuth side with the fallback off: the token
  exchange names no organization and the `access-proxy` client belongs to one.
  Application hosts are for single-tenant installs until it does.
- On a name an enabled route serves, every path outside `/access/.auth/` goes to
  the application. A name under the apps domain that no enabled route serves is
  answered by the access service itself (its management API, `/downloads`,
  `/mcp` and health probes included).
- With `networkPolicy.enabled` and the remote-support sticky Ingress disabled, the
  access-service policy now admits ingress-nginx when `ingress.appHosts` is on, so
  application requests are not dropped.
- The controller must allow snippet annotations (`allow-snippet-annotations`), as
  it already must for the origin-verify check. ingress-nginx 1.12 and later also
  need `annotations-risk-level: Critical`; this is not verified on a live
  controller.
