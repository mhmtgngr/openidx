### Added
- **Applications on the Helm chart have an apps domain.** `ingress.appHosts` (off
  by default) renders an Ingress whose one rule, `*.<domain>`, reaches the access
  service, the proxy that serves applications published through the overlay. A
  name outside the domain is not routed by it. The rule allows 1 GB uploads and
  15-minute idle timeouts for event streams and WebSockets.

### Changed
- **The application-host rule removes the client's organization headers.** The
  access service takes the organization from `X-Org-Slug` first, and nothing in
  front of it sets that header on this path, so the rule removes `X-Org-Slug` and
  `X-Org-ID` before proxying. A header the client sent does not reach the
  decision.

### Upgrade notes
- Nothing changes on an install that leaves `ingress.appHosts` unset: the default
  render is byte-for-byte what it was.
- To serve applications on an apps domain, set `ingress.appHosts.domain` and
  `ingress.appHosts.tlsSecretName`, and set `accessService.ziti.identitySecret` to
  the Secret holding the overlay identity. The chart refuses to render the rule
  without the identity Secret, because an identity in an emptyDir is lost on a
  restart. The controller must allow snippet annotations (`allow-snippet-annotations`),
  as it already must for the origin-verify check.
- With the remote-support sticky Ingress enabled, the application-host rule shares
  its upstream and its hash. Application requests carry no session id, so they all
  reach one access-service pod. That is a known limit of the shared upstream, not
  yet measured on a controller.
