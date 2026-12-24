### Fixed
- **The Helm chart's in-cluster addresses name the Services the install
  creates.** With a release name that does not contain `openidx`, or with
  `fullnameOverride`, the PostgreSQL and Redis addresses named Services that do
  not exist; they now follow the dependency charts' own naming.
  `ELASTICSEARCH_URL` is the bundled Elasticsearch's Service, and empty (no
  Elasticsearch) with `elasticsearch.enabled=false`. `pamBroker.db.hostname`
  now defaults to the bundled PostgreSQL. The verification tier fetches the
  keys over https when `serviceTLS.enabled` is on.
- **The access service is told where governance and audit are.** The chart set
  neither `GOVERNANCE_URL` nor `AUDIT_URL`, so it dialled `localhost`: a route
  with a policy refused every request and no access-proxy audit event arrived.
  Both are now set from the chart's Services, or from the new
  `config.governanceUrl` and `config.auditUrl`.
- **A part switched off in the Helm chart stays off.**
  `oauthService.enabled=false`, a service's `pdb.enabled=false`,
  `accessService.ziti.enabled=false` and an alert receiver's
  `sendResolved=false` were each read as `true`. With the OAuth service off,
  the API Ingress no longer routes `/oauth` and `/.well-known`.

### Upgrade notes
- A release whose name contains `openidx`, with no overrides and default
  switches: the rendered changes are the Elasticsearch address, the two new
  settings `GOVERNANCE_URL` and `AUDIT_URL`, and the order of
  `PUBLISH_PLATFORM_HOSTS`.
- Routes that carry a policy are decided by that policy only for the default
  organization, with `config.defaultOrgFallback=true` (the chart's default).
  The access service sends governance no organization with the question, so
  routes of other organizations, and every policy route with the fallback off
  (as in `values-prod.yaml`), are still refused.
- With `serviceTLS.enabled=true` the access service's calls to governance and
  audit, and the verification tier's key fetch, are https. They succeed only if
  the calling pod's system trust store trusts the certificate and the
  certificate carries the Service names. The chart does not add your CA to that
  store. Without that trust, policy routes and key fetches fail and
  access-proxy audit events are lost.
- With `pamBroker.enabled=true`, `postgresql.enabled=false` and no
  `pamBroker.db.hostname`, the chart now refuses to render. Set the hostname
  before upgrading; `openidx-postgresql` keeps the old behaviour.
- Other release names and `fullnameOverride`: the database and Redis addresses
  change to the dependency charts' Services. A value or Service you added to
  work around them needs no change.
- If you set `oauthService.enabled=false`, an upgrade removes the OAuth
  Deployment, its Service and the two Ingress paths that kept rendering. Route
  those paths to the OAuth service you use before upgrading.
- Check for `pdb.enabled=false`, `ziti.enabled=false` or `sendResolved=false`
  in your values: they take effect now.
- `elasticsearch.enabled=false` with no `config.elasticsearchUrl` now means no
  Elasticsearch. If you relied on your own Service named `elasticsearch`, set
  `config.elasticsearchUrl` to it.
- `--reuse-values` carries the old defaults forward as if you had set them: add
  `--set config.elasticsearchUrl=""` and, with the bundled PostgreSQL,
  `--set pamBroker.db.hostname=""`.
