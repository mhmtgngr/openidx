### Fixed
- **The Helm chart's default key address names the OAuth Service the chart
  creates.** `OAUTH_JWKS_URL` was `http://oauth-service:8006/...`, a name no
  Service of the chart has, so on a default install token verifiers could not
  fetch the signing keys and signing in on an application host failed. With
  `config.oauthJwksUrl` empty (now the default) it is derived from the release:
  `<fullname>-oauth-service`, its Service port, and https when
  `serviceTLS.enabled` is on.

### Upgrade notes
- A `config.oauthJwksUrl` you set is used as before, and so is a workaround such
  as a full Service name. An upgrade with `--reuse-values` carries the old
  default forward as if you had set it: add `--set config.oauthJwksUrl=""`.
- With `oauthService.enabled=false` and no `config.oauthJwksUrl`, the chart now
  refuses to render. Set the JWKS endpoint of the OAuth service you use. If you
  relied on a Service of your own named `oauth-service`, set its address.
