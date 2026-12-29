### Added
- **SAML sign-on that starts at the application works.** With
  `SAML_IDP_ENABLED=true`, an AuthnRequest from a registered service provider
  takes the person through the same sign-in, second factor and application
  rules as OpenID Connect, then returns them signed in. Each service provider
  has an application where you set who may sign in.

### Changed
- IdP-initiated SAML sign-on applies the same rules, and uses the browser's
  sign-in. It no longer accepts an API token or the `openidx_session` cookie.
- A logout request from a SAML service provider also ends the OpenIDX sign-in
  its assertion was issued from.

### Fixed
- The page that returns a SAML response submits itself in browsers; the
  service's content security policy stopped its script.
- A service provider's page can post a SAML message to OpenIDX.
- SAML requests carrying a DTD or a second element are refused, and a query
  signature is checked against the same parameters the request is read from.

### Upgrade notes
- If you set `SAML_IDP_ENABLED=true` for IdP-initiated sign-on, SP-initiated
  sign-on is on after the upgrade.
- Migration 285 creates an application for every registered SAML service
  provider, with no assignment required.
- A service provider that signs its requests must send `Destination`, as the
  SAML bindings require.
