# SAML 2.0 Identity Provider - OpenIDX

OpenIDX is a SAML 2.0 identity provider. The oauth-service publishes IdP
metadata, signs people in to registered service providers (starting at the
service provider or at OpenIDX), and takes part in Single Logout in both
directions.

> **SAML sign-on is off until you turn it on.** Set `SAML_IDP_ENABLED=true` on
> the oauth-service. Until then both ways of signing on answer
> `404 saml_idp_disabled`. An installation that already set it for
> IdP-initiated sign-on has SP-initiated sign-on too from this release.

OpenIDX is not a SAML service provider. It does not consume assertions from
another identity provider, so there is no assertion consumer service in
OpenIDX to test with forged assertions. The negative assertion tests below run
against the two external service providers instead, and the Go tests cover the
SAML messages OpenIDX does receive: AuthnRequests and LogoutRequests.

## Set it up in the console

1. Turn SAML sign-on on: `SAML_IDP_ENABLED=true` on the oauth-service (Helm:
   `config.samlIdpEnabled=true`).
2. Go to **Resources & Access > Applications > SAML Providers**. The page says
   whether SAML sign-on is on.
3. Click **Download IdP Metadata** and load the file into the service provider.
4. Click **Add Service Provider**, fill in **Name**, **Entity ID** and **ACS
   URL (Assertion Consumer Service)**, and click **Create**.
5. Limit who may sign in on the provider's application, under
   [The service provider's application](#the-service-providers-application).

For a walk through with checks, see
[your first single sign-on](https://github.com/mhmtgngr/openidx/blob/main/docs/docs/guide/first-sso.md#saml-variant).

## Endpoints

| Endpoint | Binding | Purpose |
| --- | --- | --- |
| `GET /saml/idp/metadata` | | IdP metadata: entity ID, signing certificate, SSO and SLO endpoints |
| `GET /saml/idp/sso`, `POST /saml/idp/sso` | HTTP-Redirect, HTTP-POST | SP-initiated sign-on: receives the AuthnRequest |
| `GET /saml/idp/sso/unsolicited?sp_entity_id=<id>&RelayState=<state>` | | IdP-initiated sign-on to a registered service provider |
| `GET /saml/idp/sso/continue`, `GET /saml/idp/sso/resume` | | The browser's steps of a sign-on: before and after the sign-in page. Nothing else uses them |
| `GET /saml/idp/slo`, `POST /saml/idp/slo` | HTTP-Redirect, HTTP-POST | Single Logout: a LogoutRequest from an SP, or a request from the signed-in user to log out everywhere |
| `/api/v1/saml/service-providers` | | Management API: register, update, import metadata, rotate certificates. Needs the `admin` or `super_admin` role; any other caller gets `403`. With `STEPUP_GATE` on, a write also needs a recently verified second factor, as admin-api's writes do (`403 step_up_required`) |

The code is in `internal/oauth/saml.go`, `internal/oauth/saml_sso.go`,
`internal/oauth/saml_slo.go`,
`internal/oauth/saml_sp.go` and `internal/oauth/saml_metadata.go`.

## Signing in

A SAML sign-on goes through the same code as an OpenID Connect sign-in:

1. The AuthnRequest is checked (below), kept on the server for ten minutes and
   bound to the browser with a cookie.
2. A browser with a live OpenIDX session is answered from it. Otherwise it goes
   to the sign-in page, where the password, second factor, risk, temporary
   password and session limit rules apply as they do for any application.
3. OpenIDX posts a signed Response to the ACS URL registered for the service
   provider, with `InResponseTo` naming the request. `RelayState` comes back
   unchanged. A request is answered once.

### The service provider's application

Each service provider has an application under **Applications**, with protocol
`saml`. Who may sign in is set there, as for any application: **Manage Access**
and **Require assignment to sign in** (binding when
`ACCESS_ASSIGNMENT_ENFORCE` is on), access conditions, and consent. MFA
policies apply by user and group. A disabled application signs nobody in. If
you delete the application, the provider signs nobody in, and the application
is not created again; delete the service provider and register it again.
Service providers registered before this release get their application on
upgrade, with no assignment required.

### What the service provider asked for

| In the request | What OpenIDX does |
| --- | --- |
| `ForceAuthn="true"` | The person signs in again, even with a session |
| `IsPassive="true"` | Answered from a session without showing anything, or with the status `NoPassive` |
| `RequestedAuthnContext` | `PasswordProtectedTransport`, `Password`, `unspecified` and `https://refeds.org/profile/mfa` are supported, with `exact` or `minimum`. Asking for only the `mfa` class asks for a second factor. Anything else, or naming no class, is answered `NoAuthnContext`. The assertion names what the session proved, so a person who signed in with a passkey or an upstream provider does not meet `exact` `PasswordProtectedTransport`: have the service provider name no class |
| `NameIDPolicy` | `emailAddress`, `persistent`, `transient` and `unspecified`. The format registered for the service provider wins |
| `Subject` | Not supported (`RequestUnsupported`) |
| `ProtocolBinding` | HTTP-POST only (`UnsupportedBinding`) |

A refusal that comes from a genuine request is sent to the registered ACS URL
as a signed Response with a status and no assertion: `NoPassive`,
`NoAuthnContext`, `AuthnFailed`, `RequestDenied` (not allowed to use the
application) and the ones above. A request that cannot be trusted gets an error
page. A refusal the sign-in page itself makes (a wrong password, not assigned,
device or risk) is shown on that page, as for an OpenID Connect application.

## What the IdP sends

Every Response is signed, and so is the assertion inside it. The assertion is
signed first. If the service provider asked for encryption, the signed
assertion is then encrypted. The Response around it is signed last, so the
Response signature covers the bytes that are sent, including the ciphertext.
SAML2Int requires the Response signature (\[SDP-IDP30\]). Service providers that
check only the assertion signature find it there too. A Response is never
built without a signature.

| Property | Value |
| --- | --- |
| Signature | enveloped XML Signature, RSA-SHA256, SHA-256 digest, exclusive canonicalization |
| Signing key | the active key in the signing-key store; its certificate is in the metadata |
| Assertion encryption | AES-256-GCM (`http://www.w3.org/2009/xmlenc11#aes256-gcm`), key transport RSA-OAEP (`http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p`), `EncryptedKey` inside the `EncryptedData` `KeyInfo` |
| Response binding | HTTP-POST to the ACS URL registered for the service provider |
| LogoutResponse | HTTP-Redirect, signed over the query string (SAML Bindings 3.4.4.1) |
| LogoutRequest to an SP | sent over the back channel to the SP's HTTP-Redirect SLO URL, signed over the query string |

The signing library is `github.com/russellhaering/goxmldsig` on
`github.com/beevik/etree`. Encryption uses the Go standard library.

If a service provider has `encryption_enabled` set and OpenIDX cannot encrypt
to it (no usable RSA certificate), sign-on fails with an error. OpenIDX does
not send that SP a plaintext assertion instead.

## What the IdP accepts

### AuthnRequest

A request is refused with an error page, and nothing is sent to the service
provider, when:

- it is not one SAML 2.0 `AuthnRequest` element, or it carries a DTD;
- its issuer is not a service provider registered in this organization, or the
  service provider is disabled;
- it names an AssertionConsumerServiceURL the service provider did not
  register;
- it carries a signature that does not verify against the service provider's
  registered certificate. This applies to both the query-string signature of
  the HTTP-Redirect binding and an enveloped signature in the XML. A bad
  signature is refused even when signing is optional;
- the service provider must sign its requests and the request is unsigned;
- the signature algorithm is not RSA-SHA256, RSA-SHA384 or RSA-SHA512
  (RSA-SHA1 only with `SAML_ALLOW_SHA1`);
- its `Destination` is not this IdP's SSO endpoint, or it is signed and names
  no `Destination`;
- its `IssueInstant` is more than five minutes old or in the future (three
  minutes of clock skew are allowed), or it is past its `NotOnOrAfter`;
- its ID was used before. The record is kept in Redis; if Redis is
  unavailable the request is refused;
- its `RelayState` is longer than 2048 bytes or holds control characters.

A service provider must sign its AuthnRequests when
`require_signed_authn_requests` is set. Importing metadata that says
`AuthnRequestsSigned="true"` sets it. Importing metadata never clears it.

### LogoutRequest

SAML Profiles 4.4.4.1 requires a LogoutRequest to be authenticated. Over the
browser bindings that means a signature, so OpenIDX refuses a LogoutRequest
unless all of the following hold:

- it is signed by the service provider it names;
- its `Destination` is this IdP's SLO endpoint;
- it was issued no more than five minutes ago, is not dated in the future
  (three minutes of clock skew are allowed), and is not past its own
  `NotOnOrAfter`;
- its ID has not been processed before. The record of processed IDs is kept in
  Redis. If Redis is unavailable, the request is refused.

A LogoutRequest ends only sessions that OpenIDX recorded for that service
provider when it issued the assertion, matched by SessionIndex or NameID, and
with them the OpenIDX sign-in the assertion was issued from.

### Logging out from OpenIDX

`GET /saml/idp/slo` in a signed-in browser asks for confirmation; confirming
ends the OpenIDX session and sends each service provider a LogoutRequest.

## Registering a service provider

The fields that control signing and encryption are:

| Field | Meaning |
| --- | --- |
| `certificate` | The service provider's signing certificate. OpenIDX verifies AuthnRequests and LogoutRequests against it. |
| `encryption_certificate` | The certificate to encrypt assertions to. If it is empty, `certificate` is used. |
| `encryption_enabled` | Encrypt assertions to this service provider. |
| `require_signed_authn_requests` | Refuse unsigned AuthnRequests from this service provider. |

`POST /api/v1/saml/service-providers/import-metadata` reads these fields from
the SP's metadata. It reads the signing and encryption `KeyDescriptor`s, the
HTTP-POST ACS URL, the HTTP-Redirect SLO URL, and `AuthnRequestsSigned`.
Migration 204 (`internal/migrations/sql_v204.go`) adds `encryption_certificate`
and `require_signed_authn_requests`.

A `metadata_url` is fetched from inside your network, so it goes through the
outbound guard (`internal/common/netutil/outbound.go`): a URL that names or
resolves to a loopback, private, link-local, shared or reserved address, or
redirects to one, is refused with 400 and nothing is registered. A service
provider that publishes its metadata on an internal host needs that host in
`OIDX_OUTBOUND_ALLOWLIST`, or its metadata pasted as `metadata_xml`.

## Interoperability testing

The interop suite runs OpenIDX against two service providers that do not use
OpenIDX's SAML code. A service provider built on goxmldsig would accept the
same mistakes OpenIDX makes, so neither service provider uses it.

| Service provider | Version | SAML and XML security stack |
| --- | --- | --- |
| SimpleSAMLphp | 2.5.3.1 (release tarball, SHA-256 checked) | PHP: simplesamlphp/saml2, xmlseclibs |
| Keycloak, as an identity-brokering SP | 26.7.4 (official image, pinned by digest) | Java: Keycloak SAML core on Apache Santuario |

The workflow is `.github/workflows/saml-interop.yml`, and the suite is
`test/interop/saml/`. The suite uses the `samlinterop` build tag. The
workflow runs on changes to the SAML code, and on demand.

### Profiles

Each service provider runs twice, once in each profile:

1. **Signed assertion in a signed Response.** The SP signs its AuthnRequests
   and requires them signed in OpenIDX (`require_signed_authn_requests`). It
   requires a signed Response (SimpleSAMLphp) or a signed assertion (Keycloak)
   and validates the signature against the certificate in the OpenIDX metadata.
2. **Encrypted assertion in a signed Response.** The same, plus the SP
   publishes an encryption key, requires encrypted assertions, and the test
   checks that an `EncryptedAssertion` arrived.

### Flows

| Flow | SimpleSAMLphp | Keycloak |
| --- | --- | --- |
| SP-initiated SSO (signed AuthnRequest over HTTP-Redirect, password sign-in, Response over HTTP-POST) | yes | yes (OIDC login with `kc_idp_hint`, brokered to OpenIDX) |
| IdP-initiated SSO (`/saml/idp/sso/unsolicited`) | yes | yes (to the broker's `/endpoint/clients/<name>` URL) |
| SP-initiated SLO (signed LogoutRequest, signed LogoutResponse) | Go tests only | Go tests only |
| IdP-initiated SLO (signed LogoutRequest over the back channel) | yes | no |

For each sign-on, the identity at the SP must be the user OpenIDX asserted.
After logout, neither the IdP session nor the SP session may remain.

### Negative controls

A test in which the SP accepts everything would pass without testing anything.
So the suite also sends each SP forged Responses and requires the SP to refuse
every one:

| Forgery | SimpleSAMLphp | Keycloak |
| --- | --- | --- |
| signatures removed | refused | refused |
| signed by a key the SP does not trust | refused | refused |
| audience is another SP, re-signed with the IdP key | refused | refused |
| expired, re-signed with the IdP key | refused | refused |
| a genuine Response replayed | refused | not tested |

Before the forgeries, the SP must accept a genuine Response. Otherwise a
refusal would prove nothing.

Replay is a property of the SP, not of the IdP; the SimpleSAMLphp run
covers it, and the Keycloak run has no replay case.

### Go tests run by the unit matrix

These tests run against the real routes and a migrated PostgreSQL. They are in
`internal/oauth/saml_idp_protocol_testdb_test.go`:

- `TestSAMLIdPRefusesAuthnRequestsItMustNotAnswer`: an unknown or disabled
  SP, an unregistered ACS URL, an unsigned request where signing is required
  (both bindings), a wrong key (both bindings), a request altered after
  signing (both bindings), a bad signature where signing is optional, and an
  unsupported SigAlg. It also checks that valid requests are answered.
- `internal/oauth/saml_sso_testdb_test.go`: SP-initiated sign-on through the
  sign-in page, and each refusal and request option listed above.
- `TestSAMLIdPResponsesAreSignedAndEncryptedAsRegistered`: decrypts the
  assertion and verifies both signatures and their placement. It checks that
  the assertion is well-formed when read on its own. It checks that encryption
  that cannot be done fails, and that no Response is built unsigned.
- `TestSAMLIdPInitiatedSSO`: unsolicited sign-on and its refusals.
- `TestSAMLIdPRefusesLogoutRequestsItCannotTrust`: unsigned (both bindings),
  wrong key, wrong Destination, too old, past NotOnOrAfter, dated in the
  future, unknown SP, and replayed LogoutRequests are refused. A valid
  LogoutRequest ends the session and is answered with a signed LogoutResponse.
- `TestParseServiceProviderMetadataFromIndependentSPs`: reads SimpleSAMLphp
  and Keycloak metadata as they publish it.

## Known limits

- Signing in by emailed link or QR code does not complete a SAML sign-on; use
  the password, a passkey or an upstream provider.
- `AllowCreate`, `Scoping`, `ProviderName` and requested attributes are
  ignored.
- OpenIDX signs with RSA keys only, and encrypts only to RSA certificates.
- The Response is always sent over HTTP-POST. HTTP-Artifact is not supported.
- OpenIDX sends LogoutRequests and LogoutResponses only over the
  HTTP-Redirect binding. When metadata lists no HTTP-Redirect SLO endpoint,
  OpenIDX uses the first SLO endpoint listed, and a service provider that
  accepts only HTTP-POST there will not understand the message.
- The admin console does not yet show `encryption_certificate` or
  `require_signed_authn_requests`. Set them through the management API or by
  importing metadata.
