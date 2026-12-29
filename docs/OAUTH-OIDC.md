# OAuth 2.0 & OpenID Connect Provider - OpenIDX

## What is OAuth 2.0 and OpenID Connect?

**OAuth 2.0** is the industry-standard protocol for authorization, allowing applications to obtain limited access to user accounts.

**OpenID Connect (OIDC)** is an authentication layer built on top of OAuth 2.0, providing identity verification and user information.

### Key Benefits

✅ **Single Sign-On (SSO)** - Users log in once and access all connected applications
✅ **Secure Delegation** - Apps access resources without exposing passwords
✅ **Standard Protocol** - OAuth 2.0 and OIDC, so standard client libraries can integrate; four plans of the OpenID Foundation conformance suite pass in the project's own [nightly run](#conformance-testing-openid-foundation-suite), with dated waivers
✅ **Identity Provider** - Become the central authentication authority
✅ **Cost Savings** - Replace Auth0, Okta, or Azure AD with OpenIDX

## Use Cases

### 1. Enterprise SSO
Enable employees to log into all company applications with a single set of credentials:
- Internal applications (CRM, HR systems, project management)
- Third-party SaaS applications
- Custom-built applications

### 2. Customer Identity (CIAM)
Provide secure authentication for your customers:
- Mobile apps
- Web applications
- API access

### 3. Partner/B2B Access
Allow partners and vendors to access your systems securely:
- Scoped permissions
- Temporary access tokens
- Audit trail

### 5. Single Sign-On with External Providers
Enable users to sign in with their existing accounts from other identity providers (IdPs).

> **Experimental.** An enterprise OIDC provider is reached through its
> discovery document. For social sign-in, Google, GitHub and Microsoft are
> called at their fixed endpoints, and any other social provider at Keycloak's
> endpoint paths (`<issuer>/protocol/openid-connect/...`), so one that does not
> serve those paths does not work. A SAML provider can be configured, but
> OpenIDX is not a SAML service provider, and nothing signs a user in through
> it. The sign-in round trips are tested against a stand-in provider only. See the
> [maturity matrix](https://github.com/mhmtgngr/openidx#feature-maturity).

**Use Case:**
- Allow users to "Login with Google"
- Federate with a corporate Okta or Azure AD
- Act as a service provider (SP) in a larger identity ecosystem

**Flow:**
1. User chooses to sign in with an external provider (e.g., Google).
2. OpenIDX redirects the user to the external IdP's login page.
3. User authenticates with the external IdP.
4. The IdP redirects the user back to OpenIDX with an authorization code.
5. OpenIDX exchanges the code for tokens, verifies the user's identity, and performs Just-In-Time (JIT) provisioning if the user is new.
6. OpenIDX issues its own session and access tokens to the client application.

## Architecture

```
┌─────────────────┐
│  User Browser   │
└────────┬────────┘
         │ 1. Authorize Request
         ▼
┌─────────────────────────┐
│   OpenIDX OAuth Service │
│   (Identity Provider)   │
└────────┬────────────────┘
         │ 2. Login + Consent
         │ 3. Authorization Code
         ▼
┌─────────────────┐
│  Client App     │──────┐
└─────────────────┘      │
         │               │ 4. Exchange Code for Token
         ▼               ▼
┌──────────────────────────┐
│   OpenIDX Token Endpoint │
└────────┬─────────────────┘
         │ 5. Access Token + ID Token
         ▼
┌─────────────────┐
│  Protected API  │
└─────────────────┘
```

## Supported OAuth 2.0 Flows

### 1. Authorization Code Flow (Recommended)
Most secure flow for web and mobile applications.

**Use Case:** Web applications, mobile apps

**Flow:**
1. Client redirects user to `/oauth/authorize` (a GET, or a form POST; see
   [The authorization endpoint](#the-authorization-endpoint))
2. User logs in and grants consent
3. OAuth service redirects back with authorization code
4. Client exchanges code for tokens at `/oauth/token`

### 2. Authorization Code Flow with PKCE
Enhanced security for public clients (mobile/SPA).

**Use Case:** Mobile apps, single-page applications

**Additional Security:** Code challenge/verifier prevents authorization code interception

### 3. Refresh Token Flow
Obtain new access tokens without re-authentication.

**Use Case:** Long-lived sessions

### 4. Client Credentials Flow
Machine-to-machine authentication.

**Use Case:** Backend services, API clients

Only a confidential client may use it (RFC 6749 §4.4): one registered with a
secret, and not as a public client or as the console's **Native/Mobile App**
type, that presents its secret. Every other client is answered
`401 invalid_client`. The token names no user and carries no role.

## OpenID Connect Features

### ID Tokens
JWT tokens containing user identity claims:
- Subject (user ID)
- Email, when the `email` scope was granted (see below)
- Name (given name, family name), when `profile` was granted
- Email verification status, read from the user record rather than assumed
- `sid`, `amr` and `auth_time` from the login session the code was bound to:
  the session id, the authentication methods it recorded (`pwd`, `mfa`, ...)
  and the moment it started. A passkey sign-in records `hwk`, `user` and
  `mfa` when the authenticator verified the person (the UV flag) and `hwk`
  alone when it only tested presence; only the first counts as multi-factor
  for step-up. `auth_time` is the session's start, not the
  token's `iat`: with single sign-on a token minted from a two-hour-old
  session says so, and a client that requested `max_age` gets the number OIDC
  Core §3.1.2.1 obliges the ID token to carry. Without a session (client
  credentials, a code issued with no session bound) none of the three is
  emitted rather than guessed.
- `acr`, the strongest authentication context class the login session
  satisfies when the token is minted (see below). Absent without a session.

### Asking for a stronger sign-in: `acr_values`

A client asks how strongly the person must have signed in with `acr_values`
on `/oauth/authorize` (OIDC Core §3.1.2.1), and reads what it got from the ID
token's `acr` claim. Discovery lists the classes in `acr_values_supported`.

| Class | Satisfied by |
| --- | --- |
| `urn:openidx:pwd` | any session (the first factor) |
| `urn:openidx:mfa` | a second factor verified in this session |
| `urn:openidx:mfa:fresh` | a second factor verified within `STEPUP_MAX_AGE` (or the console's re-authentication interval) |
| `urn:openidx:phishing-resistant` | a passkey or security key as the second factor (amr `hwk`) |

`acr_values` is a list of alternatives: any one class satisfies the request.
Unknown classes are ignored. The comparison is made against what the server
recorded for the session (`sessions.auth_methods`, `sessions.mfa_verified_at`),
never against the request.

When the session does not satisfy the request, no code is issued yet. The
person is asked for a second factor (only a passkey for
`urn:openidx:phishing-resistant`), and the code is issued after it. Backup and
bypass codes are not offered for this step. Under single sign-on the person
goes straight to that step without retyping a password. With `prompt=none` the
client gets `interaction_required` at its `redirect_uri`. An account with no
factor that could satisfy the request gets
`unmet_authentication_requirements`.

An application whose access conditions set **Require a fresh second factor**
(`require_step_up`, `PUT /api/v1/applications/{id}/conditions`) is treated as
asking for `urn:openidx:mfa:fresh` on every sign-in, whatever the client sent.
The access proxy applies the same condition to a proxied application: it reads
the login session behind the proxy session and, when only a fresh factor is
missing on a `GET`, sends the browser through sign-in again with
`acr_values=urn:openidx:mfa:fresh` and back to the page.

### What a scope actually buys

The identity claims a token carries are decided by the scope the grant was
given, in the ID token, the access token and at the UserInfo endpoint alike
(OpenID Connect Core §5.4):

| Scope | Claims |
|---|---|
| `openid` alone | `sub` and the protocol claims. No name, no address. |
| `profile` | `name`, `given_name`, `family_name`, `preferred_username` |
| `email` | `email`, `email_verified` |

A claim whose scope was not granted is **absent**, not empty, so a relying
party cannot mistake "you did not ask" for "the user has no name". An empty
`scope` grants none of them: reading it as "everything" would leave a client
that omits the parameter better off than one that asks honestly.

Scopes are matched as **whole scopes**, never as substrings. A grant carrying
`openidx` does not carry `openid`, and one carrying `offline_access_reports`
does not carry `offline_access`; the first decides whether an ID token is
issued and the second whether a refresh token is. This applies to the
authorization-code grant, the refresh grant and the device-code flow alike.

`email_verified` carries three answers and only one of them is silent. Absent
means the `email` scope was not granted; `false` means it was and the address
is not verified; `true` means it was and the address is. Do not read an absent
value as `false`. The value is read from the user record rather than asserted,
because a relying party uses this claim to decide whether it may match the
identity onto an existing local account by address.

`roles`, `groups` and `permissions` are **not** gated on a scope. They are not
claims about the end user but the authorization facts the resource servers
behind this issuer read, and gating them on `profile` would silently turn
authorization off for a client that asked for `openid` alone.

### UserInfo Endpoint
Retrieve user information using an access token. The response carries exactly
the claims that token's own scope grants, per the table above; a token granted
only `openid` is answered with `sub` and nothing else.

### Introspection and revocation are scoped to the caller

`POST /oauth/introspect` and `POST /oauth/revoke` both require client
authentication, and both answer only for tokens issued to the client that
authenticated.

- A token that is not yours introspects as `active: false`, exactly as a token
  that does not exist does (RFC 7662 §2.2). The refusal carries no `sub`, no
  `client_id` and no `scope`.
- A token that is not yours is not revoked, and the endpoint still answers
  `200` (RFC 7009 §2.1 requires the ownership check; §2.2 already answers 200
  for an unrecognised token). Answering with an error instead would tell a
  registered client which of the tenant's tokens exist.

One asymmetry is deliberate: an access token that names no client at all is
refused by introspection but can still be revoked, because failing toward "the
credential still works" is the wrong direction for a kill switch.

This closes the resource-server pattern, where a separate service introspects
tokens issued to a front end. Re-opening it wants an explicit per-client
permission rather than letting any authenticated client introspect anything in
the tenant.

### Discovery
Automatic service configuration via `.well-known/openid-configuration`.

The document states `request_parameter_supported: false` and
`request_uri_parameter_supported: false` outright. OIDC Discovery 1.0 §3 reads
an absent `request_uri_parameter_supported` as `true`, so leaving it out would
advertise support this server does not have.

### The authorization endpoint

`/oauth/authorize` takes an authorization request by `GET`, with the
parameters in the query string, or by `POST`, with the parameters in an
`application/x-www-form-urlencoded` body (OIDC Core §3.1.2.1). A POST is
handled exactly as a GET with the same parameters, with the same validation,
errors and login redirect. Only the body is read. Parameters in the query
string of a POST are ignored.

`POST /oauth/authorize` with any other body, in practice JSON, is the older
consent submission. It needs an authenticated session and is unchanged. The
`Content-Type` tells the two apart. The consent handler only ever read JSON,
so a form body never reached it with any effect.

A cross-site form POST does not carry the `SameSite=Lax` `openidx_sso` cookie.
Such a request reaches the login page even when the browser has a session, and
single sign-on then completes after the user signs in.

**Request objects are refused.** OpenIDX does not process request objects
(OIDC Core §6). A request carrying `request` is answered with
`request_not_supported`, and one carrying `request_uri` with
`request_uri_not_supported`. Both go to the registered `redirect_uri`, with the
`state` sent outside the object if there is one. The object is not opened, so
a `state` sent only inside it is not returned. The check runs after the
`redirect_uri` is validated, so a request with an unregistered one is still
answered with `400` in-band. `/oauth/authorize/v2` refuses them the same way.
Before, both parameters were ignored and the request went ahead without the
`state` and `nonce` the client had put in the object.

### Single Sign-On across applications
A login completion (password, MFA, passwordless, social, or after consent) sets
a browser cookie, `openidx_sso` (HttpOnly, SameSite=Lax, Secure, 24h). Where the
issuer is an `https` URL the cookie is named `__Host-openidx_sso` and only that
name is read, so a page on a sibling host cannot plant it. Secure
is unconditional: the cookie is a credential, and the issuer is served over
https wherever it is deployed (the compose stack terminates TLS at
`oauth.localtest.me:8446`); a plain-http developer instance gets no SSO. It holds a random token that the session Redis maps to the identity
session; it never carries a session or user id. `GET /oauth/authorize`, after
validating `client_id`, `redirect_uri`, `scope` and `response_type` against the
client exactly as before, reads that cookie:

- A token that resolves to a live, unrevoked, unexpired session of the request's
  tenant goes through the same assignment/ABAC and consent gates as the login
  flow and is redirected to the client with a code — no login page.
- Anything less — no cookie, a token Redis has forgotten, a session revoked,
  expired, deleted or belonging to another tenant, a session older than
  `max_age`, `prompt=login` — falls through to the login flow. A cookie that
  resolves to nothing is cleared.
- `prompt` (OIDC Core §3.1.2.1): `none` never shows UI and is answered at the
  `redirect_uri` with `login_required` (no usable session) or
  `consent_required` (consent outstanding); `login` and `select_account`
  force the login form; `consent` re-shows the consent screen without
  re-authenticating (below). `none` combined with another value, or an
  unknown value, is `invalid_request`.
- A live session that still needs consent (or a `prompt=consent` request) is
  sent to the login UI with `resume=1` on the URL. The login page then posts
  the `login_session` to `POST /oauth/login/resume`, which resolves the
  cookie again and completes the request from that session — the consent
  challenge, then the code bound to the session — so the person approves the
  application without retyping a password. The endpoint refuses with
  `401 login_required` (and the page shows its form) when the request asked
  for the form itself (`prompt=login`, `select_account`), when the session is
  older than the request's `max_age`, or when there is no usable session.
- `max_age` (seconds): a session authenticated longer ago than this
  re-authenticates. Malformed values are `invalid_request`.
- `/oauth/logout` ends the browser session as well: the cookie's session is
  revoked, the Redis mapping deleted and the cookie cleared, whether or not
  the caller supplied `id_token_hint` or a bearer token.
- `GET /oauth/authorize/v2` (the endpoint the mobile authenticator's
  browser-login fallback opens) reads the cookie the same way, with the same
  gates, `prompt` and `max_age` semantics and fallbacks. Its POST
  (`/oauth/authorize/v2` consent) accepts an optional `session_id` and binds
  it to the code only when it is a live session of the authenticated caller
  in this tenant; any other value is refused with `400 invalid_request`. The
  session row is where `sid`, `amr` and `auth_time` come from, so a caller
  must not be able to borrow another user's. No cookie is set on this path.

### RP-initiated logout

`GET|POST /oauth/logout` is the `end_session_endpoint` in discovery and
implements OpenID Connect RP-Initiated Logout 1.0 §2.

- `id_token_hint` — an ID token previously issued to the relying party. Its
  signature is verified (an expired token is still accepted, as the spec
  requires); its `sub` names the user whose sessions end and its `aud` names
  the client.
- `client_id` — the relying party asking. It is how an RP that no longer
  holds the ID token still gets its registered landing page. When both it
  and `id_token_hint` are sent and they disagree, the request is refused with
  `400 invalid_request`: resolving it either way would let a caller aim one
  client's session at a page registered by another.
- `post_logout_redirect_uri` — followed only when it is registered for that
  client. A client with a `post_logout_redirect_uris` list is matched
  **exactly**, path and query included. A client with no list falls back to
  the older rule, which accepts any path on the same scheme+host as one of
  its `redirect_uris`; that fallback exists so an install that upgrades keeps
  working, it is logged with the client id, and registering a list replaces
  it. An unregistered or unverifiable target is refused with `400` — the
  logout itself has already happened either way.
- `state` — returned unchanged as the `state` query parameter on that
  redirect. It is appended to whatever the registered value already carries,
  and nothing is appended when no state is sent.

Register the list with `post_logout_redirect_uris` on
`POST /api/v1/oauth/clients` (and `PUT …/{id}`), at `POST /oauth/register`, or
from the admin console: Applications → the application's menu → Edit
application → **Post-logout redirect URIs**, one per line. The same field is on
the Register application dialog. The console sends it on every save, so an
empty box is an empty list and returns that client to the origin fallback;
saving any other field leaves the registration alone.

An application's detail and list responses report the list as an empty array
when the client has registered nothing and omit the key entirely when there is
no OAuth client behind the tile at all, which is how the console knows whether
to show the field.

### What a logout revokes

A logout by `id_token_hint` (without a bearer), `/oauth/logout-all`, and every
path that severs an account write a per-user revocation cutoff. An access
token that dates from at or before the cutoff is refused at `/oauth/userinfo`
and introspects as `active: false`.

The cutoff is recorded to the microsecond. An access token from the
authorization-code grant carries a private claim, `granted_at_us`: the
microsecond its code was issued, never later than the moment the token was
minted. When the token has it, that time is compared with the cutoff. So a
user who signs out and back in within the same second keeps the new token, and
any token whose code was issued before the logout is refused, however late the
code was redeemed.

An access token from the refresh grant carries the same claim: the microsecond
that refresh began. A device that refreshes just after a cutoff keeps its new
token, and one whose refresh began before the cutoff does not. The time is
when the refresh began, not when its refresh token was issued. Some cutoffs
leave refresh tokens valid on purpose: losing a role cuts the access tokens
that carry it, and the next refresh mints one with the roles the user has now.

An access token from token exchange carries the claim of the token it was
exchanged from: the moment that token dates from. A cutoff that revokes the
subject token revokes the exchanged one as well, even if the exchange came
after the cutoff.

A token without the claim is compared at whole-second precision: it is
refused if its `iat` is in the same second as the cutoff or earlier. That
covers tokens from earlier releases, from the device grant, and from the SAML
fallback. A cutoff written by an
earlier release is whole seconds and reaches to the end of its second. In
both cases a token that could have been minted before the logout is refused.

The token endpoint also refuses an authorization code whose session has been
revoked since the code was issued (`invalid_grant`, `session_revoked`), the
rule the refresh grant already applied. A logout therefore also stops the codes
issued under the sessions it ends.

Both times come from the clocks of the hosts involved, as they always have. A
cutoff and a token minted by different hosts are compared as accurately as
those clocks agree.

### Back-channel logout
When a session stops being live — `/oauth/logout` (with the cookie, an
`id_token_hint` or a bearer), `/oauth/logout-all`, an SSF receiver acting on
an upstream signal, a concurrent-session eviction, a force-login termination,
or the inactivity and absolute-timeout sweeps — every relying party that
session reached is told, per OpenID Connect Back-Channel Logout 1.0. The
relying parties of a session are the client it was created for and every
client holding a refresh token bound to it (that is how a code issued from
the browser session shows up); only those whose registration carries a
`back_channel_logout_uri` in the session's tenant are told.

The logout token is a JWT signed with the ID-token key (`typ`
`logout+jwt`): `iss`, `sub` exactly as the relying party saw it in its ID
token (pairwise or public), `aud` (the client), `iat`, `exp` (two minutes),
`jti`, `events` naming `http://schemas.openid.net/event/backchannel-logout`,
and `sid` — the session id the relying party saw as its ID token's `sid`.
It never carries a `nonce`. It is POSTed as
`application/x-www-form-urlencoded` `logout_token=…`; `200` means the relying
party acted. Delivery is asynchronous and best-effort — one attempt, logged
and audited as `backchannel_logout` delivered/failed — and never delays or
fails the revocation itself: the tokens the session backed are cut by the
revocation marker whether or not the relying party heard.

Register the endpoint with `back_channel_logout_uri` on
`POST /api/v1/oauth/clients` (and `PUT …/{id}`), with
`backchannel_logout_uri` at `POST /oauth/register`, or in the console's
application editor (which writes it, with `pkce_required`, to the backing
OAuth client through `PUT /api/v1/applications/{id}`). It must be https
(http only on localhost).

A session ended by another binary is announced too. The identity service's
session pages, password change, offboarding, lifecycle actions and
deprovisioning, the admin console's revoke-session and revoke-all, the breach
responder, the DSAR delete and restrict, risk remediation, device revoke, the
kill switch and SCIM deprovisioning all end sessions with their own statement
and hold no signing key. Each of them first captures the session — tenant,
user, id and the clients it reached — into `backchannel_logout_pending`
(migration v198, `internal/common/sessionend`), on the handle it already
holds and before its own statement, because six of them delete the row.
oauth-service's drainer resolves the captured clients against the tenant's
registered URIs and delivers the same way. A guard in `sessionend` fails the
build's tests if a function revokes or deletes `sessions` rows without the
capture.

The cookie is set on the response to the login page's request to
`/oauth/login`, so it is stored only when the login UI and the issuer share an
origin — the production layout (nginx serves the console and the issuer from
one host). In the reference compose stack the console (`localhost:3000`) and
the issuer (`oauth.localtest.me:8446`) are different origins, that request is
cross-origin without credentials, and the cookie is never stored: there is no
SSO there, which is what it was before.

## Quick Start

### 1. Register an OAuth Client

```bash
curl -X POST http://localhost:8006/api/v1/oauth/clients \
  -H "Content-Type: application/json" \
  -d '{
    "name": "My Application",
    "description": "My awesome app",
    "type": "confidential",
    "redirect_uris": ["https://myapp.com/callback"],
    "grant_types": ["authorization_code", "refresh_token"],
    "response_types": ["code"],
    "scopes": ["openid", "profile", "email", "offline_access"],
    "pkce_required": true,
    "allow_refresh_token": true,
    "access_token_lifetime": 3600,
    "refresh_token_lifetime": 86400
  }'
```

**Response:**
```json
{
  "id": "uuid",
  "client_id": "client_abc123...",
  "client_secret": "secret_xyz789...",
  "name": "My Application",
  ...
}
```

### 2. Authorization Code Flow

**Step 1: Redirect user to authorization endpoint**

```
GET /oauth/authorize?
  response_type=code&
  client_id=client_abc123&
  redirect_uri=https://myapp.com/callback&
  scope=openid%20profile%20email&
  state=random_state&
  nonce=random_nonce&
  code_challenge=base64url(sha256(verifier))&
  code_challenge_method=S256
```

**Step 2: User authenticates and, if the application requires it, consents**

The login page completes authentication and follows the `redirect_url` the
server returns. When the application has **Require consent** enabled and the
user has not yet approved the requested scopes, the completion endpoint
(`/oauth/login`, `/oauth/mfa-verify`, passkey, push, QR, force-login) answers
`consent_required` with a `consent_session`, the client name and the scopes
instead of a `redirect_url`; the login page renders that as an approval
screen and posts the decision to `POST /oauth/consent`, whose `redirect_url`
carries the code on approval and `error=access_denied` back to the client on
denial. A recorded approval is not asked for again unless the requested
scopes widen.

**Step 3: OAuth service redirects back**

```
https://myapp.com/callback?
  code=auth_code_123&
  state=random_state
```

**Step 4: Exchange authorization code for tokens**

```bash
curl -X POST http://localhost:8006/oauth/token \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=authorization_code" \
  -d "code=auth_code_123" \
  -d "client_id=client_abc123" \
  -d "client_secret=secret_xyz789" \
  -d "redirect_uri=https://myapp.com/callback" \
  -d "code_verifier=original_verifier"
```

**Response:**
```json
{
  "access_token": "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9...",
  "token_type": "Bearer",
  "expires_in": 3600,
  "refresh_token": "refresh_token_123...",
  "id_token": "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9...",
  "scope": "openid profile email offline_access"
}
```

### 3. Configure an External Identity Provider (for SSO)

```bash
curl -X POST http://localhost:8001/api/v1/identity/providers \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Google",
    "provider_type": "oidc",
    "issuer_url": "https://accounts.google.com",
    "client_id": "your-google-client-id.apps.googleusercontent.com",
    "client_secret": "your-google-client-secret",
    "scopes": ["openid", "profile", "email"],
    "enabled": true
  }'
```

### 4. Initiate SSO Flow

To start the SSO flow with an external provider, add the `idp_hint` parameter to the authorization request, using the ID of the identity provider you configured.

```
GET /oauth/authorize?
  response_type=code&
  client_id=client_abc123&
  redirect_uri=https://myapp.com/callback&
  scope=openid%20profile%20email&
  state=random_state&
  nonce=random_nonce&
  code_challenge=base64url(sha256(verifier))&
  code_challenge_method=S256&
  idp_hint=the-id-of-the-google-idp
```

### 5. Get User Info

```bash
curl http://localhost:8006/oauth/userinfo \
  -H "Authorization: Bearer eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9..."
```

**Response:**
```json
{
  "sub": "user-id-123",
  "email": "john.doe@example.com",
  "email_verified": true,
  "name": "John Doe",
  "given_name": "John",
  "family_name": "Doe",
  "preferred_username": "john.doe@example.com"
}
```

### 4. Refresh Access Token

```bash
curl -X POST http://localhost:8006/oauth/token \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=refresh_token" \
  -d "refresh_token=refresh_token_123..." \
  -d "client_id=client_abc123" \
  -d "client_secret=secret_xyz789"
```

## API Endpoints

### Discovery & Metadata

```bash
# OpenID Connect Discovery
GET /.well-known/openid-configuration

# JSON Web Key Set (public keys for token verification)
GET /.well-known/jwks.json
```

### OAuth 2.0 Endpoints

```bash
# Authorization endpoint
GET  /oauth/authorize
POST /oauth/authorize  # form body: an authorization request, as GET
                       # JSON body: consent submission (authenticated)

# Token endpoint
POST /oauth/token

# Token introspection
POST /oauth/introspect

# Token revocation
POST /oauth/revoke

# UserInfo endpoint
GET  /oauth/userinfo
POST /oauth/userinfo
```

### Client Management API

```bash
# List all OAuth clients
GET /api/v1/oauth/clients

# Create OAuth client
POST /api/v1/oauth/clients

# Get client details
GET /api/v1/oauth/clients/:id

# Update client
PUT /api/v1/oauth/clients/:id

# Delete client
DELETE /api/v1/oauth/clients/:id
```

These routes need the `admin` or `super_admin` role in the organization the
request is for. Any other caller gets `403`: a signed-in user without either
role, and a credential that holds no role, such as a client-credentials token
or a service account's API key. The SAML service-provider API
(`/api/v1/saml/service-providers`) and SSF stream management (`/ssf/streams`)
follow the same rule. Dynamic client registration (`POST /oauth/register`) is
opened by the initial access token set in `DCR_INITIAL_ACCESS_TOKEN` instead,
registers clients only in the organization `DCR_ORG_ID` names (by default
`DEFAULT_ORG_ID`), and cannot set `api_access`.

A route that names one client, service provider or stream answers `404` when
the organization the request is for has none by that id, whether it does not
exist or belongs to another organization. The client routes answer it before
they read the request body or change anything.

With `STEPUP_GATE` set to `enforce`, a write on any of these APIs also needs a
second factor verified within `STEPUP_MAX_AGE`, as every admin-api write does.
Otherwise the answer is `403 step_up_required` with the endpoint that clears
it. `observe` records the writes it would have refused. Reads, API keys,
service accounts and client-credentials tokens are never gated.

## Token Types

### Access Token (JWT)
Signed JWT, typed `at+jwt` in its header (RFC 9068 §2.1), containing:
- `sub`: User ID
- `client_id`: OAuth client ID
- `scope`: Granted scopes
- `org_id`: The organization the token was minted in. OpenIDX's APIs accept
  the token only for requests in that organization, except a platform
  admin's, and refuse a token without it (see
  [SECURITY-TENANCY.md](SECURITY-TENANCY.md))
- `openidx_api`: `true` when the application the token was issued to may call
  OpenIDX's own APIs, absent otherwise (see
  [Which applications may call OpenIDX's APIs](#which-applications-may-call-openidxs-apis))
- `iss`: Issuer (OpenIDX URL)
- `iat`: Issued at timestamp
- `exp`: Expiration timestamp
- `granted_at_us`: from the authorization-code, refresh and token-exchange
  grants. The microsecond the code was issued, the refresh began, or the
  exchanged token dates from, compared with a logout's revocation cutoff (see
  [What a logout revokes](#what-a-logout-revokes))

**Signature:** RS256 (RSA-SHA256)

ID tokens, logout tokens and Security Event Tokens are signed with the same
key, so a valid signature does not make a token a bearer. OpenIDX's APIs and
its UserInfo endpoint accept only an access token as a bearer and answer any
other token with `401`; token exchange refuses any other token as subject or
actor, and introspection reports it inactive. An access token is recognised by
its `at+jwt` type or, for a token minted before that header was added, by its
`client_id` claim, which an ID token never carries.

### Which applications may call OpenIDX's APIs
Every application a user signs in to is issued an access token carrying that
user's roles. OpenIDX's own APIs accept it only from an application whose
**May call the OpenIDX API** setting is on: `api_access` on
`POST /api/v1/oauth/clients` and `PUT …/{id}` and on
`PUT /api/v1/applications/{id}`, a checkbox in the console's application
editor, and an "OpenIDX API" marker in the console's applications list. The
issuer then adds `"openidx_api": true` to that application's access tokens.

- **Required** by every OpenIDX API that takes a bearer — the admin,
  identity, governance, provisioning and access APIs, the MCP gateway, device
  enrolment and the audit stream — and by this service's account endpoints:
  `/oauth/logout-all`, `/oauth/session-info`, social account linking and the
  SAML IdP's bearer sign-in. A token without the claim is answered `401`
  (`this application may not call the OpenIDX API`).
- **Not required** by the endpoints a relying party calls: `/oauth/userinfo`,
  introspection, revocation and logout accept any valid access token. API keys
  are not access tokens and are unaffected.
- **Token exchange** issues the claim only when the requesting client has the
  setting and the subject token carried the claim.
- The setting is read when a token is minted, so a change takes effect at the
  application's next token.
- Clients that existed when the setting was introduced (migration v205),
  including the console, desktop and mobile apps, keep it on. A client
  registered afterwards starts with it off, and dynamic client registration
  (`POST /oauth/register`) cannot set it. Access tokens minted before the
  upgrade carry no claim and are refused once; clients refresh or sign in
  again.

### ID Token (JWT)
OpenID Connect identity token containing:
- `sub`: User ID
- `aud`: Client ID
- `iss`: Issuer
- `iat`, `exp`: Timestamps
- `email`, `name`, `given_name`, `family_name`: User claims
- `nonce`: Optional nonce for replay protection

### Refresh Token
Opaque token stored in database:
- Long-lived (default: 24 hours)
- Can be revoked
- Used to obtain new access tokens
- Lives no longer than its session. A refresh token issued from a sign-in is
  bound to that session, and the token endpoint refuses it
  (`invalid_grant`, `session_revoked`) once the session has ended: signed
  out, ended from the Sessions pages or the console, by a password change or
  reset, by the idle or absolute timeout, or by breach containment or the
  kill switch. A token issued by the device authorization grant is bound to
  no session. It ends when it expires, when its user is disabled, or when it
  is revoked, which a password change or reset, revoking all of a user's
  sessions, the lifecycle action `revoke_sessions`, breach containment and
  the kill switch all do.

## Scopes

| Scope | Description |
|-------|-------------|
| `openid` | Required for OpenID Connect, enables ID token |
| `profile` | Access to user profile (name, given_name, family_name) |
| `email` | Access to user email and email_verified |
| `offline_access` | Enables refresh token issuance |

## Security Features

### PKCE (Proof Key for Code Exchange)
- Protects against authorization code interception
- **Required of every public client**, on every authorization path, and of any
  confidential client whose registration sets `pkce_required`
- Uses SHA-256 code challenge; `plain` is refused outright in production and is
  not advertised in discovery, which lists `S256` only

One rule decides this (`internal/oauth/pkce_policy.go`) and every request path
that accepts a client-supplied `code_challenge` calls it: `/oauth/authorize`,
`/oauth/authorize/v2`, the `idp_hint` hop to an external IdP, the consent POST
and the native login-init endpoint. A request that must carry a challenge and
does not is refused at the authorization endpoint — reported to the client at
its registered `redirect_uri` per RFC 6749 §4.1.2.1, not rendered for a user
who cannot act on it — rather than being carried to a login page and failing
after credentials have been spent.

`pkce_required` is set by `POST /api/v1/oauth/clients` and `PUT …/{id}`, by
`POST /oauth/register` (which sets it for every public registration), or from
the console's application editor. Turning it on for a confidential client
requires that client to use PKCE from the next authorization request onward.

### Token Signing
- RSA-2048 key pair generated on startup
- RS256 algorithm for JWT signatures
- Public keys available via JWKS endpoint

### Token Validation
- Signature verification
- Expiration validation
- Issuer validation
- Audience validation (for ID tokens)

### Single-Use Authorization Codes
- Codes deleted after first use
- 10-minute expiration
- Prevents replay attacks
- A code whose session was revoked after it was issued (a logout, the kill
  switch, a deprovision) is refused at the token endpoint

### Token responses are not cacheable
Every response from `/oauth/token`, success or error and for every grant,
carries `Cache-Control: no-store` and `Pragma: no-cache` (RFC 6749 §5.1). So
do the other responses that carry a token, a credential or a token's
contents: `/oauth/device_authorization`, `/oauth/introspect`,
`/oauth/userinfo`, the registration endpoints under `/oauth/register`,
`/oauth/stepup-verify` and the social-login callback.

## Integration Examples

### React Single-Page Application

```javascript
import { AuthProvider, useAuth } from '@openidx/react-auth'

function App() {
  return (
    <AuthProvider
      domain="https://openidx.example.com"
      clientId="client_abc123"
      redirectUri={window.location.origin + '/callback'}
      scope="openid profile email"
    >
      <MyApp />
    </AuthProvider>
  )
}

function MyComponent() {
  const { user, login, logout, isAuthenticated } = useAuth()

  if (!isAuthenticated) {
    return <button onClick={login}>Login</button>
  }

  return (
    <div>
      <h1>Welcome, {user.name}!</h1>
      <button onClick={logout}>Logout</button>
    </div>
  )
}
```

### Node.js Backend API

```javascript
const express = require('express')
const jwt = require('jsonwebtoken')
const jwksClient = require('jwks-rsa')

const client = jwksClient({
  jwksUri: 'https://openidx.example.com/.well-known/jwks.json'
})

function getKey(header, callback) {
  client.getSigningKey(header.kid, (err, key) => {
    callback(null, key.publicKey || key.rsaPublicKey)
  })
}

function verifyToken(req, res, next) {
  const token = req.headers.authorization?.split(' ')[1]

  jwt.verify(token, getKey, {
    issuer: 'https://openidx.example.com',
    algorithms: ['RS256']
  }, (err, decoded) => {
    if (err) return res.status(401).json({ error: 'Invalid token' })
    req.user = decoded
    next()
  })
}

app.get('/api/protected', verifyToken, (req, res) => {
  res.json({ message: `Hello ${req.user.sub}` })
})
```

### Python Flask Application

```python
from flask import Flask, redirect, request, session
from authlib.integrations.flask_client import OAuth

app = Flask(__name__)
app.secret_key = 'your-secret-key'

oauth = OAuth(app)
oauth.register(
    'openidx',
    client_id='client_abc123',
    client_secret='secret_xyz789',
    server_metadata_url='https://openidx.example.com/.well-known/openid-configuration',
    client_kwargs={'scope': 'openid profile email'}
)

@app.route('/login')
def login():
    redirect_uri = url_for('callback', _external=True)
    return oauth.openidx.authorize_redirect(redirect_uri)

@app.route('/callback')
def callback():
    token = oauth.openidx.authorize_access_token()
    user = oauth.openidx.parse_id_token(token)
    session['user'] = user
    return redirect('/')

@app.route('/logout')
def logout():
    session.pop('user', None)
    return redirect('/')
```

## Client Credentials Flow (Machine-to-Machine)

```bash
curl -X POST http://localhost:8006/oauth/token \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=client_credentials" \
  -d "client_id=client_abc123" \
  -d "client_secret=secret_xyz789" \
  -d "scope=api:read api:write"
```

**Response:**
```json
{
  "access_token": "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9...",
  "token_type": "Bearer",
  "expires_in": 3600,
  "scope": "api:read api:write"
}
```

## Configuring Third-Party Applications

### Configure Slack

1. Go to https://api.slack.com/apps
2. Create new app or select existing
3. OAuth & Permissions → Redirect URLs
   - Add: `https://openidx.example.com/oauth/callback`
4. In OpenIDX, register Slack as OAuth client
5. Update Slack app with OpenIDX client credentials

### Configure GitHub

1. GitHub Settings → Developer Settings → OAuth Apps
2. New OAuth App
   - Authorization callback URL: `https://openidx.example.com/oauth/callback`
3. Register in OpenIDX with GitHub client ID/secret

### Configure Custom Application

Any OAuth 2.0 compliant application can integrate:
1. Register client in OpenIDX
2. Configure application with:
   - Authorization URL: `https://openidx.example.com/oauth/authorize`
   - Token URL: `https://openidx.example.com/oauth/token`
   - Client ID and Client Secret
   - Redirect URI

## Monitoring & Analytics

### Key Metrics
- Total OAuth clients
- Active access tokens
- Token refresh rate
- Failed authentication attempts
- Most used scopes
- Client application usage

### Audit Logging
All OAuth events are logged:
- Client registration
- Authorization requests
- Token issuance
- Token revocation
- Failed authentication

## Best Practices

### Security
1. **Always use HTTPS** in production
2. **Enable PKCE** for all public clients
3. **Use short-lived access tokens** (1 hour recommended)
4. **Rotate refresh tokens** after each use
5. **Validate redirect URIs** strictly
6. **Store client secrets** securely (encrypted at rest)
7. **Implement rate limiting** on token endpoint

### Performance
1. **Cache JWKS** responses (public keys rarely change)
2. **Use Redis** for token storage and caching
3. **Set appropriate token lifetimes** to balance security and performance
4. **Monitor token generation rate**

### Integration
1. **Use standard libraries** (avoid custom OAuth implementations)
2. **Implement proper error handling**
3. **Log OAuth flows** for debugging
4. **Test with OAuth playground** tools
5. **Document scopes** clearly for developers

## Troubleshooting

### Common Issues

**Q: "invalid_client" error when exchanging code**
A: Verify client_id and client_secret match registered client

**Q: "invalid_grant" error with PKCE**
A: Ensure code_verifier matches the original used in code_challenge

**Q: Token signature verification fails**
A: Ensure you're using RS256 algorithm and fetching public key from JWKS endpoint

**Q: Refresh token not issued**
A: Check that `offline_access` scope was requested and client allows refresh tokens

### Debug Mode

Enable debug logging:
```bash
export LOG_LEVEL=debug
./oauth-service
```

## Comparing to Competitors

| Feature | OpenIDX | Auth0 | Okta | Azure AD |
|---------|---------|-------|------|----------|
| OAuth 2.0 | ✅ | ✅ | ✅ | ✅ |
| OpenID Connect | ✅ | ✅ | ✅ | ✅ |
| Self-Hosted | ✅ | ❌ | ❌ | ❌ |
| Open Source | ✅ | ❌ | ❌ | ❌ |
| Cost | Free | $$$$ | $$$$ | $$$ |
| PKCE Support | ✅ | ✅ | ✅ | ✅ |
| Custom Branding | ✅ | ✅ | ✅ | Limited |
| Unlimited Clients | ✅ | Limited | Limited | Limited |

## Standards implemented

OpenIDX OAuth/OIDC implements these specifications. The project runs four
OpenID Foundation conformance test plans against it every night
([results](#conformance-testing-openid-foundation-suite)). That is the
project's own run, not a certification, and it does not cover every
specification below; the
[maturity matrix](https://github.com/mhmtgngr/openidx#feature-maturity) has
the current level.

- [RFC 6749](https://tools.ietf.org/html/rfc6749) - OAuth 2.0 Framework
- [RFC 7636](https://tools.ietf.org/html/rfc7636) - PKCE
- [RFC 7519](https://tools.ietf.org/html/rfc7519) - JSON Web Token (JWT)
- [RFC 7517](https://tools.ietf.org/html/rfc7517) - JSON Web Key (JWK)
- [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html)
- [OpenID Connect Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html)

The list above names the specifications the code implements. How closely it
follows them is measured by the conformance run below.

## Conformance testing (OpenID Foundation suite)

`.github/workflows/oidc-conformance.yml` runs the OpenID Foundation's
conformance suite against an OpenIDX stack started in CI, every night and on
demand (issue #958). The suite is the open-source, self-hosted one at
gitlab.com/openid/conformance-suite, pinned to one release in
`test/conformance/suite.env` (its images by digest in
`test/conformance/compose.yml`, its runner scripts by commit).

### Profiles

| Profile | Suite test plan | Variants | Result | Modules | Successes | Failures | Warnings |
|---------|-----------------|----------|--------|---------|-----------|----------|----------|
| Basic OP | `oidcc-basic-certification-test-plan` | discovery, static client | Passes with waivers | 36 | 1713 | 0 | 8 |
| Config OP | `oidcc-config-certification-test-plan` | discovery, static client | Passes | 2 | 37 | 0 | 0 |
| RP-Initiated Logout OP | `oidcc-rp-initiated-logout-certification-test-plan` | `response_type=code`, static client | Passes | 12 | 539 | 0 | 0 |
| Back-Channel Logout OP | `oidcc-backchannel-rp-initiated-logout-certification-test-plan` | `response_type=code`, static client | Passes | 3 | 89 | 0 | 0 |

The figures are the suite runner's totals from the scheduled run on `main` of
28 December 2026. The scheduled run passed on each of the four days from 25 to
28 December 2026. "Passes" means the runner accepted the run: every failure,
warning and skip was covered by a dated waiver (below). This is the project's
own run of the suite, not a certification. The plan list is
`test/conformance/plans.txt`; later runs are under
[the workflow](https://github.com/mhmtgngr/openidx/actions/workflows/oidc-conformance.yml).

Other profiles are not run: Implicit, Hybrid and Form Post (OpenIDX
implements only `response_type=code`), Dynamic OP (dynamic registration is
off unless an operator enables it), Front-Channel Logout, Session Management,
3rd Party-Initiated Login and FAPI 2.0. A profile is added when a customer
needs it, together with whatever OpenIDX must implement for it.

Formal OpenID certification (the Foundation's paid, published
self-certification) is an owner decision and has not been taken. Nothing here
claims certification.

### How the run is set up

- **The stack.** Postgres and Redis as service containers, the eight services
  built with `go build` and started as processes, as in `ci.yml`'s smoke job.
  `APP_ENV=development`, like the smoke job.
- **HTTPS.** The suite requires every endpoint in the discovery document to be
  https, so the issuer is `https://op.openidx.test`, served by an nginx front
  (`test/conformance/edge/nginx.conf`) that proxies to oauth-service. Each run
  makes a throwaway CA and one certificate for the front and for the suite
  (`test/conformance/gen-certs.sh`); oauth-service trusts that CA so it can
  deliver back-channel logout tokens to the suite.
- **The login page.** The suite drives logins with HtmlUnit, which does not
  run the admin console's ES module bundle. The front therefore serves
  `test/conformance/edge/login.html` at `/login`: a page that makes the calls
  the console's login page makes (`/oauth/login`, `/oauth/login/resume`,
  `/oauth/consent`) and follows the redirect they answer with. The protocol
  endpoints under test are OpenIDX's own; the login UI itself is not tested
  by this run.
- **Clients and users.** `test/conformance/setup_openidx.py` signs in as the
  seeded first-run administrator and, through the admin APIs, creates one end
  user per plan (the logout plans end every session of their user) and the
  static clients each plan needs, with the redirect, post-logout and
  back-channel URIs the suite expects. Passwords and client secrets are
  generated per run, masked in the job log and removed from the uploaded
  results (`test/conformance/redact.py`).
- **Running and reporting.** `test/conformance/run-plans.sh` runs the plans,
  one module at a time, through the suite's own runner, `run-test-plan.py` in its scripts directory;
  its exit code decides whether the job is red. `test/conformance/summarize.py`
  writes the per-module table to the run's summary, and the results and logs
  are uploaded as the `oidc-conformance-results` artifact. On `main`, a failing
  run opens or updates one issue titled "OIDC conformance: the nightly run is
  failing", and the first passing run closes it.

### Waivers

A failure, warning or skip passes the run only when a dated entry in
`test/conformance/waivers/expected-failures.json` or
`test/conformance/waivers/expected-skips.json` covers it. The files use the
suite runner's own format plus two fields: `waived-on` (the date) and
`tracking` (the issue that owns the exception). An entry that no longer
matches anything fails the run too, so the list cannot go stale quietly.

| Waived | Module | Kind | Reason |
|--------|--------|------|--------|
| 2026-09-24 | `oidcc-scope-address` | skip | OpenIDX does not offer the `address` scope; it is not in `scopes_supported`, so the suite skips the module. |
| 2026-09-24 | `oidcc-scope-phone` | skip | The same, for the `phone` scope. |
| 2026-09-24 | `oidcc-scope-all` | skip | Asks for `address` and `phone` among others. |
| 2026-09-25 | `oidcc-unsigned-request-object-supported-correctly-or-rejected-as-unsupported` | skip | OpenIDX does not support request objects and says so in discovery. |
| 2026-09-27 | `oidcc-server` | warning | ID tokens carry `roles`, `groups` and `permissions` whatever the scope. |
| 2026-09-27 | `oidcc-scope-email` | warning | With the `email` scope, the ID token carries `email` and `email_verified`. |
| 2026-09-27 | `oidcc-alternate-happy-flow` | warning | The same as `oidcc-scope-email`. |
| 2026-09-27 | `oidcc-scope-profile` | warning | The `profile` scope does not return every standard profile claim. |
| 2026-09-27 | `oidcc-claims-essential` | warning | The `claims` request parameter is not supported. |

No failure is waived. The files are the record; this table follows them.

### Known deviations

These were found by reading the code and in rehearsals of the four plans on
2026-09-24 and 2026-09-25, run outside CI with the pinned suite release. The
nightly run of 28 December 2026 passes with the fixes below and with the
waivers above.

Fixed in #1006; before it, each failed a module:

- **The authorization endpoint accepts POST.** OpenID Connect Core §3.1.2.1
  requires GET and POST; a form-encoded `POST /oauth/authorize` is now handled
  like the same GET (`oidcc-ensure-post-request-succeeds`).
- **The `request` parameter is refused, not ignored.** OpenIDX does not support
  request objects: discovery says `request_parameter_supported: false`, and a
  `request` or `request_uri` is answered with `request_not_supported` /
  `request_uri_not_supported` at the redirect URI. The module then skips, which
  the profile allows, and `expected-skips.json` waives it
  (`oidcc-unsigned-request-object-supported-correctly-or-rejected-as-unsupported`).
- **Token responses carry `Cache-Control: no-store`**, as RFC 6749 §5.1
  requires of every response that contains a token (`oidcc-refresh-token`).

Raise a warning, waived above:

- ID tokens carry `roles`, `groups` and `permissions` whatever the scope, and
  `email` and `email_verified` when `email` is granted (`oidcc-server`,
  `oidcc-scope-email`, `oidcc-alternate-happy-flow`). The first is a recorded
  design choice (see "What a scope actually buys").
- The `profile` scope returns `name`, `given_name`, `family_name` and
  `preferred_username`, not the other standard profile claims
  (`oidcc-scope-profile`).
- The `claims` request parameter is ignored (`oidcc-claims-essential`).

Used to raise a warning, and fixed (#1013):

- **`acr` is returned when `acr_values` is sent**
  (`oidcc-ensure-request-with-acr-values-succeeds`).
- **UserInfo takes the access token in a form-encoded POST body** as well as in
  the `Authorization` header (`oidcc-userinfo-post-body`). A request that sends
  it both ways gets 400.
- **An authorization code used twice ends the tokens it bought**: the access
  token and the refresh tokens (`oidcc-codereuse-30seconds`). This happens for
  the client the code was issued to, with its secret or the code's PKCE
  verifier. Any other caller gets `invalid_grant` and changes nothing.

Found by the first rehearsal and fixed in #1006: a logout that names the user
(an `id_token_hint`) revoked every access token of that user minted up to and
including the second of the logout, because `internal/revocation` compared
whole seconds. The suite starts the next module inside that second, so its
first token was refused at UserInfo, and a person who signed out and back in
within one second met the same refusal. The cutoff is now precise to the
microsecond, and the logout plans no longer wait before signing in.

Modules that end with a screenshot for a human to review (for example the
error page for an unregistered `redirect_uri`, or the logged-out page) pass
the run; the screenshot is in the exported logs. The run does not judge the
screenshots.

### Running it locally

Needs Docker with Compose, Go and Python 3, and ports 443 and 8443 free on
127.0.0.1.

1. Map the two host names to this machine:
   `echo "127.0.0.1 op.openidx.test localhost.emobix.co.uk" | sudo tee -a /etc/hosts`.
2. Make the TLS material:
   `bash test/conformance/gen-certs.sh /tmp/conformance-tls`.
3. Start Postgres and Redis, migrate, and start the services with the
   environment of the `conformance` job in the workflow, including
   `SSL_CERT_FILE=/tmp/conformance-tls/ca-bundle.pem`.
4. Start the suite and the front:
   `CONFORMANCE_TLS_DIR=/tmp/conformance-tls docker compose -f test/conformance/compose.yml up -d`.
   The suite's UI is then at `https://localhost.emobix.co.uk:8443`.
5. Clone the suite at the tag and commit in `test/conformance/suite.env`, and
   install `test/conformance/requirements.txt` into a virtualenv.
6. `python3 test/conformance/setup_openidx.py --out /tmp/conformance-plans`
7. `PYTHON=<virtualenv>/bin/python bash test/conformance/run-plans.sh <suite clone> /tmp/conformance-plans /tmp/conformance-results`
8. `python3 test/conformance/summarize.py --out /tmp/conformance-results --cafile /tmp/conformance-tls/ca.crt`

To run one module, pass the runner a plan with a module list, for example
`oidcc-basic-certification-test-plan[server_metadata=discovery][client_registration=static_client]:oidcc-server`.

To move to a new suite release, change the tag and commit in `suite.env` and
both image references in `compose.yml` in one change; the workflow refuses a
mismatch. A new release can add or tighten checks, so read its notes before
reading a changed result as a change in OpenIDX.

---

**Ready to become an Identity Provider?** 🚀

Start issuing tokens and enabling SSO for all your applications today!
