# Authentication

OpenIDX provides multiple authentication mechanisms depending on your use case: OAuth 2.0/OIDC for applications, SAML 2.0 for enterprise SSO, and API keys for service-to-service communication.

## OAuth 2.0 / OpenID Connect

OpenIDX is an OAuth 2.0 authorization server and OpenID Connect provider. Four
OpenID Foundation conformance test plans pass in the project's own nightly run,
with dated waivers
([results](../guides/OAUTH-OIDC.md#conformance-testing-openid-foundation-suite)).
This is not a certification.

### Authorization Code Flow with PKCE

The recommended flow for browser-based and mobile applications.

```mermaid
sequenceDiagram
    participant User
    participant App
    participant OAuth as OAuth Service
    participant Identity as Identity Service

    User->>App: Click "Login"
    App->>OAuth: GET /oauth/authorize?<br/>response_type=code&client_id=xxx&redirect_uri=yyy&code_challenge=zzz
    OAuth->>User: Return login page
    User->>OAuth: POST /oauth/login (username, password)
    OAuth->>Identity: Validate credentials
    Identity-->>OAuth: User valid
    OAuth->>OAuth: Verify MFA if enrolled
    OAuth->>OAuth: Generate auth code
    OAuth->>App: 302 Redirect to redirect_uri?code=ccc&state=sss
    App->>OAuth: POST /oauth/token<br/>grant_type=authorization_code&code=ccc&code_verifier=zzz
    OAuth->>App: {"access_token": "...", "id_token": "...", "refresh_token": "..."}
```

#### 1. Authorization Request

```http
GET /oauth/authorize?
    response_type=code
    &client_id=s6BhdRkqt3
    &redirect_uri=https://app.example.com/callback
    &scope=openid profile email
    &state=af0ifjsldkj
    &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM
    &code_challenge_method=S256
```

#### 2. User Authentication

The user is redirected to the login page. After entering credentials (and completing MFA if enrolled), they are redirected back with an authorization code.

```http
HTTP/1.1 302 Found
Location: https://app.example.com/callback?code=AUTH_CODE&state=af0ifjsldkj
```

#### 3. Token Exchange

```http
POST /oauth/token HTTP/1.1
Host: openidx.example.com
Content-Type: application/x-www-form-urlencoded

grant_type=authorization_code
&code=AUTH_CODE
&redirect_uri=https://app.example.com/callback
&client_id=s6BhdRkqt3
&code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk
```

Response:

```json
{
  "access_token": "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9...",
  "id_token": "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9...",
  "refresh_token": "YOUR_REFRESH_TOKEN",
  "token_type": "Bearer",
  "expires_in": 3600,
  "scope": "openid profile email"
}
```

### Client Credentials Flow

For service-to-service authentication without user context.

```http
POST /oauth/token HTTP/1.1
Host: openidx.example.com
Content-Type: application/x-www-form-urlencoded

grant_type=client_credentials
&client_id=CLIENT_ID
&client_secret=CLIENT_SECRET
&scope=api.read
```

Response:

```json
{
  "access_token": "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9...",
  "token_type": "Bearer",
  "expires_in": 3600,
  "scope": "api.read"
}
```

### Refresh Token Flow

Exchange a refresh token for a new access token.

```http
POST /oauth/token HTTP/1.1
Host: openidx.example.com
Content-Type: application/x-www-form-urlencoded

grant_type=refresh_token
&refresh_token=YOUR_REFRESH_TOKEN
&client_id=s6BhdRkqt3
```

### Token Introspection

Validate a token and retrieve its metadata.

```http
POST /oauth/introspect HTTP/1.1
Host: openidx.example.com
Content-Type: application/x-www-form-urlencoded

token=eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9...
```

Response:

```json
{
  "active": true,
  "client_id": "s6BhdRkqt3",
  "token_type": "Bearer",
  "exp": 1710807600,
  "iat": 1710804000,
  "sub": "user-123",
  "aud": ["api.example.com"],
  "iss": "https://openidx.example.com",
  "scope": "openid profile email"
}
```

## SAML 2.0

OpenIDX is a SAML 2.0 Identity Provider (IdP). Applications that support SAML
can use OpenIDX for sign-on and Single Logout. OpenIDX is not a SAML Service
Provider: it has no endpoint that accepts a SAML response from an external
IdP. A SAML provider can be added on the console's Identity Providers page,
but nothing signs a user in through it.

## Signing in through an external OpenID Connect provider

OpenIDX is an OpenID Connect relying party for enterprise providers such as
Microsoft Entra ID, AD FS and Keycloak. `GET /oauth/authorize?idp_hint=<provider id>`
starts the upstream sign-in (with `login_session=<handle>` the stored pending
request is the one completed), and the provider returns to `/oauth/callback`.
Endpoints come from the provider's discovery document; state, nonce and PKCE
are sent; the ID token is fully verified; users are linked by the provider's
`external_id_claim`. The [inbound federation guide](../guides/FEDERATION-INBOUND.md)
covers provider setup, the profile fields and the login page's error codes.

SAML sign-on to a registered service provider is off unless
`SAML_IDP_ENABLED=true`. It starts at the service provider
(`/saml/idp/sso`) or at OpenIDX (`/saml/idp/sso/unsolicited`), and goes
through the same sign-in page and application rules as an OpenID Connect
sign-in.

The IdP metadata is at `/saml/idp/metadata`. Register a service provider in
the Admin Console under **Applications > SAML Providers**, or import its
metadata through `POST /api/v1/saml/service-providers/import-metadata`.

Every Response and every assertion is signed. Assertions are encrypted for
service providers that ask for it. The [SAML guide](../guides/SAML.md) lists
the endpoints, what the IdP accepts and refuses, and the service providers
OpenIDX is tested against in CI.

## API Keys

A script or service can call the Admin API, the Access API and the application
management endpoints with an API key instead of an OAuth token. A key belongs to
a user or to a service account of one organization.

### Creating an API Key

In the console: **Service accounts** > **Create API Key**. Or, for your own user:

```bash
curl -X POST http://localhost:8005/api/v1/api-keys \
  -H "Authorization: Bearer <access-token>" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "reporting",
    "scopes": ["read:users", "read:audit"],
    "expires_at": "2027-12-31T23:59:59Z"
  }'
```

The answer holds the key once, as `key`. Store it securely: it is not shown
again.

### Scopes

A scope is `read:<resource>` or `write:<resource>`. The resource is the first
part of the path after `/api/v1`; the audit paths (`audit-log`,
`audit-retention`, `audit-archives`, `login-history`) share `audit`.

| Request | Scope |
|---------|-------|
| `GET /api/v1/users` | `read:users` |
| `DELETE /api/v1/users/{id}` | `write:users` |
| `GET /api/v1/audit-log` | `read:audit` |
| `POST /api/v1/access/routes` | `write:access` |

`write` does not include `read`. Outside its scopes a key gets 403
`insufficient_scope`, with the scope it needs in `required_scope`. A key without
scopes is not limited by them. Scopes only narrow a key: they give it no role.

### Using an API Key

```bash
curl http://localhost:8005/api/v1/users \
  -H "Authorization: Bearer oidx_..."
```

## Multi-Factor Authentication

OpenIDX supports multiple MFA methods that can be enforced per-user or per-policy.

### TOTP (Time-based One-Time Password)

Users can enroll in TOTP using any authenticator app (Google Authenticator, Authy, etc.).

```bash
# Generate TOTP secret for user
curl -X POST http://localhost:8001/api/v1/identity/users/{id}/mfa/totp \
  -H "Authorization: Bearer TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name": "My Phone"}'

# Verify and enable TOTP
curl -X POST http://localhost:8001/api/v1/identity/users/{id}/mfa/totp/verify \
  -H "Authorization: Bearer TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"code": "123456"}'
```

### WebAuthn / FIDO2

Passwordless authentication using security keys or biometrics.

```bash
# Begin WebAuthn registration
curl -X POST http://localhost:8001/api/v1/identity/users/{id}/mfa/webauthn/register/begin \
  -H "Authorization: Bearer TOKEN"

# Complete WebAuthn registration
curl -X POST http://localhost:8001/api/v1/identity/users/{id}/mfa/webauthn/register/finish \
  -H "Authorization: Bearer TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"credential": "..."}'
```

### Push MFA

Send push notifications to the user's mobile device for approval.

```bash
# Initiate push MFA challenge
curl -X POST http://localhost:8001/api/v1/identity/mfa/push \
  -H "Authorization: Bearer TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"user_id": "user-123", "transaction_id": "txn-456"}'
```

## JWT Token Structure

Access tokens and ID tokens are JWTs signed with RS256.

### ID Token Claims

```json
{
  "iss": "https://openidx.example.com",
  "sub": "user-123",
  "aud": "client-abc",
  "exp": 1710807600,
  "iat": 1710804000,
  "auth_time": 1710803900,
  "nonce": "n-0S6_WzA2Mj",
  "acr": "urn:openidx:mfa",
  "amr": ["pwd", "mfa"],
  "name": "Jane Doe",
  "email": "jane@example.com",
  "email_verified": true,
  "groups": ["developers", "admins"]
}
```

### Access Token Claims

```json
{
  "iss": "https://openidx.example.com",
  "sub": "user-123",
  "aud": ["api.example.com"],
  "exp": 1710807600,
  "iat": 1710804000,
  "jti": "at-abc123",
  "client_id": "client-abc",
  "scope": "openid profile email api.read",
  "roles": ["user"],
  "tenant_id": "tenant-456"
}
```

## JWKS Endpoint

Retrieve the public keys used to verify JWT signatures.

```bash
curl https://openidx.example.com/.well-known/jwks.json
```

Response:

```json
{
  "keys": [
    {
      "kty": "RSA",
      "kid": "key-1",
      "use": "sig",
      "alg": "RS256",
      "n": "...",
      "e": "AQAB"
    }
  ]
}
```

## OIDC Discovery

OpenID Connect Discovery endpoint.

```bash
curl https://openidx.example.com/.well-known/openid-configuration
```

Response:

```json
{
  "issuer": "https://openidx.example.com",
  "authorization_endpoint": "https://openidx.example.com/oauth/authorize",
  "token_endpoint": "https://openidx.example.com/oauth/token",
  "jwks_uri": "https://openidx.example.com/.well-known/jwks.json",
  "userinfo_endpoint": "https://openidx.example.com/oauth/userinfo",
  "introspection_endpoint": "https://openidx.example.com/oauth/introspect",
  "revocation_endpoint": "https://openidx.example.com/oauth/revoke",
  "response_types_supported": ["code", "id_token", "token id_token"],
  "subject_types_supported": ["public"],
  "id_token_signing_alg_values_supported": ["RS256"],
  "scopes_supported": ["openid", "profile", "email", "phone", "address"],
  "claims_supported": ["sub", "name", "email", "email_verified"]
}
```
