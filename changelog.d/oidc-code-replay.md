### Security
- An authorization code used a second time now ends the access token and the refresh tokens the first use bought, as RFC 6749 §4.1.2 asks. The caller must be the client the code was issued to, with its secret or the code's PKCE verifier (#1013).

### Added
- `POST /oauth/userinfo` takes the access token in a form-encoded body as well as in the `Authorization` header (RFC 6750 §2.2). A request that sends it both ways gets 400 (#1013).
