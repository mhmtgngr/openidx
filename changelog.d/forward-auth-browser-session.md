### Fixed
- **Forward-auth admits a signed-in browser outside development.** The edge's
  question to `/api/v1/access/auth/decide` no longer needs a bearer token: a
  browser with only its proxy session cookie was answered `401`. A request with
  no session is redirected to sign in, and so is one for a host no route serves.
  The question is decided in the organization of the route it is about, also
  with `DEFAULT_ORG_FALLBACK` off.
