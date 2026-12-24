### Security
- **A federated sign-in sends its code only to an address registered for the
  client.** `/oauth/authorize` with `idp_hint` and no pending login took
  `client_id` and `redirect_uri` from the request and did not compare the
  address with the client's registered addresses, before leaving for the
  provider or when the provider answered. The request is now judged as any
  other authorization request: an unknown client or an address that is not the
  client's is answered with 400 and the sign-in does not start. An installation
  with no enabled identity provider was not affected. (OPENIDX-2026-007)
- **`/oauth/authorize/v2` answers a refused client or address itself.** A
  request naming an unknown client, or a `redirect_uri` that is not the
  client's, was answered with a redirect to that `redirect_uri` carrying the
  error. It is now answered with 400 on the response, as `/oauth/authorize`
  answers it.
- **`/oauth/authorize/v2` applies the access proxy's return-address rule to its
  error answers**, as `/oauth/authorize` does.

### Upgrade notes
- A client that starts a federated sign-in with `idp_hint` must send a
  `redirect_uri` that is registered for it, character for character. The
  console's own sign-in does.
- A caller of `/oauth/authorize/v2` that read the error for an unknown client or
  an unregistered address from a redirect reads it from the 400 response.
