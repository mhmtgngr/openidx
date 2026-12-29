### Security
- **An organization header a client sends does not reach a published
  application**: `X-Org-Slug` and `X-Org-ID` are removed by the access proxy, on
  the overlay path, and in the APISIX and BrowZer configuration it writes. The
  lite install's application edge now clears the same client headers as the
  production edge and the Helm ingress.

### Upgrade notes
- An application the access proxy serves can get an `X-Org-ID` or `X-Org-Slug`
  header from the route's custom headers. APISIX, BrowZer and the overlay path
  do not send custom headers.
