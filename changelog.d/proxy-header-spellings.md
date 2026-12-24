### Security
- **A client can no longer hand an application an identity header spelled with underscores.** `X_Forwarded_User` and the like reached the application, and PHP, WSGI and Rack applications read them as the proxy's own header. The proxy now removes its identity and provenance headers in either spelling, and also removes a client's `X-Forwarded-Port`, `X-Forwarded-Prefix`, `X-Forwarded-Ssl`, `X-Forwarded-Scheme`, `X-Original-URL`, `X-Rewrite-URL` and `X-Original-Host`.

### Upgrade notes
- An application that relied on a client, or a load balancer in front of the access service, sending one of the headers above no longer receives it through the proxy. Set it in the route's `custom_headers` if the application needs a fixed value.
- A route's `custom_headers` that spell an identity header with underscores (for example `X_Forwarded_User`) are no longer sent, and the route API refuses them.
- On a route carried over the overlay and hosted by access-service, the hosting hop removes these headers too, including ones set by the route's `custom_headers`.
