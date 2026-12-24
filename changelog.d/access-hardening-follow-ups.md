### Changed

- **The sign-in endpoints under `/access/.auth/` have only their own request limit,** 120 a minute for each client address. The general limit, which is lower and shared with the API, no longer counts them.
- **The Helm chart renders a headless Service, `<fullname>-pods`,** which selects every pod of the release. Nothing connects to it; the access service learns the pods' addresses from it.

### Security

- **Revoking a device also ends login sessions whose refresh token had been revoked before,** with the application sessions signed in from them. A browser on the device that signed in by itself is still not tied to the device; end the user's sessions for that.
- **A new network resource cannot reach the platform's own services by address, inside a CIDR or under another name.** They were refused by name only. While the platform's names cannot be looked up, saving a network resource is refused.
- **On Kubernetes, the pods of the install are refused as publish targets,** not only its Services.
- **A route APISIX serves from an upstream pool removes the same caller headers as the built-in proxy,** also when they are spelled with underscores: identity headers, `Remote-User` and similar, and client-certificate headers.
- **An application that requires a fresh second factor adds that to what the client asks for.** It used to replace a request for a passkey. When the requirement or the login session cannot be read, access is refused or a new factor is asked for; it used to be let through.

### Upgrade notes

- **Network resources saved earlier keep working even when they reach the platform's own services.** The access service logs a warning that names each one whose address or CIDR does; change its target. Editing such a resource is refused until it is changed.
- **A client that reaches an application through APISIX and sends `Remote-User`, `X-Client-Cert` or a similar header itself** no longer gets it through to the application.
