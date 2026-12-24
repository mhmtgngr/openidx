### Fixed

- Helm: the gateway service is given the address of each service. It had none, so it sent every API call to `localhost`, its own pod. With `networkPolicy.enabled` the services now admit the gateway.
- Helm: `redis.sentinel.enabled=true` works with the bundled Redis. The services were pointed at a master Service that Sentinel mode does not create; they now ask the Sentinels.
- Helm: the API Ingress has no rule for a service that is switched off.
- Publishing an application: a single label given as the public host is completed with `ACCESS_APPS_DOMAIN` instead of being refused, and a host built from the application's name keeps every accented Latin letter (`ș`, `ā`, `þ`, `ħ` were dropped).
- Console: the publish page shows the roles and device trust that discovery suggests for a path as suggestions. It showed them as rules, which a published application does not enforce per path.

### Documentation

- API reference: operations written twice are merged. `POST /oauth/token`, the discovery documents, `/oauth/userinfo` and creating an access request were missing from what a parser reads. Deleting a Ziti service is documented with the status it answers, 200.

### Upgrade notes

- Helm: the Sentinel master's name is `redis.sentinel.masterSet`, the key the bundled Redis reads. `redis.sentinel.masterName` had no effect and is gone from the defaults.
