### Security

- **In the Docker Compose files only APISIX can reach etcd.** etcd holds the gateway's routes and answers without a password, and every service shared a network with it. It is now on a network of its own, `etcd-network`, with APISIX. The next `docker compose up -d` recreates both containers; the stored routes stay.

### Fixed

- **The log line for `OIDX_TRUSTED_PROXIES=*` says what the setting does.** It claimed that `X-Forwarded-For` is believed from everyone. The client IP is in fact the connecting peer's. Behaviour is unchanged.
