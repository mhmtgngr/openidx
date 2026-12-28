### Security
- **A QR sign-in code works only for the browser it was drawn for.** Someone
  who saw the code on the screen could be signed in by its owner's approval.
- **The PAM broker overlay sets `guacadmin`'s password before the brokers
  start.** Both brokers kept the Guacamole schema's default password, on
  published ports. Existing installs are corrected on the next start.
- **An invitation's one-time token is no longer written to the logs.** It
  travels in the request path, which the services and the edge logged whole.

### Upgrade notes
- With `docker-compose.pam-broker.yml`, `guacadmin`'s password becomes
  `GUACAMOLE_ADMIN_PASSWORD` (direct broker) and `GUACAMOLE_ZITI_ADMIN_PASSWORD`
  (OpenZiti broker) on every start, also if you had changed it by hand. On
  Kubernetes, run `guacamole-admin-password.sh` against both databases.
