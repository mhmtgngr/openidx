### Changed
- **The lite install's application port is 443 by default.** Sign-in on an application host works only when the
  browser uses 443. `scripts/lite-up.sh` warns when the apps domain is set and the port is another one.

### Upgrade notes
- The lite application port now defaults to 443. If you forward 443 to 8443 with a load balancer, or 443 is taken
  on the host, or Docker cannot bind a privileged port, set `OPENIDX_APPS_PORT=8443` in `.env` before upgrading.
