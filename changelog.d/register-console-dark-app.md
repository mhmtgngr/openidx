### Removed
- **The console dark-app registration script is no longer usable.**
  `scripts/register-console-dark-app.sh` wrote a route that claims the service
  name `openidx-console`. That name is reserved for the install, so the
  access-service reconciler did not converge the route. The script now writes
  nothing and exits with an error that says why.

  Upgrade note: do not run the script. A route named `openidx-console` left by
  an earlier run is still not converged; it can be deleted. The dark service
  `openidx-console` is created by the reconciler when `DARK_MODE_TIER1` or
  `DARK_MODE_TIER2` is on, and needs no route.
