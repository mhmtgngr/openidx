### Added

- The install checks now publish an application and open it through the built-in proxy, on the lite install, the production Compose install and the Helm chart on kind: the assigned person gets it, others are refused, and the kill switch cuts access within 5 seconds (`scripts/published-app-smoke.sh`). The README's maturity table has a row for the access proxy and application publishing.
