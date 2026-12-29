# Good first issues

Ten small changes, each checked against the code on 29 December 2026. They are
written here so that they can be opened as GitHub issues with the
`good first issue` label. Before you start one, check that the problem is still
there and that nobody else has it. See
[Your first pull request](../CONTRIBUTING.md#your-first-pull-request).

For the console tests, run `npm test` in `web/admin-console`. Each test should
show both what works and what falls back or is refused.

| # | Task | Where | Done when |
|---|---|---|---|
| 1 | The installation guide asks for Node.js 20. The console requires `^22.13.0` or 24 and later | `docs/docs/guide/installation.md`, Software Requirements; `engines` in `web/admin-console/package.json` | The guide states the same versions as `engines` |
| 2 | The getting-started troubleshooting commands use the old `docker-compose` command | `docs/GETTING-STARTED.md` (search for `docker-compose ` followed by a subcommand) | They use `docker compose`; file names such as `docker-compose.lite.yml` are unchanged |
| 3 | Nothing checks that the lite install's default image tag is the same everywhere ([RELEASING.md](RELEASING.md), step 6) | `deployments/docker/docker-compose.lite.yml` (`${OPENIDX_VERSION:-...}`), `docs/GETTING-STARTED.md`; a new script in `scripts/` with a `.test.sh`, as `scripts/check-docs-drift.sh` has | The check fails when one tag differs, and its test shows both cases |
| 4 | `apiErrorBody` and `apiErrorMessage` have no test of their own | `web/admin-console/src/lib/api-error.ts` | Tests cover a JSON error body, a body without `error`, and an error that is not a response |
| 5 | `serverErrorText` has no test of its own | `web/admin-console/src/lib/server-error.ts` | Tests cover the server's sentence and each way to reach the fallback |
| 6 | `quickLinkIcon` has no test | `web/admin-console/src/lib/quick-link-icons.ts` | A known name gives its icon; an unknown name, and `toString`, give `Link2` |
| 7 | `blobTunnel`, which replays a recording, has no test | `web/admin-console/src/lib/recording-tunnel.ts` | Instructions from a Blob arrive in order and the tunnel closes; an unreadable Blob reports an error |
| 8 | `UserLink` has no test | `web/admin-console/src/components/user-link.tsx` | With a user id it links to Access 360; with none it shows text and no link |
| 9 | `LanguageSwitcher` has no test | `web/admin-console/src/components/language-switcher.tsx` | Choosing a language changes it; the current one has a check mark |
| 10 | The command palette component has no test | `web/admin-console/src/components/command-palette.tsx` | Ctrl-K opens it; a query that matches lists the page; one that matches nothing shows no result |

Nothing here is a security fix. If you find a security problem on the way, do
not open a public issue; follow the [security policy](../SECURITY.md).
