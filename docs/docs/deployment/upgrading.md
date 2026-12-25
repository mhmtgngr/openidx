# Upgrading

These steps are the same for every release. What is particular to one is in its
release notes; read those first: [v2.0](../releases/v2.0.md).

## Which version you can start from

You can go to the current release directly from **v1.34.0 or later**, without the
releases in between. CI takes a database of v1.34.0 and one of the previous
release through the migrations on every change to them, and checks that
people, organizations, applications, roles and memberships are unchanged and that
the schema equals a new install's. From an older release, upgrade to v1.53.0
first.

## 1. Before

1. Read **Before you upgrade** in the release notes of every minor or major
   release between yours and the new one.
2. **Back up the database, and restore that backup somewhere.** Migrations go
   forward only, so the backup is the way back.
3. Keep a copy of your `.env` or values file. The keys in it open what the
   backup holds.
4. Try the upgrade on a copy, if you have one.

## 2. Upgrade

=== "Helm"

    ```bash
    helm upgrade openidx oci://ghcr.io/mhmtgngr/openidx/charts/openidx \
      --version X.Y.Z --namespace openidx -f my-values.yaml --wait
    ```

    Pass your own values file. `--reuse-values` also carries the old chart's
    defaults forward as if you had set them. The migrations run in a Job before
    any new pod starts.

=== "Production Compose"

    ```bash
    git fetch --tags && git checkout vX.Y.Z
    cd deployments/docker
    docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --build
    ```

    The migrations run before the services start.

=== "Lite install"

    ```bash
    git fetch --tags && git checkout vX.Y.Z
    ./scripts/lite-up.sh
    ```

    If `.env` sets `OPENIDX_VERSION`, change it to `vX.Y.Z` first.

Do not run two versions' migrations at the same time.

## 3. After

- Every service is healthy and runs the new version: `kubectl get pods -n openidx`, or
  `docker compose ps` with the same files as above.
- Sign in to the console, and open one application as an ordinary user.
- Look at **System Health** in the console. It names what an upgrade left for you
  to do, such as a published application nobody is assigned to.
- Check that the next backup runs.

## Going back

Restore the backup you made and start the previous version on it.
`helm rollback` returns the services to the previous version but leaves the
database as it is, so it is a way back only when the new release had no
migration. What was written after the upgrade is lost when you restore.
