# OpenZiti on Compose: availability, backup and signer rotation

This runbook is for the Compose files in `deployments/docker`, which run
`openziti/ziti-controller` and `openziti/ziti-router` 1.6.12.

## What Compose gives you, and what it does not

| Part | On Compose | If it stops |
|---|---|---|
| Controller | **One.** `restart: unless-stopped` starts it again after a crash. | Nobody can sign in to the overlay, start a new connection or enrol, and OpenIDX cannot change who may reach what. |
| Router | One, or two with `docker-compose.ziti-ha.yml`. More with [Connectors](../guide/connectors.md). | With one router, the applications behind it stop. |

**This project does not support a controller cluster on Compose.** No Compose
file here configures one. Plan for the controller as a single server with a
tested backup, and put the redundancy in the routers. `ZITI_CTRL_URLS` only
tells the access service where other members of an existing cluster are; it
does not make one.

A second router on the same host protects against a router that crashes or is
being updated, not against the host going down:

```bash
make ziti-quickstart HA=1
```

## A router in every network

A router reaches the targets in its own network and dials out to the
controller. So:

- Put a router in every network that holds an application you publish, so no
  inbound port has to be opened into that network.
- Where an application matters, put **two** routers in its network, on
  different hosts.
- Add one from **Connectors** in the console. Both routers must be allowed to
  carry the service (the default `#all` policies allow it).

The console warns on **Applications** and **Network Path** when an application
depends on one online router, or has none. It counts the online routers that
host the application, and those a client may enter by, and takes the smaller
number. A site with one router is warned about however many routers the other
sites have. The warning does not know whether a router can reach the target:
check that from each router's host.

**Network Path** shows, for one device or person and one application, each step
and the first one that fails. On the device itself,
`openidx-agent doctor --app <service>` asks the same questions with the
device's own identity and opens a connection.

## Back up the controller

The controller's configuration, PKI (including the CA keys) and database are in
the volume mounted at `/ziti-controller` (`ziti_controller_pki`). The volume
`ziti_controller_data` is mounted beside it; back up both. **A copy of these
volumes can issue identities for your network.** Encrypt it and keep it as you
keep your other keys.

Docker prefixes volume names with the Compose project name. Find yours:

```bash
docker volume ls --format '{{.Name}}' | grep ziti_controller
```

Stop the controller for the copy, so the database is not being written:

```bash
cd deployments/docker
mkdir -p -m 700 backups/ziti
docker compose stop ziti-controller
for v in ziti_controller_pki ziti_controller_data; do
  docker run --rm -v "docker_$v:/from:ro" -v "$PWD/backups/ziti:/to" alpine \
    sh -c "umask 077; tar -czf /to/$v-$(date +%Y%m%d).tar.gz -C /from ."
done
docker compose start ziti-controller
```

Replace `docker_` with your prefix. Connections already open are carried by the
routers; new ones wait until the controller is back.

Back up OpenIDX's PostgreSQL at about the same time
([Disaster Recovery](../guides/disaster-recovery.md)): it records the
controller's ids for services, identities and policies.

For a copy of the database alone without stopping, `ziti edge db snapshot`
(after `ziti edge login`) writes one beside the database file. It does not
include the PKI, so it is not a whole backup.

## Restore the controller

1. Stop `ziti-controller`.
2. Empty both volumes and unpack the two archives into them.
3. Start `ziti-controller`, then restart the routers.
4. Check: the console's **Overlay Network** page shows the controller and the
   routers online, and **Network Path** passes for one device and application.

What was created after the backup is gone from the controller. Devices and
people enrolled since then have to enrol again. If the access service's own
identity is one of them, remove `access-proxy.json` from the
`ziti_access_proxy` volume and restart the access service, which enrols a new
one.

## Rotate the enrolment signer

The controller signs every new identity's certificate with the certificate
named under `edge.enrollment.signingCert` in its `config.yml`. Rotate it before
it expires, or when its key may have been copied.

This procedure was rehearsed with the 1.6.12 `ziti` binary's quickstart layout:
an identity and a router from before the change kept working, a new identity
was issued by the new signer, and each could dial a service the other hosted.
It has not been rehearsed in the container image, so take a backup first and
try it on a copy.

1. Back up the controller as above.
2. In the running controller, read the two paths under
   `edge.enrollment.signingCert` in `/ziti-controller/config.yml`, and check
   the old certificate's dates with `openssl x509 -noout -dates -in <cert>`.
3. Create a new intermediate under the same root:

   ```bash
   ziti pki create intermediate --pki-root /ziti-controller/pki \
     --ca-name <root CA's directory name> \
     --intermediate-name signer-new --intermediate-file signer-new
   ```

4. Point `signingCert.cert` and `signingCert.key` at
   `pki/signer-new/certs/signer-new.cert` and
   `pki/signer-new/keys/signer-new.key`. Change nothing else.
5. Restart `ziti-controller`, and check that `config.yml` still names the new
   files after the restart.
6. Enrol one test device and dial an application with it and with a device
   enrolled before.

**Keep the old intermediate's certificate**: identities issued before the
rotation were signed by it. This procedure does not revoke them. If the old key
was copied, rotating alone is not enough: the certificates it can sign stay
acceptable until the CA that issued it is replaced and every identity and
router is enrolled again.

## Rotate OpenIDX's token signing key

BrowZer sign-in uses an external JWT signer on the controller that reads
OpenIDX's published keys (JWKS). Rotating OpenIDX's key
(`POST /api/v1/admin/oauth/signing-keys/rotate`) keeps the previous key
published for a grace period, so nothing has to be changed on the controller.
How soon the controller reads the new key was not tested here: after rotating,
sign in once through BrowZer.
