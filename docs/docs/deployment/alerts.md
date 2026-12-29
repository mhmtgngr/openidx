# Alerts and service objectives

Every alert links to its section here (`runbook_url`). The rules are in:

- `deployments/docker/prometheus/alert_rules.yml`, for the Compose installs and
  for a Prometheus of your own next to a systemd install
  (`deployments/monitoring`);
- the Helm chart, with `monitoring.enabled: true`.

A name that both have has one expression, duration and severity, apart from the
chart's job filter and `OpenIDXBackupStale`, which reads what Kubernetes knows
about the CronJob. Some rules are only in the chart, because they need
Kubernetes.

## Service objectives

What an installation should hold over 30 days. The queries work on the metrics
of every install; the **Service objectives** dashboard shows them.

| Objective | Target | Query (share of good requests) |
|---|---|---|
| People can sign in | 99.9 % | `1 - sum(rate(openidx_http_requests_total{service="oauth-service",path=~"/oauth/(login\|mfa-verify)",status=~"5.."}[30d])) / sum(rate(openidx_http_requests_total{service="oauth-service",path=~"/oauth/(login\|mfa-verify)"}[30d]))` |
| Signing in is fast | 95 % within 1 s | `sum(rate(openidx_http_request_duration_seconds_bucket{service="oauth-service",path="/oauth/login",le="1"}[30d])) / sum(rate(openidx_http_request_duration_seconds_count{service="oauth-service",path="/oauth/login"}[30d]))` |
| Applications get tokens | 99.9 % | `1 - sum(rate(openidx_http_requests_total{service="oauth-service",path="/oauth/token",status=~"5.."}[30d])) / sum(rate(openidx_http_requests_total{service="oauth-service",path="/oauth/token"}[30d]))` |
| Published applications are reachable | 99.9 % | `1 - sum(rate(openidx_http_requests_total{service="access-service",status=~"502\|503\|504"}[30d])) / sum(rate(openidx_http_requests_total{service="access-service"}[30d]))` |

Prometheus answers for as far back as it keeps data. The Compose installs keep
15 days (7 in the lite install); raise `--storage.tsdb.retention.time` for the
full 30.

A wrong password is an answer, not a failure: only 5xx counts. The last row
includes applications that are themselves down.

## A service is down or unwell

### ServiceDown

Prometheus cannot reach the service. Look at its state and last log lines:
`docker compose ps` and `docker logs --tail 50 openidx-<service>`, or
`kubectl get pods` and `kubectl logs deploy/<release>-<service>`. In production
a service checks its settings at start and stops on a finding; the last line
names the setting.

### ServiceHighRestartRate

The service starts and stops repeatedly. Read the log of the run before:
`kubectl logs --previous`, or `docker logs`. Usual causes are a refused
setting, a database that cannot be reached, and the memory limit
(`OOMKilled`).

### PostgresConnectionFailure

The service answers its health check with an error. `/health` names the part that
fails: the database or Redis. Check that part first, then its credentials and
its certificate.

### HighErrorRate

More than 5 % of the answers are 5xx. The service's log carries the error with
the request's ID. If several services do this at once, look at the database and
Redis.

### HighClientErrorRate

More than 20 % of the answers are 4xx. After an upgrade this is usually an
integration that calls something that changed; otherwise a scan. The **OpenIDX
Overview** dashboard shows the path and the status.

### HighRequestLatency

Requests take over two seconds. Look at the database first: slow queries, and
connections in use against `DB_MAX_CONNS`.

### HighRequestsInFlight

Over 100 requests at once in one service. Either there is more traffic, so add
replicas, or something behind the service is slow, so requests pile up; latency
tells which.

### HighMemoryUsage

The service uses over 400 MB. Steady growth is a leak: note the version, restart
the service and report it. A level that only follows traffic needs a higher
limit.

### OpenIDXGoroutineLeak

Over 5000 goroutines. As [HighMemoryUsage](#highmemoryusage).

### CircuitBreakerOpen

The service has stopped calling something that keeps failing, and answers
without it. The alert's `name` says what: OPA, Guacamole or the Ziti controller.
It resumes by itself when that is back.

### OpenIDXDBPoolSaturation

The service holds over 80 % of its database connections. Raise `DB_MAX_CONNS`
while PostgreSQL's `max_connections` allows it, or turn the pooler on
(`pgcat.enabled` with `config.rlsMode: local`).

## Signing in and tokens

### HighAuthFailureRate

Over ten failed sign-ins a minute by one method, for five minutes. **Audit →
Events** with the action `login_failed` shows the names and addresses. Many
names from few addresses is password guessing: block the addresses at the edge.
One name from one address is usually a device with an old password. A large
organization may see this on a Monday morning; raise the threshold then.

### TokenRefreshFailures

Applications fail to renew their sessions. After sessions are revoked, or a
client's secret changes, this is expected and fades. Otherwise look for
`invalid_client` and `invalid_grant` in the log of oauth-service.

### JWKSRefreshFailing

Services cannot fetch the signing keys from oauth-service. They go on with the
keys they have, so nothing is refused yet. Bring oauth-service back.

### JWKSServingStale

As [JWKSRefreshFailing](#jwksrefreshfailing), and the keys in use are past their
normal age.

### JWKSStaleNearExpiry

The keys in use reach `JWKS_MAX_STALE` soon. After that every token is refused.
Restore oauth-service now.

### OpenIDXRateLimitOnLocalFallback

The Redis that counts requests does not answer. Each replica counts for itself
for up to `RATE_LIMIT_LOCAL_FALLBACK_MAX` (60 seconds); after that sign-ins are
refused. Restore that Redis.

### ForwardedClientIPDiscarded

Requests arrive through a proxy that is not in `OIDX_TRUSTED_PROXIES`, so
everyone behind it counts as one address and shares one request limit. The
services' log names the proxy. Add its network to the setting
(`config.trustedProxies` in the chart).

### OpenIDXEdgeCidrSyncFailed

The list of the edge provider's addresses was not renewed; the last good one
stays in use. Read the log of the `edge-cidr-sync` Job. Left alone for long, the
provider's new addresses become
[ForwardedClientIPDiscarded](#forwardedclientipdiscarded).

## Backups

### OpenIDXBackupFailing

A backup Job failed. Read its log (`kubectl logs job/<name>`): usual causes are
a full volume, S3 credentials and the database password. Then take one by hand:
`kubectl create job --from=cronjob/<release>-backup backup-now`.

### OpenIDXBackupStale

No backup has succeeded for `backup.staleAfterHours` (7 by default, one missed
run of the 6-hour schedule). As
[OpenIDXBackupFailing](#openidxbackupfailing); also check that the schedule is
not suspended. On a systemd install:
`journalctl --user -u oidx-pg-backup.service`. On the Compose production stack,
`docker logs openidx-backup-scheduler`: admin-api reports the age of its newest
dump (its own start time when there is none).

## Database replica and pooler

### OpenIDXReadReplicaOffloadLost

The read replica does not answer, so the primary serves everything. Nothing is
refused, but the primary carries the load. Check the replica.

### OpenIDXReadReplicaFlapping

Reads fail on the replica and are repeated on the primary. Check the replica's
health and its replication delay.

### OpenIDXPoolerClientsWaiting

Requests wait for a database connection. Raise `pgcat.poolSize`, within
`max_connections`, or find the query that holds them (`pg_stat_activity`).

### OpenIDXPoolerNoRedundancy

One pooler is left. Losing it cuts every service off from the database. Find out
why the other is not running.

## Availability on Kubernetes

### DeploymentNoRedundancy

One replica is left, so the next restart is an outage. If you run one replica on
purpose, silence this alert.

### DeploymentReplicasUnavailable

Some replicas have not come up for 15 minutes. `kubectl describe pod` says why:
image, probes, or no node with room.

### PodDisruptionBudgetAtLimit

A node cannot be drained, because the service would fall below its minimum. Add
a replica or bring back the missing one.

### PodsNotSpreadAcrossZones

All replicas run in one zone. Check that the nodes carry
`topology.kubernetes.io/zone` and that another zone has room.

## Ziti overlay and devices

### ZitiControllerQuorumAtRisk

Fewer than two controllers are ready. Without a majority no new session starts,
and applications that are only on the overlay cannot be opened. Bring the
controllers back before anything else.

### ZitiRouterNoRedundancy

One edge router is left. Losing it takes every application on the overlay
offline.

### OpenIDXTunnelDialFailures

Devices reach the overlay but not the target. Check the network resource's
state, that the router hosting it reaches the target, and who is assigned to it.

### OpenIDXAgentTunnelDown

Devices report in, but their tunnel is down. **Agent Fleet** shows which. Check
the tunnel service on the device and its enrolment.

### OpenIDXAgentUpdateFailing

Several devices could not update themselves. **Agent Fleet** shows the state of
each. Pause the update ring in the agent settings while you check the release
feed.

### OpenIDXAgentsMostlySilent

Over half of the devices stopped reporting, and are no longer trusted. That many
at once is almost always on the server's side: access-service, its address or
its certificate.
