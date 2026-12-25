{{/*
Expand the name of the chart.
*/}}
{{- define "openidx.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
*/}}
{{- define "openidx.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "openidx.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels
*/}}
{{- define "openidx.labels" -}}
helm.sh/chart: {{ include "openidx.chart" . }}
{{ include "openidx.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels
*/}}
{{- define "openidx.selectorLabels" -}}
app.kubernetes.io/name: {{ include "openidx.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Create the name of the service account to use
*/}}
{{- define "openidx.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "openidx.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
Zero-downtime pod termination.

Kubernetes removes a Pod from Service endpoints and sends SIGTERM at the same
time, and those two things race across the cluster. The application already
drains correctly (internal/server/graceful.go), but if it exits the instant it
receives SIGTERM, kube-proxy on some nodes may still be forwarding to it — the
caller sees a connection reset. That is the usual cause of 502s during an
otherwise healthy rolling update.

preStop simply waits, doing nothing, so endpoint removal wins the race before
the container starts shutting down. terminationGracePeriodSeconds must exceed
the preStop delay plus the application's own drain window, otherwise Kubernetes
sends SIGKILL mid-drain and cuts live requests.

Usage: {{- include "openidx.gracefulTermination" . | nindent 6 }}  (pod spec level)
*/}}
{{- define "openidx.gracefulTermination" -}}
{{- $g := .Values.gracefulTermination | default dict -}}
{{- if ne (dig "enabled" true $g) false }}
terminationGracePeriodSeconds: {{ dig "gracePeriodSeconds" 45 $g }}
{{- end }}
{{- end }}

{{/*
preStop lifecycle hook, applied at container level.

Kept separate from the pod-level setting above because Kubernetes puts them in
different places in the spec.
*/}}
{{- define "openidx.preStopSleep" -}}
{{- /*
The same delay as openidx.preStopHook, for images that carry no shell: the
OPA image is distroless, so an exec hook of `sh -c sleep` fails at
termination and the kubelet logs FailedPreStopHook instead of draining.
Kubernetes has had a native sleep handler since 1.29 (GA in 1.32).
*/ -}}
{{- $g := .Values.gracefulTermination | default dict -}}
{{- if ne (dig "enabled" true $g) false }}
lifecycle:
  preStop:
    sleep:
      seconds: {{ dig "preStopSeconds" 5 $g }}
{{- end }}
{{- end }}

{{- define "openidx.preStopHook" -}}
{{- $g := .Values.gracefulTermination | default dict -}}
{{- if ne (dig "enabled" true $g) false }}
lifecycle:
  preStop:
    exec:
      # Sleep only. The application's own graceful shutdown does the draining;
      # this delay exists purely so endpoint removal propagates first.
      command: ["/bin/sh", "-c", "sleep {{ dig "preStopSeconds" 5 $g }}"]
{{- end }}
{{- end }}

{{/*
Spread replicas across failure domains.

podAntiAffinity (already used here) keeps replicas off the same node, which
survives a node failure. It does not, on its own, stop every replica landing in
one availability zone — so an AZ outage would still take the whole service down.
This constraint spreads across zones as well.

whenUnsatisfiable is ScheduleAnyway on purpose: DoNotSchedule would leave pods
Pending on a single-zone cluster, which trades an availability improvement for
an outage. A best-effort spread is the right default; operators who run
multi-zone and want the hard guarantee can set it to DoNotSchedule.

Usage: {{- include "openidx.topologySpread" (dict "ctx" . "component" "identity-service") | nindent 6 }}
*/}}
{{- define "openidx.topologySpread" -}}
{{- $ctx := .ctx -}}
{{- $t := $ctx.Values.topologySpread | default dict -}}
{{- if ne (dig "enabled" true $t) false }}
topologySpreadConstraints:
  - maxSkew: {{ dig "maxSkew" 1 $t }}
    topologyKey: {{ dig "topologyKey" "topology.kubernetes.io/zone" $t }}
    whenUnsatisfiable: {{ dig "whenUnsatisfiable" "ScheduleAnyway" $t }}
    labelSelector:
      matchLabels:
        {{- include "openidx.selectorLabels" $ctx | nindent 8 }}
        app.kubernetes.io/component: {{ .component }}
{{- end }}
{{- end }}

{{/*
Rolling update strategy.

Kubernetes defaults to maxUnavailable=25%, which means a rollout may take a
quarter of the fleet out of service before any replacement is Ready. Under load
that shows up as elevated latency or shed traffic during an ordinary deploy.

maxUnavailable: 0 with maxSurge: 1 inverts that: a new pod must become Ready
before an old one is removed, so capacity never dips below the declared replica
count. The cost is one extra pod's worth of resources for the duration of the
rollout, which is the right trade for an always-on service.

Usage: {{- include "openidx.rollingStrategy" . | nindent 2 }}  (deployment spec level)
*/}}
{{- define "openidx.rollingStrategy" -}}
{{- $s := .Values.rollingUpdate | default dict -}}
{{- if ne (dig "enabled" true $s) false }}
strategy:
  type: RollingUpdate
  rollingUpdate:
    maxUnavailable: {{ dig "maxUnavailable" 0 $s }}
    maxSurge: {{ dig "maxSurge" 1 $s }}
{{- end }}
{{- end }}

{{/*
The registry OpenIDX's own images come from.

Why this is not `global.imageRegistry`: that key belongs to the Bitnami
subchart contract. `common.images.image` reads it as
`default .image.registry .global.imageRegistry`, so the GLOBAL wins — setting
it to `ghcr.io/mhmtgngr/openidx`, as values.yaml did, rewrote the bundled
PostgreSQL, Redis and Elasticsearch images to
`ghcr.io/mhmtgngr/openidx/bitnami/postgresql:...`, which has never existed.
A default `helm install` therefore could not start its own data plane.
`helm lint` and `helm template` both pass on it — the image name is only
wrong once something tries to pull it — and values-prod.yaml disables all
three subcharts, which is why the reference deployment never hit it.

So OpenIDX images read `global.openidxRegistry`, and `global.imageRegistry`
is shipped empty so each subchart falls back to its own `image.registry`
(docker.io). The fallback below keeps an operator who set only the old key
on their images rather than silently moving them to the default.
*/}}
{{- define "openidx.imageRegistry" -}}
{{- $g := .Values.global | default dict -}}
{{- $r := dig "openidxRegistry" "" $g -}}
{{- if not $r -}}{{- $r = dig "imageRegistry" "" $g -}}{{- end -}}
{{- $r | default "ghcr.io/mhmtgngr/openidx" -}}
{{- end }}

{{/*
The DSN a REQUEST-SERVING service uses, when the transaction pooler is in front
of Postgres (global-scale plan task 2.2).

It is an `env` entry rather than another `envFrom` source on purpose. `env`
beats `envFrom` by documented Kubernetes precedence, so this cleanly replaces
the direct DATABASE_URL that the -db-app-url secret carries; the alternative --
mounting a second secret after -db-app-url and relying on later-source-wins for a
duplicate key -- works today but is not a promise the API makes.

The migration Job, the bootstrap hook and the backup CronJob deliberately do
NOT include this and keep the direct DSN. None of the three survives
transaction pooling: migrations take session-scoped advisory locks, and
pg_dump needs one session to hold its snapshot for the whole dump. A pooler
would hand each of them a different backend mid-flight.
*/}}
{{- define "openidx.pooledDatabaseUrl" -}}
- name: DATABASE_URL
  valueFrom:
    secretKeyRef:
      name: {{ include "openidx.fullname" . }}-pgcat-dsn
      key: DATABASE_URL
{{- end }}

{{/*
Wait for the pooler before a request-serving service starts (with pgcat.enabled).

Measured on kind, not reasoned: a helm upgrade that turns the pooler on rolls
the pooler and the eight services in the same pass, the services dial the
pooler before it has an endpoint, fail the connect and exit -- by design, a
service with no database fails fast -- and Kubernetes restarts them with a
growing back-off: 10s, 20s, 40s, 80s, 160s, 300s. They converged after ten
minutes of CrashLoopBackOff, which is longer than an --atomic upgrade waits,
so the rollout that ENABLES the pooler would have been rolled back for a
condition that resolves itself. This init container holds the pod until the
pooler's port answers, so the service's first attempt is the one that works.
The same shape the migration Job uses for Postgres; the same busybox image.
*/}}
{{- define "openidx.waitForPooler" -}}
{{- if .Values.pgcat.enabled }}
initContainers:
  - name: wait-for-pooler
    image: busybox:1.36
    command:
      - sh
      - -c
      - |
        until nc -z {{ include "openidx.fullname" . }}-pgcat {{ .Values.pgcat.port }}; do
          echo "waiting for the pooler..."; sleep 2;
        done
    securityContext:
      {{- toYaml .Values.securityContext | nindent 6 }}
{{- end }}
{{- end }}

{{/*
The name a bundled dependency chart gives its objects. It is the subchart's own
rule (common.names.fullname): its fullnameOverride, else <release>-<name> with
<name> its nameOverride or chart name, or the release name alone when that
contains <name>. It is not this chart's fullname: the two agree only for a
release whose name contains "openidx" and no fullnameOverride on either side.
Usage: include "openidx.dependencyFullname" (dict "ctx" . "chart" "redis")
*/}}
{{- define "openidx.dependencyFullname" -}}
{{- $sub := index .ctx.Values .chart | default dict -}}
{{- if $sub.fullnameOverride -}}
{{- $sub.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := $sub.nameOverride | default .chart -}}
{{- if contains $name .ctx.Release.Name -}}
{{- .ctx.Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .ctx.Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
The PostgreSQL PRIMARY, by Service name.

The Bitnami subchart names its Service after its own fullname in standalone
mode and adds `-<primary.name>` once `postgresql.architecture` is
"replication" -- the same chart, a different name, and every DSN this chart
builds used to spell the standalone one. Turning replication on therefore
broke every connection string at once: the migration Job waited on a Service
that did not exist and `helm --wait` burned its timeout. One helper, every
template that names the host uses it, and the read replica has its own below.

With postgresql.enabled=false there is no subchart to follow, and the name
stays <fullname>-postgresql, which an operator may be answering for with a
Service of their own.
*/}}
{{- define "openidx.postgresHost" -}}
{{- $base := printf "%s-postgresql" (include "openidx.fullname" .) -}}
{{- if .Values.postgresql.enabled -}}
{{- $base = include "openidx.dependencyFullname" (dict "ctx" . "chart" "postgresql") -}}
{{- end -}}
{{- if eq (.Values.postgresql.architecture | default "standalone") "replication" -}}
{{- printf "%s-%s" $base (dig "primary" "name" "primary" .Values.postgresql) | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $base -}}
{{- end -}}
{{- end }}

{{/*
The bundled PostgreSQL's READ replicas, by Service name. Only meaningful when
postgresql.architecture is "replication"; the subchart renders nothing under
this name otherwise.
*/}}
{{- define "openidx.postgresReadHost" -}}
{{- printf "%s-%s" (include "openidx.dependencyFullname" (dict "ctx" . "chart" "postgresql")) (dig "readReplicas" "name" "read" .Values.postgresql) | trunc 63 | trimSuffix "-" -}}
{{- end }}

{{/*
The PostgreSQL the PAM brokers keep Guacamole's schema in: the operator's
pamBroker.db.hostname, else the bundled primary.
*/}}
{{- define "openidx.pamDbHost" -}}
{{- if .Values.pamBroker.db.hostname -}}
{{- .Values.pamBroker.db.hostname -}}
{{- else if .Values.postgresql.enabled -}}
{{- include "openidx.postgresHost" . -}}
{{- else -}}
{{- fail "pamBroker.db.hostname is required when postgresql.enabled=false: set it to the PostgreSQL the Guacamole brokers use." -}}
{{- end -}}
{{- end }}

{{/*
The Redis master, by Service name: <the subchart's fullname>-master. With
redis.enabled=false the name stays <fullname>-redis-master, as above.
*/}}
{{- define "openidx.redisHost" -}}
{{- if .Values.redis.enabled -}}
{{- $name := include "openidx.dependencyFullname" (dict "ctx" . "chart" "redis") -}}
{{- /* Sentinel mode has one Service for every node and none for the master. */ -}}
{{- ternary $name (printf "%s-master" $name) .Values.redis.sentinel.enabled -}}
{{- else -}}
{{- printf "%s-redis-master" (include "openidx.fullname" .) -}}
{{- end -}}
{{- end }}

{{/*
The bundled Elasticsearch's REST Service, by name: the subchart's
elasticsearch.service.name rule, which follows global.elasticsearch.service.name
instead of its fullname when global.kibanaEnabled is set.
*/}}
{{- define "openidx.elasticsearchHost" -}}
{{- if dig "global" "kibanaEnabled" false .Values.elasticsearch -}}
{{- $name := dig "global" "elasticsearch" "service" "name" "elasticsearch" .Values.elasticsearch -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- else -}}
{{- include "openidx.dependencyFullname" (dict "ctx" . "chart" "elasticsearch") -}}
{{- end -}}
{{- end }}

{{/*
The scheme the chart's own services serve: https when serviceTLS is on, where
they serve TLS only. serviceTLS.enabled left empty follows the environment: a
service with APP_ENV=production refuses to start without TLS.
*/}}
{{- define "openidx.serviceScheme" -}}
{{- $on := .Values.serviceTLS.enabled -}}
{{- if or (kindIs "invalid" $on) (eq (toString $on) "") -}}
{{- $on = eq (include "openidx.environment" .) "production" -}}
{{- end -}}
{{- ternary "https" "http" (eq (toString $on) "true") -}}
{{- end }}

{{- define "openidx.environment" -}}
{{- .Values.global.environment | default "production" -}}
{{- end }}

{{/*
A control ValidateProduction requires to be enforced. Empty means enforce in
production, where a service refuses to start with it off, and off elsewhere.
Usage: include "openidx.productionGate" (dict "ctx" $ "value" .Values.config.x)
*/}}
{{- define "openidx.productionGate" -}}
{{- .value | default (ternary "enforce" "off" (eq (include "openidx.environment" .ctx) "production")) -}}
{{- end }}

{{/*
Where people open the console: config.consoleUrl, else the console's own
Ingress host, else the issuer's origin (one name for everything). The console
calls the API on the address it is served from, so this is also the origin the
services accept its requests from.
*/}}
{{- define "openidx.consoleUrl" -}}
{{- $url := .Values.config.consoleUrl | default "" -}}
{{- if and (not $url) .Values.adminConsole.enabled .Values.adminConsole.ingress.enabled .Values.adminConsole.ingress.hosts -}}
{{- with (first .Values.adminConsole.ingress.hosts).host -}}{{- $url = printf "https://%s" . -}}{{- end -}}
{{- end -}}
{{- if not $url -}}{{- $url = regexFind "^https?://[^/]+" (.Values.config.oauthIssuer | default "") -}}{{- end -}}
{{- $url | trimSuffix "/" -}}
{{- end }}

{{/*
An OpenIDX image tag: the one set for the service, else the release this chart
belongs to. Never a floating tag by default: what a cluster runs is then what
the release signed.
Usage: include "openidx.imageTag" (dict "ctx" $ "tag" .Values.x.image.tag)
*/}}
{{- define "openidx.imageTag" -}}
{{- .tag | default .ctx.Chart.AppVersion -}}
{{- end }}

{{/*
TLS as a service sees it. Three directories, each mounted when it applies:
  /tls            its own certificate (serviceTLS.certSecret, or the chart's)
  /tls-ca         serviceTLS.caSecret
  /datastore-tls  the CA of the bundled Redis and PostgreSQL
SSL_CERT_DIR adds the CAs found there to the system's, so a service trusts the
other services' certificates; it does not replace the system bundle.
*/}}
{{- define "openidx.serviceTLSSecret" -}}
{{- .Values.serviceTLS.certSecret | default (printf "%s-service-tls" (include "openidx.fullname" .)) -}}
{{- end }}

{{- define "openidx.bundledRedisTLS" -}}
{{- if and .Values.redis.enabled (dig "tls" "enabled" false .Values.redis) -}}true{{- end -}}
{{- end }}

{{- define "openidx.tlsEnv" -}}
{{- if eq (include "openidx.serviceScheme" .) "https" }}
- name: TLS_ENABLED
  value: "true"
- name: TLS_CERT_FILE
  value: "/tls/tls.crt"
- name: TLS_KEY_FILE
  value: "/tls/tls.key"
{{- if .Values.serviceTLS.caSecret }}
- name: TLS_CA_FILE
  value: "/tls-ca/ca.crt"
{{- end }}
- name: SSL_CERT_DIR
  value: "/tls:/tls-ca"
{{- end }}
{{- if include "openidx.bundledRedisTLS" . }}
- name: REDIS_TLS_CA_CERT
  value: "/datastore-tls/ca.crt"
{{- end }}
{{- end }}

{{- define "openidx.tlsVolumeMounts" -}}
{{- if eq (include "openidx.serviceScheme" .) "https" }}
- name: tls-certs
  mountPath: /tls
  readOnly: true
{{- if .Values.serviceTLS.caSecret }}
- name: tls-ca
  mountPath: /tls-ca
  readOnly: true
{{- end }}
{{- end }}
{{- if include "openidx.bundledRedisTLS" . }}
- name: datastore-ca
  mountPath: /datastore-tls
  readOnly: true
{{- end }}
{{- end }}

{{- define "openidx.tlsVolumes" -}}
{{- if eq (include "openidx.serviceScheme" .) "https" }}
- name: tls-certs
  secret:
    secretName: {{ include "openidx.serviceTLSSecret" . }}
{{- if .Values.serviceTLS.caSecret }}
- name: tls-ca
  secret:
    secretName: {{ .Values.serviceTLS.caSecret }}
{{- end }}
{{- end }}
{{- if include "openidx.bundledRedisTLS" . }}
- name: datastore-ca
  secret:
    secretName: openidx-datastore-tls
    items:
      - key: ca.crt
        path: ca.crt
{{- end }}
{{- end }}

{{/*
A value the chart generates once and keeps: the operator's, else what the named
Secret of this release already holds, else a new random one. lookup sees no
cluster under `helm template`, so a GitOps render gets a new value every time:
set the values there.
Usage: include "openidx.keptValue" (dict "ctx" $ "secret" "suffix" "key" "KEY" "value" "" "new" (randAlphaNum 48))
*/}}
{{- define "openidx.keptValue" -}}
{{- if .value -}}
{{- .value -}}
{{- else -}}
{{- $s := lookup "v1" "Secret" .ctx.Release.Namespace .secret -}}
{{- if and $s (hasKey $s "data") $s.data (hasKey $s.data .key) -}}
{{- index $s.data .key | b64dec -}}
{{- else -}}
{{- .new -}}
{{- end -}}
{{- end -}}
{{- end }}

{{/*
The key set of the OAuth Service this chart creates. Every address derived for
it comes from here, so two of them cannot differ.
*/}}
{{- define "openidx.oauthServiceJwksUrl" -}}
{{- printf "%s://%s-oauth-service:%v/.well-known/jwks.json" (include "openidx.serviceScheme" .) (include "openidx.fullname" .) (.Values.oauthService.service.port | default 8006) -}}
{{- end }}

{{/*
The availability plane a service connects as, validated.

A misspelled plane must not render: the value picks a Postgres role, and a name
nothing created would fail at connect time, on one service, after the rollout
looked healthy.
*/}}
{{- define "openidx.planeFor" -}}
{{- $ctx := .ctx -}}
{{- $svc := .service -}}
{{- $plane := index $ctx.Values.database.planeRoles.assignments $svc | default "" -}}
{{- if not (has $plane (list "issue" "admin" "event")) -}}
{{- fail (printf "database.planeRoles.assignments.%s = %q, which is not a plane. Set one of \"issue\" (statement_timeout 2s), \"admin\" (10s) or \"event\" (30s); each names a Postgres role migration v189 creates." $svc $plane) -}}
{{- end -}}
{{- $plane -}}
{{- end -}}

{{/*
DATABASE_URL for a service's plane role (task 2.4).

Placed in `env:` rather than `envFrom:` on purpose: an `env` entry beats a
`secretRef` key of the same name, so this overrides the fleet-wide DSN in
-db-app-url for this one service without the two disagreeing anywhere else.
*/}}
{{- define "openidx.planeDatabaseUrl" -}}
{{- $plane := include "openidx.planeFor" . -}}
- name: DATABASE_URL
  valueFrom:
    secretKeyRef:
      name: {{ include "openidx.fullname" .ctx }}-plane-dsn
      key: DATABASE_URL_{{ upper $plane }}
{{- end }}

{{/*
openidx.rejectPlaceholders -- refuse a render while any value still carries a
"fill me in" marker.

values-prod.yaml ships with `edge.originVerify.value: "REPLACE-WITH-FRONT-DOOR-
PROFILE-GUID"`. Nothing in the chart could tell that string from a real profile
GUID: `required` only asks whether the value is empty, so an operator who
installs the file as shipped gets an Ingress whose snippet compares
X-Azure-FDID against the literal placeholder and answers 403 to every request
that arrives through the edge. Measured on 2026-09-19: `helm template` with
values-prod.yaml plus deployments/kubernetes/cells/eu-1.yaml -- what
rollout-cell.yml installs -- rendered exactly that snippet, and reported
success.

This walks every value (maps, lists, subchart values included) and fails on
the first string containing REPLACE-WITH, naming its path. The marker is the
shape, not the spelling of one key, so a placeholder added anywhere later is
refused too. Renders that never reach a cluster (the lint job, the static
chaos drill, the image check) pass an override on the command line; that
override is the one place where "render-only" is written, and it is not a
values file, so it cannot be installed by mistake.

It also refuses any value that names a host under the project's name at .io,
.org, .com, .net or .dev. The project owns none of those domains (SECURITY.md),
and values.yaml used to ship an issuer and ingress hosts under the .io one
(openidx.io; domain-ok: the old defaults): an install that kept them sent its
browsers, its sign-in credentials and its emailed login links to whoever
registers that name. `helm upgrade --reuse-values` carries the old defaults
forward from the running release, and an operator's own values file may have
copied them, so the refusal is here rather than only in values.yaml. A value
that is exactly a label key under that prefix (openidx.io/plane) is a name,
not an address, and passes.

Called from templates/no-placeholders.yaml with (dict "v" .Values "path" "").
*/}}
{{- define "openidx.rejectPlaceholders" -}}
{{- $v := .v -}}
{{- if kindIs "map" $v -}}
{{- range $k, $c := $v }}{{ include "openidx.rejectPlaceholders" (dict "v" $c "path" (printf "%s.%s" $.path $k)) }}{{ end -}}
{{- else if kindIs "slice" $v -}}
{{- range $i, $c := $v }}{{ include "openidx.rejectPlaceholders" (dict "v" $c "path" (printf "%s[%d]" $.path $i)) }}{{ end -}}
{{- else if kindIs "string" $v -}}
{{- if contains "REPLACE-WITH" $v -}}
{{- fail (printf "%s is still the placeholder %q. values-prod.yaml ships it so that the install cannot silently carry a fake value into the cluster: for edge.originVerify.value the Ingress would compare X-Azure-FDID against this literal and answer 403 to every request. Set the real value (for a cell, in deployments/kubernetes/cells/<cell>.yaml or with --set from a secret). A render that never reaches a cluster passes --set <path>=render-only-placeholder-override, as the lint job does." (trimPrefix "." .path) $v) -}}
{{- end -}}
{{- $s := lower $v -}}
{{- if and (regexMatch "(^|[^a-z0-9-])openidx\\.(io|org|com|net|dev)($|[^a-z0-9.-]|\\.($|[^a-z0-9]))" $s) (not (regexMatch "^openidx\\.io/[a-z0-9]([-a-z0-9_.]*[a-z0-9])?$" $s)) -}}
{{- fail (printf "%s is %q, which names a domain this project does not own. Whoever registers it receives what this install sends there: the issuer and the ingress hosts decide where browsers, sign-in credentials and emailed login links go. Set a name you control, for example config.oauthIssuer=https://auth.example.com with your own domain." (trimPrefix "." .path) $v) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
openidx.installDefault picks a setting whose right value differs between a
fresh install and an upgrade (#956). In order of precedence:
  1. the value the operator set (anything but empty);
  2. on an upgrade, the value the running release already has in its
     ConfigMap, so `helm upgrade` never changes behaviour on its own;
  3. on a fresh install, the install value;
  4. on an upgrade from a release that predates the key, the upgrade value,
     which is the old behaviour.
lookup sees no cluster under `helm template`, and so under GitOps tools that
render with it: there a plain render gets the install value and --is-upgrade
the upgrade value. Set the value explicitly when that matters.
Usage: include "openidx.installDefault" (dict "ctx" $ "key" "ENV_NAME" "value" .Values.config.x "install" "on" "upgrade" "off")
*/}}
{{- define "openidx.installDefault" -}}
{{- $set := toString .value -}}
{{- if and (ne $set "") (ne $set "<nil>") -}}
{{- $set -}}
{{- else -}}
{{- $cm := lookup "v1" "ConfigMap" .ctx.Release.Namespace (printf "%s-config" (include "openidx.fullname" .ctx)) -}}
{{- $live := "" -}}
{{- if and $cm (hasKey $cm "data") $cm.data -}}
{{- $live = toString (index $cm.data .key | default "") -}}
{{- end -}}
{{- if .ctx.Release.IsInstall -}}
{{- .install -}}
{{- else if ne $live "" -}}
{{- $live -}}
{{- else -}}
{{- .upgrade -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
openidx.internalServiceToken is INTERNAL_SERVICE_TOKEN, the secret the
services present to one another where no user is behind a call: access-service
to governance for its policy checks, and to the audit service for every event
it writes into the audit trail. In order of precedence:
  1. secrets.internalServiceToken, when the operator set one;
  2. the value the release's own -internal-token Secret already holds, so an
     upgrade keeps the token every running pod was started with;
  3. a new random value, on the first install that renders this.
lookup sees no cluster under `helm template`, so a GitOps tool that renders
with it gets a new value on every render and pods restarted at different times
would disagree. Set secrets.internalServiceToken there.
*/}}
{{/*
openidx.dbRolePassword is the password of one of the two Postgres roles the
services connect as: openidx_app (key "app-password"), the NOBYPASSRLS role
every request runs as, and openidx_bypass (key "bypass-password"), the
BYPASSRLS role background work reads across tenants with (#964). The services
never connect as the database owner; only the migration Job and the backup
CronJob do. In order of precedence:
  1. the value the operator set (secrets.appPassword / secrets.bypassPassword,
     or pgcat.password for the app role while the pooler is on);
  2. the value the release's -db-roles Secret already holds, so an upgrade
     keeps the password the bootstrap hook set on the server;
  3. a new random value, on the first install.
Include it ONCE per render and keep the result in a variable (templates/
secrets.yaml does): two calls on a first install are two different random
values. lookup sees no cluster under `helm template`, so a GitOps render gets
a new value every time; set both passwords explicitly there.
Usage: include "openidx.dbRolePassword" (dict "ctx" $ "key" "app-password" "value" .Values.secrets.appPassword)
*/}}
{{- define "openidx.dbRolePassword" -}}
{{- if .value -}}
{{- .value -}}
{{- else -}}
{{- $s := lookup "v1" "Secret" .ctx.Release.Namespace (printf "%s-db-roles" (include "openidx.fullname" .ctx)) -}}
{{- if and $s (hasKey $s "data") $s.data (hasKey $s.data .key) -}}
{{- index $s.data .key | b64dec -}}
{{- else -}}
{{- randAlphaNum 40 -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "openidx.internalServiceToken" -}}
{{- if .Values.secrets.internalServiceToken -}}
{{- .Values.secrets.internalServiceToken -}}
{{- else -}}
{{- $s := lookup "v1" "Secret" .Release.Namespace (printf "%s-internal-token" (include "openidx.fullname" .)) -}}
{{- if and $s (hasKey $s "data") $s.data (hasKey $s.data "INTERNAL_SERVICE_TOKEN") -}}
{{- index $s.data "INTERNAL_SERVICE_TOKEN" | b64dec -}}
{{- else -}}
{{- randAlphaNum 48 -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
Every host the API is on: its own, and the console's, because the console calls
the API on the address it is served from. A JSON list.
*/}}
{{- define "openidx.apiHosts" -}}
{{- $hosts := list }}
{{- range .Values.ingress.hosts }}{{- $hosts = append $hosts (.host | default "") }}{{- end }}
{{- if and .Values.adminConsole.enabled .Values.adminConsole.ingress.enabled }}
{{- range .Values.adminConsole.ingress.hosts }}{{- $hosts = append $hosts (.host | default "") }}{{- end }}
{{- end }}
{{- $hosts | uniq | toJson -}}
{{- end }}

{{/*
A NetworkPolicy rule that lets the Ingress controller reach a port. A service
behind an Ingress needs one: every pod refuses what no rule names.
Usage: include "openidx.fromIngressController" (dict "ctx" . "port" 8001)
*/}}
{{- define "openidx.fromIngressController" -}}
{{- if .ctx.Values.ingress.enabled }}
- from:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: ingress-nginx
      podSelector:
        matchLabels:
          app.kubernetes.io/name: ingress-nginx
  ports:
    - protocol: TCP
      port: {{ .port }}
{{- end }}
{{- end }}
