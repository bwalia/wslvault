{{/*
_helpers.tpl - Shared template helpers for the wslvault Helm chart.

Naming conventions follow the Helm best-practice guide:
  fullname    = <release>-<chart>  (capped at 63 chars)
  chart       = <chart>-<version>
  labels      = standard Helm recommended labels
  selectorLabels = labels safe for use in matchLabels (immutable after creation)
*/}}

{{/*
Expand the name of the chart.
*/}}
{{- define "wslvault.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
Truncated to 63 characters because Kubernetes DNS labels have this limit.
If release name already contains the chart name it is used as-is.
*/}}
{{- define "wslvault.fullname" -}}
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
Create a fully qualified name for a specific component (e.g. "crypto-service").
Usage: {{ include "wslvault.componentFullname" (dict "component" "crypto-service" "context" $) }}
*/}}
{{- define "wslvault.componentFullname" -}}
{{- printf "%s-%s" (include "wslvault.fullname" .context) .component | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create chart label value: <name>-<version>.
*/}}
{{- define "wslvault.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels applied to every resource managed by this chart.
These labels enable standard tooling (Helm, kubectl, Prometheus) to identify resources.
*/}}
{{- define "wslvault.labels" -}}
helm.sh/chart: {{ include "wslvault.chart" . }}
{{ include "wslvault.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels: stable subset of labels used in matchLabels.
IMPORTANT: These must NOT change after a Deployment is created because
matchLabels is immutable. Only add new selectors here with caution.
*/}}
{{- define "wslvault.selectorLabels" -}}
app.kubernetes.io/name: {{ include "wslvault.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Component-specific labels.
Usage: {{ include "wslvault.componentLabels" (dict "component" "crypto-service" "context" $) }}
*/}}
{{- define "wslvault.componentLabels" -}}
helm.sh/chart: {{ include "wslvault.chart" .context }}
app.kubernetes.io/name: {{ .component }}
app.kubernetes.io/instance: {{ .context.Release.Name }}
{{- if .context.Chart.AppVersion }}
app.kubernetes.io/version: {{ .context.Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .context.Release.Service }}
app.kubernetes.io/part-of: {{ include "wslvault.name" .context }}
app.kubernetes.io/component: {{ .componentType | default "core" }}
{{- end }}

{{/*
Component selector labels (stable, used in matchLabels).
Usage: {{ include "wslvault.componentSelectorLabels" (dict "component" "crypto-service" "context" $) }}
*/}}
{{- define "wslvault.componentSelectorLabels" -}}
app.kubernetes.io/name: {{ .component }}
app.kubernetes.io/instance: {{ .context.Release.Name }}
{{- end }}

{{/*
Resolve the service account name.
If serviceAccount.create=true and serviceAccount.name is set, use that name.
If serviceAccount.create=true and name is empty, use the chart fullname.
If serviceAccount.create=false, use the provided name or "default".
*/}}
{{- define "wslvault.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "wslvault.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
Build the PostgreSQL host.
When postgresql.enabled=true the Bitnami subchart creates a service named
"<release>-postgresql" on port 5432.  When disabled, fall back to the
postgresql.external.host value supplied by the operator.
*/}}
{{- define "wslvault.postgresHost" -}}
{{- if .Values.postgresql.enabled }}
{{- printf "%s-postgresql" .Release.Name }}
{{- else }}
{{- required "postgresql.external.host is required when postgresql.enabled=false" .Values.postgresql.external.host }}
{{- end }}
{{- end }}

{{/*
Build the PostgreSQL port.
*/}}
{{- define "wslvault.postgresPort" -}}
{{- if .Values.postgresql.enabled }}
{{- print "5432" }}
{{- else }}
{{- default "5432" .Values.postgresql.external.port | toString }}
{{- end }}
{{- end }}

{{/*
REMOVED: wslvault.databaseURL.

It inlined .Values.postgresql.auth.password into the URL, which breaks the
moment credentials come from a Secret rather than from values — the password
resolves to the chart default and the service crash-loops on authentication.

Build DATABASE_URL from a DB_PASSWORD secretKeyRef and let the kubelet
interpolate $(DB_PASSWORD) at container start, as every service now does:

  - name: DB_PASSWORD
    valueFrom:
      secretKeyRef:
        name: {{ include "wslvault.dbCredentialsSecretName" . }}
        key: {{ include "wslvault.dbPasswordSecretKey" . }}
  - name: DATABASE_URL
    value: {{ printf "postgresql://%s:$(DB_PASSWORD)@%s:%s/%s" ... }}

This also keeps the password out of `kubectl get pod -o yaml`.
*/}}

{{/*
Image reference helper.
Returns "<repository>:<tag>" using the per-service tag if set, otherwise
falling back to global.imageTag.
Usage: {{ include "wslvault.image" (dict "image" .Values.cryptoService.image "context" $) }}
*/}}
{{- define "wslvault.image" -}}
{{- $tag := .image.tag | default .context.Values.global.imageTag }}
{{- printf "%s:%s" .image.repository $tag }}
{{- end }}

{{/*
Standard security context for all wslvault microservice containers.
All services run as the nobody user (65534) with a read-only root filesystem.
Capabilities are dropped entirely to follow the principle of least privilege.
*/}}
{{- define "wslvault.containerSecurityContext" -}}
securityContext:
  runAsNonRoot: true
  runAsUser: 65534
  runAsGroup: 65534
  readOnlyRootFilesystem: true
  allowPrivilegeEscalation: false
  capabilities:
    drop:
      - ALL
{{- end }}

{{/*
Standard pod security context.
*/}}
{{- define "wslvault.podSecurityContext" -}}
securityContext:
  runAsNonRoot: true
  runAsUser: 65534
  fsGroup: 65534
{{- end }}

{{/*
Pod scheduling (nodeSelector / affinity / tolerations) for a component.
Renders the per-service values when set, otherwise falls back to the
cluster-wide defaults under global.scheduling. This is what pins every
workload in the release to a single node: change
global.scheduling.nodeSelector in values.yaml and the whole stack follows.
Usage: {{ include "wslvault.podScheduling" (dict "service" .Values.auditService "context" $) | nindent 6 }}
*/}}
{{- define "wslvault.podScheduling" -}}
{{- $global := .context.Values.global.scheduling | default dict }}
{{- $svc := .service | default dict }}
{{- with (default $global.nodeSelector $svc.nodeSelector) }}
nodeSelector:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with (default $global.affinity $svc.affinity) }}
affinity:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with (default $global.tolerations $svc.tolerations) }}
tolerations:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- end }}

{{/*
Resolve the name of the DB credentials secret.
When postgresql.auth.existingSecret is set, that secret is used directly.
Otherwise the chart-managed "wslvault-db-credentials" secret is used.
*/}}
{{- define "wslvault.dbCredentialsSecretName" -}}
{{- if .Values.postgresql.auth.existingSecret }}
{{- .Values.postgresql.auth.existingSecret }}
{{- else }}
{{- printf "%s-db-credentials" (include "wslvault.fullname" .) }}
{{- end }}
{{- end }}

{{/*
Resolve the password key inside the DB credentials secret.
*/}}
{{- define "wslvault.dbPasswordSecretKey" -}}
{{- if .Values.postgresql.auth.existingSecret }}
{{- .Values.postgresql.auth.secretKeys.userPasswordKey | default "password" }}
{{- else }}
{{- print "password" }}
{{- end }}
{{- end }}

{{/*
Resolve the PostgreSQL role the SERVICES connect as.

Defaults to postgresql.auth.username — the role that owns the schema — which is
the historical behaviour and the reason row-level security never applied to
anything: PostgreSQL exempts a table's owner from its own RLS policies.

Set postgresql.appRole.username (see bootstrap/rls_app_role.sql) to a
non-owning role and every service starts being constrained by the policies that
migration 029 put in place. That switch is the whole enforcement step; nothing
else has to change.

The migration Job deliberately does NOT use this helper. It needs owner rights
to run DDL, and it should keep them.
*/}}
{{- define "wslvault.dbAppUser" -}}
{{- .Values.postgresql.appRole.username | default .Values.postgresql.auth.username }}
{{- end }}

{{/*
Resolve the password key for the role above.

Falls back to the owner's password key so that leaving appRole unset changes
nothing. When appRole.username IS set, its password must live in the same
credentials secret under appRole.passwordKey.
*/}}
{{- define "wslvault.dbAppPasswordSecretKey" -}}
{{- if .Values.postgresql.appRole.username }}
{{- .Values.postgresql.appRole.passwordKey | default "app-password" }}
{{- else }}
{{- include "wslvault.dbPasswordSecretKey" . }}
{{- end }}
{{- end }}

{{/*
────────────────────────────────────────────────────────────────────────────
Multi-region helpers.

A "region" is one complete, self-contained wslvault release: its own Postgres,
its own service set, its own public edge hostname. Two or more regions form the
HA mesh, kept in sync by each region's replication-agent polling every peer's
/v1/replication/events endpoint over the public edge. Peering MUST go over
public URLs: edge PoP nodes carry network.k3s1/cross-node=unavailable, so pods
in one region have no pod-network route to pods in another.
────────────────────────────────────────────────────────────────────────────
*/}}

{{/*
The region identity for this release.
Every replication row, vector-clock entry and system.regions key is stamped
with this, so it MUST be stable for the life of the region and unique across
the mesh. Changing it on a live region orphans that region's replication state.
*/}}
{{- define "wslvault.regionId" -}}
{{- required "global.region.id is required (a stable, mesh-unique region identifier, e.g. \"region-a\")" .Values.global.region.id }}
{{- end }}

{{/*
Human-readable region name, defaulting to the id.
*/}}
{{- define "wslvault.regionDisplayName" -}}
{{- .Values.global.region.displayName | default (include "wslvault.regionId" .) }}
{{- end }}

{{/*
This region's own externally reachable base URL, as peers should address it.
Defaults to https://<edgeIngress.host> when not set explicitly.
*/}}
{{- define "wslvault.regionEndpoint" -}}
{{- if .Values.global.region.endpoint }}
{{- .Values.global.region.endpoint }}
{{- else }}
{{- printf "https://%s" (required "set global.region.endpoint, or edgeIngress.host to derive it" .Values.edgeIngress.host) }}
{{- end }}
{{- end }}

{{/*
REPLICATION_PEERS value: comma-separated "<region_id>=<url>" pairs, the format
parsed by services/replication-agent/src/config.rs. The local region is
filtered out of the list so one identical peer roster can be shared verbatim by
every region's values file.
*/}}
{{- define "wslvault.replicationPeers" -}}
{{- $local := include "wslvault.regionId" . }}
{{- $pairs := list }}
{{- range .Values.global.region.peers }}
{{- if ne .id $local }}
{{- $pairs = append $pairs (printf "%s=%s" .id (required (printf "global.region.peers entry %q needs a replicationUrl" .id) .replicationUrl)) }}
{{- end }}
{{- end }}
{{- join "," $pairs }}
{{- end }}

{{/*
────────────────────────────────────────────────────────────────────────────
Shared-key secret resolution.

The root key, JWT secret and PKI root key MUST be byte-identical across every
region in the mesh: replicated ciphertext is decrypted with the receiving
region's root key, and a token minted in one region is verified in another. Set
secrets.existingSecret to a Secret provisioned out-of-band (SealedSecret,
ExternalSecret, …) so the same material reaches every region without ever
living in Git.
────────────────────────────────────────────────────────────────────────────
*/}}

{{- define "wslvault.rootKeySecretName" -}}
{{- .Values.secrets.existingSecret | default (printf "%s-root-key" (include "wslvault.fullname" .)) }}
{{- end }}

{{- define "wslvault.rootKeySecretKey" -}}
{{- if .Values.secrets.existingSecret }}
{{- .Values.secrets.existingSecretKeys.rootKey | default "root-key" }}
{{- else }}
{{- print "root-key" }}
{{- end }}
{{- end }}

{{- define "wslvault.jwtSecretName" -}}
{{- .Values.secrets.existingSecret | default (printf "%s-jwt-secret" (include "wslvault.fullname" .)) }}
{{- end }}

{{- define "wslvault.jwtSecretKey" -}}
{{- if .Values.secrets.existingSecret }}
{{- .Values.secrets.existingSecretKeys.jwtSecret | default "jwt-secret" }}
{{- else }}
{{- print "jwt-secret" }}
{{- end }}
{{- end }}

{{- define "wslvault.adminTokenSecretName" -}}
{{- .Values.secrets.existingSecret | default (printf "%s-admin-token" (include "wslvault.fullname" .)) }}
{{- end }}

{{- define "wslvault.adminTokenSecretKey" -}}
{{- if .Values.secrets.existingSecret }}
{{- .Values.secrets.existingSecretKeys.adminToken | default "admin-token" }}
{{- else }}
{{- print "admin-token" }}
{{- end }}
{{- end }}

{{- define "wslvault.internalTokenSecretName" -}}
{{- .Values.secrets.existingSecret | default (printf "%s-internal-token" (include "wslvault.fullname" .)) }}
{{- end }}

{{- define "wslvault.internalTokenSecretKey" -}}
{{- if .Values.secrets.existingSecret }}
{{- .Values.secrets.existingSecretKeys.internalToken | default "internal-token" }}
{{- else }}
{{- print "internal-token" }}
{{- end }}
{{- end }}

{{- define "wslvault.internalTokenSecondarySecretKey" -}}
{{- if .Values.secrets.existingSecret }}
{{- .Values.secrets.existingSecretKeys.internalTokenSecondary | default "internal-token-secondary" }}
{{- else }}
{{- print "internal-token-secondary" }}
{{- end }}
{{- end }}

{{/*
The internal gRPC token's environment, for every service that makes or serves
internal calls. Pods read a Secret only when they start, so the last variable
exists to roll them: it changes with internalAuth.revision (bump it whenever
the token keys in an existing Secret change) and with chart-managed token
values. No service reads it.
*/}}
{{- define "wslvault.internalTokenEnv" -}}
- name: VAULT_INTERNAL_TOKEN
  valueFrom:
    secretKeyRef:
      name: {{ include "wslvault.internalTokenSecretName" . }}
      key: {{ include "wslvault.internalTokenSecretKey" . }}
      optional: true
- name: VAULT_INTERNAL_TOKEN_SECONDARY
  valueFrom:
    secretKeyRef:
      name: {{ include "wslvault.internalTokenSecretName" . }}
      key: {{ include "wslvault.internalTokenSecondarySecretKey" . }}
      optional: true
- name: VAULT_INTERNAL_TOKEN_ENFORCE
  value: {{ .Values.internalAuth.enforce | toString | quote }}
- name: VAULT_INTERNAL_TOKEN_REVISION
  value: {{ printf "%s|%s|%s" (toString .Values.internalAuth.revision) .Values.secrets.internalToken .Values.secrets.internalTokenSecondary | sha256sum | trunc 16 | quote }}
{{- end }}

{{- define "wslvault.pkiRootKeySecretName" -}}
{{- .Values.secrets.existingSecret | default (printf "%s-pki-root-key" (include "wslvault.fullname" .)) }}
{{- end }}

{{- define "wslvault.pkiRootKeySecretKey" -}}
{{- if .Values.secrets.existingSecret }}
{{- .Values.secrets.existingSecretKeys.pkiRootKey | default "pki-root-key" }}
{{- else }}
{{- print "pki-root-key" }}
{{- end }}
{{- end }}

{{- define "wslvault.auditSigningKeySecretName" -}}
{{- .Values.secrets.existingSecret | default (printf "%s-audit-signing-key" (include "wslvault.fullname" .)) }}
{{- end }}

{{- define "wslvault.auditSigningKeySecretKey" -}}
{{- if .Values.secrets.existingSecret }}
{{- .Values.secrets.existingSecretKeys.auditSigningKey | default "audit-signing-key" }}
{{- else }}
{{- print "audit-signing-key" }}
{{- end }}
{{- end }}

{{/*
Environment block shared by the region-aware services (replication-agent and
region-health). REGION_ID used to come from a downward-API fieldRef on the
`topology.kubernetes.io/region` pod label — a label this chart never sets, so
it always resolved to the empty string and every region called itself "".
It is templated from values now.
*/}}
{{- define "wslvault.regionEnv" -}}
- name: REGION_ID
  value: {{ include "wslvault.regionId" . | quote }}
- name: REGION_ENDPOINT
  value: {{ include "wslvault.regionEndpoint" . | quote }}
{{- end }}

{{/*
Content hash of everything the migrations Job acts on. The Job is a plain
(non-hook) resource whose name carries this hash, so it is immutable and
re-runs exactly when the SQL or the region registry changes — not on every
unrelated `helm upgrade`.
*/}}
{{- define "wslvault.migrationsHash" -}}
{{- $sql := "" }}
{{- range $path, $_ := .Files.Glob "files/migrations/*.sql" }}
{{- $sql = printf "%s%s" $sql ($.Files.Get $path) }}
{{- end }}
{{- printf "%s%s" $sql (toYaml .Values.global.region) | sha256sum | trunc 8 }}
{{- end }}

{{/*
Init container that holds a pod until the migrations Job has applied every
migration in this chart. The Job is an ordinary resource, so `helm upgrade`
starts the new pods alongside it, and new code would otherwise run against
the old schema until the Job finishes. While a new pod waits, the old ones
keep serving; if a migration fails, the rollout stops here instead of
shipping code the schema cannot carry. Every file is checked, not only the
newest: a file numbered below one already applied (two branches that took
047 and 048) applies on a later run. Uses the pod's own database credentials.
*/}}
{{- define "wslvault.waitForMigrations" -}}
{{- if .Values.migrations.enabled }}
{{- $files := list }}
{{- range $path, $_ := .Files.Glob "files/migrations/[0-9]*.sql" }}
{{- $files = append $files (base $path) }}
{{- end }}
{{- if not $files }}
{{- fail "migrations.enabled is true but the chart has no files/migrations/[0-9]*.sql" }}
{{- end }}
initContainers:
  - name: wait-for-migrations
    image: {{ printf "%s:%s" .Values.migrations.image.repository .Values.migrations.image.tag }}
    imagePullPolicy: {{ .Values.global.imagePullPolicy }}
    {{- include "wslvault.containerSecurityContext" . | nindent 4 }}
    command: ["/bin/sh", "-c"]
    args:
      - |
        n=0
        while :; do
          # Errors and server warnings land in $out too, so the answer is
          # matched as a whole line: a warning on connect must not hide it.
          out=$(psql --no-psqlrc -tAc "SELECT 'missing ' || count(*)
              || coalesce(': ' || string_agg(name, ' ' ORDER BY name), '')
            FROM unnest(string_to_array('$MIGRATIONS', ' ')) AS f(name)
            WHERE name NOT IN (SELECT filename FROM system.schema_migrations)" 2>&1)
          printf '%s\n' "$out" | grep -qx 'missing 0' && break
          [ $((n % 20)) = 0 ] && echo "waiting for the migrations Job: $(printf '%s' "${out:-no answer}" | tr '\n' ' ')"
          n=$((n + 1))
          sleep 3
        done
        echo "schema has all {{ len $files }} migrations"
    env:
      - name: MIGRATIONS
        value: {{ join " " $files | quote }}
      - name: PGHOST
        value: {{ include "wslvault.postgresHost" . | quote }}
      - name: PGPORT
        value: {{ include "wslvault.postgresPort" . | quote }}
      - name: PGUSER
        value: {{ include "wslvault.dbAppUser" . | quote }}
      - name: PGDATABASE
        value: {{ .Values.postgresql.auth.database | quote }}
      - name: PGPASSWORD
        valueFrom:
          secretKeyRef:
            name: {{ include "wslvault.dbCredentialsSecretName" . }}
            key: {{ include "wslvault.dbAppPasswordSecretKey" . }}
            optional: false
      - name: PGCONNECT_TIMEOUT
        value: "5"
    resources:
      {{- toYaml .Values.migrations.resources | nindent 6 }}
{{- end }}
{{- end }}

{{/*
Render a value as a PostgreSQL string literal.
`quote` produces DOUBLE quotes, which PostgreSQL parses as an identifier — a
region id rendered that way fails with `column "region-a" does not exist`.
Embedded single quotes are doubled so a value cannot terminate the literal.
Usage: {{ include "wslvault.sqlLiteral" .Values.global.region.id }}
*/}}
{{- define "wslvault.sqlLiteral" -}}
{{- printf "'%s'" (. | toString | replace "'" "''") }}
{{- end }}

{{/*
Shared replication peer token. Like the crypto keys, this MUST be identical in
every region: each region authenticates to its peers with it and validates its
peers against it. It lives in the same out-of-band mesh Secret.
*/}}
{{- define "wslvault.peerTokenSecretName" -}}
{{- .Values.secrets.existingSecret | default (printf "%s-replication-peer-token" (include "wslvault.fullname" .)) }}
{{- end }}

{{- define "wslvault.peerTokenSecretKey" -}}
{{- if .Values.secrets.existingSecret }}
{{- .Values.secrets.existingSecretKeys.replicationPeerToken | default "replication-peer-token" }}
{{- else }}
{{- print "replication-peer-token" }}
{{- end }}
{{- end }}
