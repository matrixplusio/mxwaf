{{- define "mxwaf.labels" -}}
app.kubernetes.io/name: mxwaf
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version }}
{{- end }}

{{- define "mxwaf.cp" -}}{{ .Release.Name }}-controlplane{{- end }}
{{- /* Names of the objects the control plane makes for each Gateway start
with this. */ -}}
{{- define "mxwaf.gwPrefix" -}}
{{- if regexMatch "^[a-z]" .Release.Name -}}{{ .Release.Name | trunc 27 | trimSuffix "-" }}-gw
{{- else -}}m{{ .Release.Name | trunc 26 | trimSuffix "-" }}-gw{{- end -}}
{{- end }}

{{- /* The ConfigMap of gatewayClass.parameters, and every parameter
ConfigMap the control plane may read: the chart's own (when set) and those
listed. */ -}}
{{- define "mxwaf.classParametersName" -}}{{ .Release.Name }}-gatewayclass-parameters{{- end }}
{{- define "mxwaf.classParameterConfigMaps" -}}
{{- $names := .Values.gatewayClass.parameterConfigMaps | default list }}
{{- if .Values.gatewayClass.parameters }}{{- $names = append $names (include "mxwaf.classParametersName" .) }}{{- end }}
{{- $names | uniq | sortAlpha | toJson }}
{{- end }}

{{- define "mxwaf.cpSelector" -}}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: controlplane
{{- end }}
{{- /* Every Gateway's proxies, as the control plane labels them. */ -}}
{{- define "mxwaf.gwSelector" -}}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: gateway
app.kubernetes.io/managed-by: mxwaf-controlplane
{{- end }}

{{- /* The control plane's xDS host as the proxies dial it; the server
certificate must carry this name. */ -}}
{{- define "mxwaf.xdsHost" -}}
{{- if .Values.xds.controlplaneHost -}}{{ .Values.xds.controlplaneHost }}
{{- else -}}{{ include "mxwaf.cp" . }}.{{ .Release.Namespace }}.svc{{- end -}}
{{- end }}

{{- define "mxwaf.serverSecret" -}}{{ .Values.xds.serverSecret | default (printf "%s-xds-server" .Release.Name) }}{{- end }}
{{- define "mxwaf.restricted" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities: { drop: ["ALL"] }
{{- end }}

{{- define "mxwaf.eventStoreName" -}}{{ .Release.Name }}-eventstore{{- end }}
{{- define "mxwaf.eventStorePgHost" -}}{{ include "mxwaf.eventStoreName" . }}-pg.{{ .Release.Namespace }}.svc{{- end }}
{{- define "mxwaf.eventStoreDbSecret" -}}
{{- .Values.eventStore.external.secretName | default .Values.eventStore.postgres.existingSecret | default (printf "%s-db" (include "mxwaf.eventStoreName" .)) -}}
{{- end }}
{{- /* Where a gateway sends events: this release's store, or the one named. */}}
{{- define "mxwaf.eventStoreURL" -}}
{{- .Values.gateway.events.store.url | default (printf "https://%s.%s.svc:%d/v1/events" (include "mxwaf.eventStoreName" .) .Release.Namespace (int .Values.eventStore.port)) -}}
{{- end }}

{{- /* The database's CA, and nothing else of its certificate's Secret. */}}
{{- define "mxwaf.eventStoreDbCa" -}}
- name: eventstore-db-ca
  {{- if .Values.eventStore.external.secretName }}
  {{- if .Values.eventStore.external.caSecret }}
  secret: { secretName: {{ .Values.eventStore.external.caSecret | quote }}, items: [{ key: ca.crt, path: ca.crt }] }
  {{- else }}
  emptyDir: { sizeLimit: 1Mi }
  {{- end }}
  {{- else }}
  secret: { secretName: {{ .Values.eventStore.postgres.tlsSecret | default (printf "%s-pg-tls" (include "mxwaf.eventStoreName" .)) | quote }}, items: [{ key: ca.crt, path: ca.crt }] }
  {{- end }}
{{- end }}

{{- /* Where the events sidecar listens: a directory of its own inside the
volume the gateway and sidecar containers share, mounted at /run/mxwaf-events. */}}
{{- define "mxwaf.eventsSocket" -}}
/run/mxwaf-events/events/events.sock
{{- end }}

{{- /* The proxies' parameters, which the control plane reads at start and
makes every Gateway's proxies with (docs/design/provisioning.md). Rendered
once: the control plane's checksum annotation is of this text. */}}
{{- define "mxwaf.gatewayDefaults" -}}
{{- $g := .Values.gateway }}
{{- $kafka := $g.events.kafka }}
{{- $store := $g.events.store }}
{{- $issuer := .Values.xds.certManager.issuerRef | default dict }}
{{- $events := dict
  "socket" (include "mxwaf.eventsSocket" .)
  "kafka" (dict "enabled" $kafka.enabled "brokers" $kafka.brokers "topic" $kafka.topic "plaintext" $kafka.plaintext
    "tls" (dict "secretName" $kafka.tls.secretName "serverName" $kafka.tls.serverName "clientCertificate" $kafka.tls.clientCertificate)
    "sasl" (dict "mechanism" $kafka.sasl.mechanism "secretName" $kafka.sasl.secretName))
  "store" (dict "enabled" $store.enabled "url" (ternary (include "mxwaf.eventStoreURL" .) "" $store.enabled)
    "all" (or $store.all (and .Values.eventStore.enabled .Values.eventStore.keepAll (not $store.url))))
  "maxBuffered" (int64 $kafka.maxBuffered) "maxBufferedBytes" (int64 $kafka.maxBufferedBytes)
  "deliveryTimeout" (toString $kafka.deliveryTimeout) "metricsPort" (int $kafka.metricsPort)
  "maxDatagramQueue" (int $kafka.maxDatagramQueue) "resources" $kafka.resources }}
{{- dict
  "release" .Release.Name
  "namePrefix" (include "mxwaf.gwPrefix" .)
  "images" (dict "gateway" .Values.images.gateway "controlplane" .Values.images.controlplane "pullPolicy" .Values.images.pullPolicy)
  "replicas" (int $g.replicas) "concurrency" (int $g.concurrency) "maxConnections" (int64 $g.maxConnections)
  "memoryGuard" $g.memoryGuard "resources" $g.resources
  "service" (dict "type" $g.service.type "sessionAffinity" ($g.service.sessionAffinity | default "None") "sessionAffinityTimeoutSeconds" (int ($g.service.sessionAffinityTimeoutSeconds | default 0)))
  "metrics" (dict "enabled" $g.metrics.enabled "port" (int $g.metrics.port) "scraperNamespace" ($g.metrics.scraperNamespace | default ""))
  "networkPolicy" .Values.networkPolicy.enabled
  "podDisruptionBudget" .Values.podDisruptionBudget.enabled
  "gracefulShutdown" (dict "delaySeconds" (int64 .Values.gracefulShutdown.delaySeconds) "drainSeconds" (int64 .Values.gracefulShutdown.drainSeconds))
  "xds" (dict "host" (include "mxwaf.xdsHost" .) "port" (int .Values.xds.port)
    "issuerRef" (dict "name" ($issuer.name | default "") "kind" ($issuer.kind | default "Issuer") "group" ($issuer.group | default "cert-manager.io"))
    "duration" (toString .Values.xds.certManager.duration) "renewBefore" (toString .Values.xds.certManager.renewBefore))
  "openapiConfigMaps" ($g.openapi.configMaps | default list)
  "events" $events
  "accessLog" (dict "enabled" $g.accessLog.enabled)
  "tracing" (dict "enabled" $g.tracing.enabled "samplingPercent" (float64 $g.tracing.samplingPercent)
    "otlp" (dict "service" ($g.tracing.otlp.service | default "") "plaintext" $g.tracing.otlp.plaintext
      "tls" (dict "caConfigMap" ($g.tracing.otlp.tls.caConfigMap | default ""))))
  "compression" (dict "enabled" $g.compression.enabled "minBytes" (int64 $g.compression.minBytes) "contentTypes" ($g.compression.contentTypes | default list))
  "proxyProtocol" (dict "enabled" $g.proxyProtocol.enabled "trustedProxies" ($g.proxyProtocol.trustedProxies | default list))
  "autoscaling" (dict "enabled" $g.autoscaling.enabled "minReplicas" (int $g.autoscaling.minReplicas) "maxReplicas" (int $g.autoscaling.maxReplicas)
    "targetCPUUtilization" (int $g.autoscaling.targetCPUUtilization))
  "listener" ($g.listener | default dict)
  | toPrettyJson }}
{{- end }}
