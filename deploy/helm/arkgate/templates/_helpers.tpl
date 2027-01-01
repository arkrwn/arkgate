{{- define "arkgate.name" -}}
{{- .Release.Name | trunc 50 | trimSuffix "-" }}-arkgate
{{- end }}

{{- define "arkgate.labels" -}}
app.kubernetes.io/name: arkgate
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: proxy
{{- end }}

{{- define "arkgate.adminLabels" -}}
app.kubernetes.io/name: arkgate
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: admin
{{- end }}

{{/* The keys that the values name, as "flow behavior", or nothing. */}}
{{- define "arkgate.keys" -}}
{{- $keys := .Values.keys | default dict -}}
{{- if and $keys.behaviorSecretName (not .Values.store) -}}
{{- fail "keys.behaviorSecretName needs store: the proxies tell each other what they count through it" -}}
{{- end -}}
{{- $names := list -}}
{{- if $keys.flowSecretName }}{{ $names = append $names "flow" }}{{ end -}}
{{- if $keys.behaviorSecretName }}{{ $names = append $names "behavior" }}{{ end -}}
{{- join " " $names -}}
{{- end }}

{{- define "arkgate.metricsOpen" -}}
{{- if or .Values.admin.enabled .Values.metrics.expose }}yes{{ end }}
{{- end }}

{{- define "arkgate.policyFiles" -}}
projected:
  sources:
    - configMap:
        name: {{ include "arkgate.name" . }}
    {{- if .Values.policyFilesFrom }}
    - configMap:
        name: {{ .Values.policyFilesFrom }}
    {{- end }}
{{- end }}
