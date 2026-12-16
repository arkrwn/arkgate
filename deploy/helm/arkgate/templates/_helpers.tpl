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
