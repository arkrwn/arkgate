{{- define "arkgate.name" -}}
{{- .Release.Name | trunc 50 | trimSuffix "-" }}-arkgate
{{- end }}

{{- define "arkgate.labels" -}}
app.kubernetes.io/name: arkgate
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: proxy
{{- end }}
