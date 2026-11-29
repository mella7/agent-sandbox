{{- define "as.name" -}}agent-sandbox{{- end -}}

{{- define "as.labels" -}}
app.kubernetes.io/name: agent-sandbox
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}

{{- define "as.serverSelector" -}}
app.kubernetes.io/name: agent-sandbox
app.kubernetes.io/component: server
{{- end -}}

{{/* Label set every sandbox pod carries; policies key off it. */}}
{{- define "as.sandboxSelector" -}}
app.kubernetes.io/managed-by: agent-sandbox
{{- end -}}

{{- define "as.apiKeysSecret" -}}
{{- if .Values.apiKeys.existingSecret -}}{{ .Values.apiKeys.existingSecret }}{{- else -}}agent-sandbox-api-keys{{- end -}}
{{- end -}}
