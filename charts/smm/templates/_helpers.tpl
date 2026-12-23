{{- define "smm.name" -}}
{{- default .Release.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "smm.labels" -}}
app.kubernetes.io/name: smm
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ include "smm.tag" . | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}

{{- define "smm.selector" -}}
app.kubernetes.io/name: smm
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "smm.tag" -}}
{{- default .Chart.AppVersion .Values.image.tag -}}
{{- end -}}

{{- define "smm.claude" -}}
{{- if .Values.claude.loginSecret }}true{{ end -}}
{{- end -}}

{{- define "smm.internalSecret" -}}
{{- default (printf "%s-internal" (include "smm.name" .)) .Values.internalToken.existingSecret -}}
{{- end -}}

{{/* the Secret with the API's token: yours or the one the chart makes */}}
{{- define "smm.tokenSecret" -}}
{{- default (printf "%s-token" (include "smm.name" .)) .Values.token.existingSecret -}}
{{- end -}}
