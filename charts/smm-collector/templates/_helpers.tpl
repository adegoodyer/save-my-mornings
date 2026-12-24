{{- define "smm-collector.name" -}}
{{- .Release.Name | trunc 58 | trimSuffix "-" -}}
{{- end -}}

{{- define "smm-collector.tag" -}}
{{- default .Chart.AppVersion .Values.image.tag -}}
{{- end -}}

{{- define "smm-collector.image" -}}
{{ .Values.image.repository }}:{{ include "smm-collector.tag" . }}
{{- end -}}

{{- define "smm-collector.labels" -}}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ include "smm-collector.tag" . | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}

{{- define "smm-collector.selector" -}}
app.kubernetes.io/name: smm-collector
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "smm-collector.nodeSelector" -}}
app.kubernetes.io/name: smm-collector-node
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "smm-collector.joinSecret" -}}
{{- required "join.secret is missing. On your own machine, get a code with 'smm server invite <name>', join with 'smm collector join --file collector.json <server> <code>', put the file in a Secret with 'kubectl create secret generic smm-collector --from-file=collector.json' in this namespace, then set join.secret to its name" .Values.join.secret -}}
{{- end -}}

{{- define "smm-collector.confined" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities:
  drop: [ALL]
{{- end -}}
