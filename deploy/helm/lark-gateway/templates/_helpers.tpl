{{- define "lark-gateway.name" -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- define "lark-gateway.selector" -}}
app.kubernetes.io/name: lark-gateway
app.kubernetes.io/instance: {{ .Release.Name | quote }}
{{- end -}}
