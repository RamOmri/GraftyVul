{{if .Summary}}# Summary
{{.Summary}}

{{end}}{{if .DataFlow}}# Data flow
{{.DataFlow}}

{{end}}# has_network_input: {{.HasNetworkInput}}{{if .CodeBlocks}}

# Code blocks
{{range .CodeBlocks}}
## {{.FilePath}}:{{.LineStart}}-{{.LineEnd}}
```
{{.CodeText}}
```
{{end}}{{end}}