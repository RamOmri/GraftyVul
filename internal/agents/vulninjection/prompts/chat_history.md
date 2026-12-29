{{range .}}{{if eq .Role "assistant"}}[assistant]: {{end}}{{.Content}}

{{end}}