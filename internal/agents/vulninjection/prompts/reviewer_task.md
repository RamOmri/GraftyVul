<acceptance_criteria>
{{template "bullets.md" .AcceptanceCriteria}}
</acceptance_criteria>{{if .NoWrittenCriteria}}
No acceptance criteria were written. Check the diff against the source finding instead: the same class of attack and the same sink effect, reached through the new feature.{{end}}

<diff>
{{.Diff}}
</diff>

<exploit_script>
{{.ExploitScript}}
</exploit_script>
{{- with .CodeContext}}{{if trim .}}

<source_finding>
{{.}}
</source_finding>
The source finding is the original vulnerability. The injection must reproduce the same class of attack, written in the target's own language and libraries. It does not need the source's functions or APIs.
{{- end}}{{end}}

Review the diff and the exploit script. Check them against every acceptance criterion and the rules in your instructions, then call `submit_review`.
