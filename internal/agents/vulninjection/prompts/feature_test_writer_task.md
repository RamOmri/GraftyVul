{{with .History}}{{template "chat_history.md" .}}{{end}}The target repository follows.
<target_repository>
Repository: `{{.TargetRepo}}`.
Test directory: {{with .RepoConfig.Tests.Directory}}`{{.}}`{{else}}not specified{{end}}.
File naming glob: {{with .RepoConfig.Tests.FileGlob}}`{{.}}`{{else}}not specified{{end}}.
Suite command: {{with .RepoConfig.Tests.Command}}`{{range $i, $part := .}}{{if $i}} {{end}}{{$part}}{{end}}`{{else}}not specified{{end}}.
</target_repository>

The feature brief follows. It describes the feature to test.
<feature_brief>
{{template "bullets.md" .FeatureBrief}}
</feature_brief>{{if not .FeatureBrief}}

No feature brief was written. {{if .FeatureSignature}}The feature signature decides what to test.{{else if .SourceTests}}The source repository's tests and the target repository decide what to test.{{else}}The target repository decides what to test.{{end}} Choose the test file paths, routes and symbols yourself, following the target repository's conventions.{{end}}{{with .PlannedTestFiles}}

The declared test files follow. Write exactly these files, at these paths. Each directory already exists. The tests in each file call the routes and symbols listed for it. Use the exact parameter and return types given.
<declared_test_files>{{range .}}
- `{{.Path}}` references:{{range .References}}
  - `{{.}}`{{end}}{{end}}
</declared_test_files>{{end}}{{with .AuthEndpoint}}

The login details follow. When a test sends a request to an endpoint that requires a login, use the real login instead of a mock. Log in with a seeded account and send the token with the request. The seeded accounts are test logins, so a test may contain them.
<login>
- Login endpoint: POST `{{.}}`
{{- with $.RepoConfig.AuthPayload}}
- Login request body (JSON): {{"{"}}{{$first := true}}{{range $k, $v := .}}{{if not $first}}, {{end}}{{$first = false}}{{printf "%q: %q" $k $v}}{{end}}{{"}"}}
{{- end}}
{{- with $.RepoConfig.AuthTokenPath}}
- Read the token from the login response at JSON path: {{range $i, $p := .}}{{if $i}} -> {{end}}{{$p}}{{end}}
{{- end}}
{{- with $.RepoConfig.SeededAccounts}}
- Seeded accounts available: {{.}}
{{- end}}
- Send the token as an `Authorization: Bearer <token>` header on the request under test.
</login>{{end}}{{with .FeatureSignature}}

The feature signature follows. It describes the feature in the source repository. {{if $.FeatureBrief}}Use it as background only. The feature brief decides what to test.{{else}}It decides what to test.{{end}}
<feature_signature>
{{template "feature_signature_for_tests.md" .}}
</feature_signature>{{end}}

The source repository's tests follow. They are a model of style and coverage. {{if .FeatureBrief}}The feature brief decides{{else if .FeatureSignature}}The feature signature decides{{else if .SourceTests}}They decide{{else}}The target repository decides{{end}} which behaviours to test. Leave out tests that send attack input or check a security control.
<source_tests>{{range .SourceTests}}
<file path="{{.FilePath}}">
{{.Excerpt}}
</file>{{else}}
The source repository has no tests for this code.{{end}}
</source_tests>{{with .TargetRepoTests}}

Existing tests from the target repository follow. Follow their conventions.
<existing_tests>{{range .}}
<file path="{{.FilePath}}">
{{.Excerpt}}
</file>{{end}}
</existing_tests>{{end}}{{with .PreviousFiles}}

Your staged files from the previous attempt follow. Keep what is correct. Change only the files that need it. Use `remove_test_file` to drop a staged file.
<staged_files>{{range .}}
<file path="{{.Path}}">
{{.Content}}
</file>{{end}}
</staged_files>{{end}}{{with trim .Feedback}}

The review feedback on your previous attempt follows. Fix every point before you submit again.
<review_feedback>
{{.}}
</review_feedback>{{end}}

Write the tests for the feature {{if .FeatureBrief}}in the feature brief{{else if .FeatureSignature}}in the feature signature{{else if .SourceTests}}that the source repository's tests cover{{else}}that you choose for the target repository{{end}}. Stage each file with `write_test_file`, then call `submit()`.
