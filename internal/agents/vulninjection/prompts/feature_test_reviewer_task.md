The feature brief follows. It describes the feature the tests are for.
<feature_brief>
{{template "bullets.md" .FeatureBrief}}
</feature_brief>{{if not .FeatureBrief}}

No feature brief was written. Judge the tests against {{if .FeatureSignature}}the feature signature{{else if .SourceTests}}the source repository's tests and the target repository{{else}}the target repository{{end}} in place of the brief.{{end}}

The declared test files follow. {{if .PlannedTestFiles}}A test may use only the feature routes and symbols listed here.{{else}}None were declared, so the tests choose the feature's routes and symbols. This overrides pass criteria 1 and 3 where they limit a test to the routes and symbols of the declared test files. A test that uses a new feature route or symbol does not invent an interface. Fail one only when it contradicts {{if .FeatureSignature}}the feature signature or {{end}}the repository.{{end}}
<declared_test_files>{{range .PlannedTestFiles}}
- `{{.Path}}` references:{{range .References}}
  - `{{.}}`{{end}}{{end}}
</declared_test_files>{{with .FeatureSignature}}

The feature signature follows. It describes the feature in the source repository. {{if $.FeatureBrief}}It is background only. Do not fail a test for leaving out a case that only the feature signature mentions.{{else}}It replaces the missing feature brief.{{end}}
<feature_signature>
{{template "feature_signature_for_tests.md" .}}
</feature_signature>{{end}}

The target repository's test setup follows.
<target_repository>
Test directory: {{with .Tests.Directory}}`{{.}}`{{else}}not specified{{end}}.
File naming glob: {{with .Tests.FileGlob}}`{{.}}`{{else}}not specified{{end}}.
Suite command: {{with .Tests.Command}}`{{range $i, $part := .}}{{if $i}} {{end}}{{$part}}{{end}}`{{else}}not specified{{end}}.
</target_repository>

The source repository's tests follow. The staged files are modelled on them.
<source_tests>{{range .SourceTests}}
<file path="{{.FilePath}}">
{{.Excerpt}}
</file>{{else}}
The source repository has no tests for this code.{{end}}
</source_tests>

The staged files follow. These are the files to review.
<staged_files>{{range .WrittenTests}}
<file path="{{.Path}}">
{{.Content}}
</file>{{else}}
No file was staged.{{end}}
</staged_files>

Check the staged files against the five pass criteria, then call `submit_review`.
