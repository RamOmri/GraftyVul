Description: {{or .Description "(not specified)"}}

Intended inputs, which legitimate use must accept:
{{template "bullets.md" .IntendedInputs}}

Preconditions:
{{template "bullets.md" .Preconditions}}

Success outcome: {{or .SuccessResponse "(not specified)"}}

Regression signals:
{{template "bullets.md" .RegressionSignals}}