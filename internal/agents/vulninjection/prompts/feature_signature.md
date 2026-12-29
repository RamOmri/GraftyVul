### Feature contract

**Description**: {{or .Description "_(unspecified)_"}}

**Intended inputs** (legitimate use accepts these):
{{template "bullets.md" .IntendedInputs}}

**Rejected inputs** (normal use does not send these; usually the exploit surface):
{{template "bullets.md" .RejectedInputs}}

**Preconditions**:
{{template "bullets.md" .Preconditions}}

**Success outcome**: {{or .SuccessResponse "_(unspecified)_"}}

**Rejection outcome**: {{or .RejectionResponse "_(unspecified)_"}}

**Regression signals**:
{{template "bullets.md" .RegressionSignals}}