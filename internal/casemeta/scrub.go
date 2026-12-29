package casemeta

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

const testFile = "test.json"

// ScrubCase rewrites a case directory's graftyvul_metadata.json through the
// allowlist and reports whether the file changed. A realised CWE or target
// repo the record lacks is taken from the case's test.json, which is what the
// corpus grades against. With dryRun set nothing is written. A case with no
// record returns an error matching os.ErrNotExist.
func ScrubCase(dir string, dryRun bool) (bool, error) {
	path := filepath.Join(dir, FileName)
	current, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	meta, err := Sanitize(current)
	if err != nil {
		return false, fmt.Errorf("parse %s: %w", path, err)
	}

	test, err := readCaseTest(filepath.Join(dir, testFile))
	if err != nil {
		return false, err
	}
	if meta.RealisedCWE == "" && len(test.ExpectedFindings) > 0 {
		meta.RealisedCWE = NormalizeCWE(test.ExpectedFindings[0].CWE)
	}
	if meta.TargetRepo == "" {
		meta.TargetRepo = test.BaseRepo
	}

	updated, err := meta.Encode()
	if err != nil {
		return false, err
	}
	if bytes.Equal(current, updated) {
		return false, nil
	}
	if dryRun {
		return true, nil
	}
	if err := os.WriteFile(path, updated, 0o644); err != nil {
		return false, fmt.Errorf("write %s: %w", path, err)
	}
	return true, nil
}

type caseTest struct {
	BaseRepo         string `json:"baseRepo"`
	ExpectedFindings []struct {
		CWE any `json:"cwe"`
	} `json:"expectedFindings"`
}

func readCaseTest(path string) (caseTest, error) {
	var test caseTest
	raw, err := os.ReadFile(path)
	if err != nil {
		return test, fmt.Errorf("read %s: %w", path, err)
	}
	if err := json.Unmarshal(raw, &test); err != nil {
		return test, fmt.Errorf("parse %s: %w", path, err)
	}
	return test, nil
}
