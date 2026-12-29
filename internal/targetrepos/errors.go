package targetrepos

import "errors"

var (
	ErrHyperdriveNotFound = errors.New("hyperdrive target_repositories bridge not found")
	ErrBridgeFailed       = errors.New("bridge op failed")
	ErrNoRepoForLanguage  = errors.New("no configured target repo hosts the language")
)
