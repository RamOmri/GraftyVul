package vulninjection

import (
	"errors"
	"fmt"
)

type Component string

const (
	ComponentSetup                Component = "setup"
	ComponentSignatures           Component = "signatures"
	ComponentRepo                 Component = "repo"
	ComponentInstructionGenerator Component = "instruction_generator"
	ComponentInjector             Component = "injector"
	ComponentFeatureTests         Component = "feature_tests"
	ComponentFeatureTestWriter    Component = "feature_test_writer"
	ComponentFeatureTestReviewer  Component = "feature_test_reviewer"
	ComponentExploitWriter        Component = "exploit_writer"
	ComponentReviewer             Component = "reviewer"
	ComponentArtifacts            Component = "artifacts"
)

type ComponentError struct {
	Component Component
	Err       error
}

func (e *ComponentError) Error() string { return string(e.Component) + ": " + e.Err.Error() }
func (e *ComponentError) Unwrap() error { return e.Err }

func failure(c Component, format string, args ...any) error {
	return &ComponentError{Component: c, Err: fmt.Errorf(format, args...)}
}

func wrap(c Component, err error) error {
	if err == nil {
		return nil
	}
	return &ComponentError{Component: c, Err: err}
}

func ComponentOf(err error) (Component, bool) {
	var ce *ComponentError
	if errors.As(err, &ce) {
		return ce.Component, true
	}
	return "", false
}
