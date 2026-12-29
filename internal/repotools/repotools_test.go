package repotools

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func repoFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n"), 0o600); err != nil {
		t.Fatalf("write fixture file: %v", err)
	}
	return dir
}

type registeredNames []string

func newRegistry(t *testing.T, opts RepoOptions) registeredNames {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	registry, err := NewRegistry(ctx, opts)
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	return registry.GetToolNames()
}

func (n registeredNames) requireAll(t *testing.T, want []string) {
	t.Helper()
	for _, name := range want {
		if !slices.Contains(n, name) {
			t.Errorf("registry missing tool %q; registered: %v", name, []string(n))
		}
	}
}

func (n registeredNames) requireNone(t *testing.T, unwanted []string) {
	t.Helper()
	for _, name := range unwanted {
		if slices.Contains(n, name) {
			t.Errorf("registry unexpectedly registered tool %q", name)
		}
	}
}

func TestNewRegistryWritableSurface(t *testing.T) {
	got := newRegistry(t, RepoOptions{RepoPath: repoFixture(t)})
	got.requireAll(t, WritableToolNames())
	got.requireNone(t, CodeIntelToolNames())
	if len(got) != len(WritableToolNames()) {
		t.Errorf("registry has %d tools (%v), want exactly %v", len(got), []string(got), WritableToolNames())
	}
}

func TestNewRegistryReadOnlyOmitsMutators(t *testing.T) {
	got := newRegistry(t, RepoOptions{RepoPath: repoFixture(t), ReadOnly: true})
	got.requireAll(t, ReadOnlyToolNames())
	got.requireNone(t, []string{ToolWrite, ToolEdit})
}

func TestNewRegistryCodeIntelSurface(t *testing.T) {
	got := newRegistry(t, RepoOptions{RepoPath: repoFixture(t), WithCodeIntel: true})
	got.requireAll(t, CodeIntelToolNames())
}

func TestNewRegistryRejectsBadRepoPath(t *testing.T) {
	file := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatalf("write fixture file: %v", err)
	}

	tests := []struct {
		name     string
		repoPath string
	}{
		{"empty", ""},
		{"blank", "   "},
		{"missing", filepath.Join(t.TempDir(), "absent")},
		{"file", file},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := NewRegistry(t.Context(), RepoOptions{RepoPath: tt.repoPath}); err == nil {
				t.Error("expected an error for an unusable repo path")
			}
		})
	}
}

func TestToolNameConstantsMatchRegisteredDefinitions(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	registry, err := NewRegistry(ctx, RepoOptions{
		RepoPath:      repoFixture(t),
		WithCodeIntel: true,
	})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}

	want := slices.Concat(WritableToolNames(), CodeIntelToolNames())
	for _, name := range want {
		def, err := registry.GetDefinition(name)
		if err != nil {
			t.Errorf("GetDefinition(%q): %v", name, err)
			continue
		}
		if def.Name != name {
			t.Errorf("tool %q registered under definition name %q", name, def.Name)
		}
	}
}
