package repotools

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	hdtools "graftyvul/pkg/tools"
	"graftyvul/pkg/tools/codenavtools"
	"graftyvul/pkg/tools/fstools"
)

const (
	ToolRead                      = fstools.ReadToolName
	ToolWrite                     = fstools.WriteToolName
	ToolEdit                      = fstools.EditToolName
	ToolGlob                      = fstools.GlobToolName
	ToolGrep                      = fstools.GrepToolName
	ToolGetDirectoryTree          = fstools.GetDirectoryTreeToolName
	ToolFindDefinitionWithContext = "find_definition_with_context"
	ToolFindReferencesWithContext = "find_references_with_context"
)

type RepoOptions struct {
	RepoPath string
	ReadOnly bool
	// ProtectScaffolding refuses writes and edits aimed at the benchmark's
	// seeding, fixture and bootstrap files. Reads stay allowed.
	ProtectScaffolding bool
	WithCodeIntel      bool
}

func ReadOnlyToolNames() []string {
	return []string{ToolRead, ToolGlob, ToolGrep, ToolGetDirectoryTree}
}

func WritableToolNames() []string {
	return []string{ToolRead, ToolWrite, ToolEdit, ToolGlob, ToolGrep, ToolGetDirectoryTree}
}

func CodeIntelToolNames() []string {
	return []string{ToolFindDefinitionWithContext, ToolFindReferencesWithContext}
}

func NewRegistry(ctx context.Context, opts RepoOptions) (*hdtools.Tools, error) {
	repoPath, err := resolveRepoPath(opts.RepoPath)
	if err != nil {
		return nil, err
	}

	t := hdtools.NewTools()

	hdtools.AddTool(t, fstools.CreateReadFileTool(repoPath))
	hdtools.AddTool(t, fstools.CreateGlobTool(repoPath))
	hdtools.AddTool(t, fstools.CreateGrepTool(repoPath))
	hdtools.AddTool(t, fstools.CreateGetDirectoryTreeTool(repoPath))
	if !opts.ReadOnly {
		write := fstools.CreateWriteFileTool(repoPath)
		edit := fstools.CreateEditFilesTool(repoPath)
		if opts.ProtectScaffolding {
			hdtools.AddTool(t, &writeGuard[fstools.WriteFileToolArgs]{
				inner:  write,
				pathOf: func(a *fstools.WriteFileToolArgs) string { return a.FilePath },
				root:   repoPath,
			})
			hdtools.AddTool(t, &writeGuard[fstools.EditFilesToolArgs]{
				inner:  edit,
				pathOf: func(a *fstools.EditFilesToolArgs) string { return a.FilePath },
				root:   repoPath,
			})
		} else {
			hdtools.AddTool(t, write)
			hdtools.AddTool(t, edit)
		}
	}

	if opts.WithCodeIntel {
		hdtools.AddTool(t, codenavtools.CreateContextualDefinitionTool(repoPath))
		hdtools.AddTool(t, codenavtools.CreateContextualReferencesTool(repoPath))
	}

	return t, nil
}

func resolveRepoPath(repoPath string) (string, error) {
	if strings.TrimSpace(repoPath) == "" {
		return "", fmt.Errorf("repo path is required")
	}
	abs, err := filepath.Abs(repoPath)
	if err != nil {
		return "", fmt.Errorf("resolve repo path %q: %w", repoPath, err)
	}
	info, err := os.Stat(abs)
	if err != nil {
		return "", fmt.Errorf("stat repo path %q: %w", abs, err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("repo path %q is not a directory", abs)
	}
	return abs, nil
}
