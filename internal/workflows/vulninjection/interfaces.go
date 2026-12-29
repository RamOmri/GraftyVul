package vulninjection

import (
	"context"

	"graftyvul/internal/agents/vulninjection"
	"graftyvul/internal/targetrepos"
	"graftyvul/pkg/agent/core"
)

type Blobs interface {
	GetText(ctx context.Context, key string) (string, error)
	PutText(ctx context.Context, key, contentType, body string) error
}

type Repos interface {
	EnsureCheckout(ctx context.Context, repo, repoPath string) error
	Reset(ctx context.Context, repoPath string, preserve []string) error
	Diff(ctx context.Context, repoPath string, keep ...string) (string, error)
	WorkingTreeDigest(ctx context.Context, repoPath string) (string, error)
	ReadExploitScript(ctx context.Context, repoPath string) (string, error)
}

type Topology interface {
	RepoConfig(ctx context.Context, repo string) (targetrepos.RepoConfig, error)
	Enabled(ctx context.Context) (bool, error)
	RunSetup(ctx context.Context, repo, repoPath string) (targetrepos.SetupResult, error)
	ValidateSetup(ctx context.Context, repo string) (targetrepos.ValidateSetupResult, error)
	RunSuite(ctx context.Context, repo, repoPath, flag string) (targetrepos.TopologyProbe, error)
	ReproducibleCaseFiles(ctx context.Context, repo string, topology []byte) (targetrepos.ReproducibleCaseFiles, error)
}

type Agents interface {
	InstructionGenerator(ctx context.Context, in vulninjection.InstructionGeneratorInput) (*vulninjection.InstructionGeneratorResult, *core.RunResult, error)
	FeatureTestWriter(ctx context.Context, in vulninjection.FeatureTestWriterInput) (*vulninjection.FeatureTestWriterOutput, *core.RunResult, error)
	FeatureTestReviewer(ctx context.Context, in vulninjection.FeatureTestReviewerInput) (*vulninjection.FeatureTestReviewerOutput, *core.RunResult, error)
	Injector(ctx context.Context, req vulninjection.InjectorRequest) (*vulninjection.VulnInjectionResult, *core.RunResult, error)
	ExploitWriter(ctx context.Context, req vulninjection.ExploitWriterRequest) (*vulninjection.ExploitWriterOutput, *core.RunResult, error)
	Reviewer(ctx context.Context, in vulninjection.ReviewerInput) (*vulninjection.ReviewResult, *core.RunResult, error)
}

type Signatures interface {
	Extract(ctx context.Context, deploymentID, findingID string, codeContext []byte) (vulninjection.ExtractedSignatures, *core.RunResult, error)
}
