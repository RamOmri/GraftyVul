package casepipeline

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	injagents "graftyvul/internal/agents/vulninjection"
	"graftyvul/internal/repotools"
	"graftyvul/internal/targetrepos"
	"graftyvul/pkg/agent/core"
)

type DirBlobs struct {
	Root string
}

func (b DirBlobs) path(key string) string {
	return filepath.Join(b.Root, strings.ReplaceAll(key, "/", "__"))
}

func (b DirBlobs) GetText(_ context.Context, key string) (string, error) {
	data, err := os.ReadFile(b.path(key))
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func (b DirBlobs) PutText(_ context.Context, key, _, body string) error {
	if err := os.MkdirAll(b.Root, 0o755); err != nil {
		return err
	}

	final := b.path(key)
	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return err
	}
	name := fmt.Sprintf("%s.%x.tmp", final, suffix)

	temporary, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}

	if _, err := temporary.WriteString(body); err != nil {
		_ = temporary.Close()
		_ = os.Remove(name)
		return err
	}
	if err := temporary.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}

	if err := os.Rename(name, final); err != nil {
		_ = os.Remove(name)
		return err
	}
	return nil
}

type Topology struct {
	bridge *targetrepos.Bridge
}

func NewTopology(bridge *targetrepos.Bridge) *Topology { return &Topology{bridge: bridge} }

func (t *Topology) RepoConfig(ctx context.Context, repo string) (targetrepos.RepoConfig, error) {
	return t.bridge.GetRepoConfig(ctx, repo)
}

func (t *Topology) Enabled(ctx context.Context) (bool, error) {
	return t.bridge.TopologyEnabled(ctx)
}

func (t *Topology) RepoContext(ctx context.Context, repo string) (json.RawMessage, error) {
	return t.bridge.RepoContext(ctx, repo)
}

func (t *Topology) RunSetup(ctx context.Context, repo, repoPath string) (targetrepos.SetupResult, error) {
	return t.bridge.RunSetup(ctx, repo, repoPath)
}

func (t *Topology) ValidateSetup(ctx context.Context, repo string) (targetrepos.ValidateSetupResult, error) {
	return t.bridge.ValidateSetup(ctx, repo)
}

func (t *Topology) RunSuite(ctx context.Context, repo, repoPath, flag string) (targetrepos.TopologyProbe, error) {
	topology, err := t.bridge.ImplicitTopology(ctx, repo)
	if err != nil {
		return targetrepos.TopologyProbe{}, err
	}
	return t.bridge.ProbeTopology(ctx, targetrepos.ProbeRequest{
		Topology: topology,
		Repo:     repo,
		RepoPath: repoPath,
		RunTests: true,
		Flag:     flag,
	})
}

func (t *Topology) Realize(ctx context.Context, req targetrepos.RealizeRequest) (targetrepos.Handle, error) {
	return t.bridge.RealizeTopology(ctx, req)
}

func (t *Topology) Cleanup(ctx context.Context, handle targetrepos.Handle) error {
	return t.bridge.CleanupTopology(ctx, handle)
}

func (t *Topology) ReproducibleCaseFiles(ctx context.Context, repo string, topology []byte) (targetrepos.ReproducibleCaseFiles, error) {
	return t.bridge.ReproducibleCaseFiles(ctx, repo, topology)
}

func (t *Topology) RunScript(ctx context.Context, req targetrepos.RunScriptRequest) (targetrepos.ScriptResult, error) {
	return t.bridge.RunScript(ctx, req)
}

type InjectionAgents struct {
	planning injagents.PlanningDeps
	injector injagents.InjectorDeps
	exploit  injagents.ExploitWriterDeps
	bridge   *targetrepos.Bridge
}

func NewInjectionAgents(
	planning injagents.PlanningDeps,
	injector injagents.InjectorDeps,
	exploit injagents.ExploitWriterDeps,
	bridge *targetrepos.Bridge,
) *InjectionAgents {
	return &InjectionAgents{
		planning: planning,
		injector: injector,
		exploit:  exploit,
		bridge:   bridge,
	}
}

func (a *InjectionAgents) InstructionGenerator(ctx context.Context, in injagents.InstructionGeneratorInput) (*injagents.InstructionGeneratorResult, *core.RunResult, error) {
	tools, err := repotools.NewRegistry(ctx, repotools.RepoOptions{
		RepoPath:      in.RepoPath,
		ReadOnly:      true,
		WithCodeIntel: true,
	})
	if err != nil {
		return nil, nil, err
	}
	return injagents.RunInstructionGenerator(ctx, a.planning, tools, in)
}

func (a *InjectionAgents) Injector(ctx context.Context, req injagents.InjectorRequest) (*injagents.VulnInjectionResult, *core.RunResult, error) {
	return injagents.RunInjector(ctx, a.injector, req)
}

func (a *InjectionAgents) ExploitWriter(ctx context.Context, req injagents.ExploitWriterRequest) (*injagents.ExploitWriterOutput, *core.RunResult, error) {
	return injagents.RunExploitWriter(ctx, a.exploit, req)
}

func (a *InjectionAgents) FeatureTestWriter(ctx context.Context, in injagents.FeatureTestWriterInput) (*injagents.FeatureTestWriterOutput, *core.RunResult, error) {
	return injagents.RunFeatureTestWriter(ctx, a.planning, in)
}

func (a *InjectionAgents) FeatureTestReviewer(ctx context.Context, in injagents.FeatureTestReviewerInput) (*injagents.FeatureTestReviewerOutput, *core.RunResult, error) {
	return injagents.RunFeatureTestReviewer(ctx, a.planning, in)
}

func (a *InjectionAgents) Reviewer(ctx context.Context, in injagents.ReviewerInput) (*injagents.ReviewResult, *core.RunResult, error) {
	return injagents.RunReviewer(ctx, a.planning, in)
}
