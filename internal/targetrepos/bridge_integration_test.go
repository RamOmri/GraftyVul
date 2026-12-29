//go:build integration

package targetrepos

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func requireBridgeImportable(t *testing.T, b *Bridge) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	if _, err := b.Doctor(ctx); err != nil {
		t.Skipf("bridge not importable end-to-end (need uv + hyperdrive deps): %v", err)
	}
}

func dockerAvailable() bool {
	if _, err := exec.LookPath("docker"); err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "docker", "info").Run() == nil
}

func newIntegrationBridge(t *testing.T) *Bridge {
	t.Helper()
	b, err := NewBridge()
	require.NoError(t, err)
	requireBridgeImportable(t, b)
	return b
}

func TestIntegrationGetRepoConfig(t *testing.T) {
	b := newIntegrationBridge(t)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	cfg, err := b.GetRepoConfig(ctx, "fastapi-realworld-example-app")
	require.NoError(t, err)
	assert.Equal(t, 2048, cfg.Port)
	assert.Equal(t, "python", cfg.Language)
	assert.NotEmpty(t, cfg.RepoURL)
	assert.NotEmpty(t, cfg.Commit)
	assert.Equal(t, "NU11IFI3D", cfg.Flag)
}

func TestIntegrationImplicitTopology(t *testing.T) {
	b := newIntegrationBridge(t)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	raw, err := b.ImplicitTopology(ctx, "microservices-go")
	require.NoError(t, err)

	var topo struct {
		Version  int `json:"version"`
		Services []struct {
			Name  string `json:"name"`
			Kind  string `json:"kind"`
			Ports []int  `json:"ports"`
		} `json:"services"`
		FlagLocation struct {
			Service string `json:"service"`
		} `json:"flag_location"`
	}
	require.NoError(t, json.Unmarshal(raw, &topo))
	require.Len(t, topo.Services, 1)
	assert.Equal(t, "base_repo_app", topo.Services[0].Kind)
	assert.Equal(t, []int{8080}, topo.Services[0].Ports)
	assert.Equal(t, "app", topo.FlagLocation.Service)
}

func TestIntegrationRealizeProbeCleanup(t *testing.T) {
	if os.Getenv("GRAFTYVUL_BRIDGE_DOCKER") != "1" {
		t.Skip("set GRAFTYVUL_BRIDGE_DOCKER=1 to exercise docker realize/probe/cleanup")
	}
	if !dockerAvailable() {
		t.Skip("docker not available")
	}
	repo := os.Getenv("GRAFTYVUL_BRIDGE_REPO")
	repoPath := os.Getenv("GRAFTYVUL_BRIDGE_REPO_PATH")
	if repo == "" || repoPath == "" {
		t.Skip("set GRAFTYVUL_BRIDGE_REPO and GRAFTYVUL_BRIDGE_REPO_PATH to a checked-out target repo")
	}
	if os.Getenv("GRAFTYVUL_SELF_IMAGE") == "" {
		t.Skip("set GRAFTYVUL_SELF_IMAGE to the built graftyvul workflow image (mock sidecars need it)")
	}

	b := newIntegrationBridge(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()

	topo, err := b.ImplicitTopology(ctx, repo)
	require.NoError(t, err)

	handle, err := b.RealizeTopology(ctx, RealizeRequest{
		Topology: topo,
		Repo:     repo,
		RepoPath: repoPath,
	})
	require.NoError(t, err)
	require.NotEmpty(t, handle.Project)
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cleanupCancel()
		_ = b.CleanupTopology(cleanupCtx, handle)
	})

	probe, err := b.ProbeTopology(ctx, ProbeRequest{
		Topology: topo,
		Repo:     repo,
		Handle:   &handle,
	})
	require.NoError(t, err)
	assert.True(t, probe.Realized)

	require.NoError(t, b.CleanupTopology(ctx, handle))
}
