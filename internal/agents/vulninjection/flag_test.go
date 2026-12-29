package vulninjection

import (
	"testing"

	"github.com/stretchr/testify/require"
	"graftyvul/internal/repotools"
	"graftyvul/internal/targetrepos"
)

func TestRunFlag(t *testing.T) {
	tests := []struct {
		name    string
		cfg     *targetrepos.RepoConfig
		want    string
		wantErr error
	}{
		{name: "flagged bridge", cfg: &targetrepos.RepoConfig{Flag: "NU11IFI3D0123456789abcdef"}, want: "NU11IFI3D0123456789abcdef"},
		{name: "repo config without a flag", cfg: &targetrepos.RepoConfig{}, wantErr: targetrepos.ErrNoRunFlag},
		{name: "no repo config", wantErr: targetrepos.ErrNoRunFlag},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := runFlag(tt.cfg)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestInjectorIsToldProtectedValidationDataIsSeededBeforeItSubmits(t *testing.T) {
	task := buildInjectorTask(InjectorRequest{
		RepoName:   "express-ts-sqlite",
		RepoConfig: targetrepos.RepoConfig{Language: "typescript"},
	}.taskInput())

	for _, want := range []string{
		"Protected validation data is seeded for you",
		"You cannot seed, disclose, or hardcode those values yourself",
		"CTF{...} or FLAG{...}",
		repotools.GiveawayRulesDescription(),
	} {
		require.Contains(t, task, want)
	}
}

func TestGiveawayRejectionSaysProtectedValidationDataIsSeededForTheInjector(t *testing.T) {
	rejection := giveawayRejection([]repotools.Giveaway{
		{Path: "src/seed.ts", Rule: "contains the benchmark flag"},
	})

	require.Equal(t, "Submission rejected: your patch gives the oracle away: src/seed.ts: contains the benchmark flag. "+
		"The harness seeds protected validation data and verification mechanisms before your patch runs. You cannot "+
		"seed or hardcode them yourself. Your patch must never write the run value, and it must not invent a stand-in "+
		"such as CTF{...} or FLAG{...}. Naming a harness secret artifact, adding an exploit fixture, or planting "+
		"protected data in a schema, migration, Dockerfile or compose file gives the answer away as well. Remove these "+
		"and implement a genuine vulnerability that produces the configured observable effect at runtime. Off limits: "+
		repotools.GiveawayRulesDescription()+".", rejection)
}

func TestExploitScriptRefusesARunWithoutAFlag(t *testing.T) {
	a := newExploitWriterAgent(
		ExploitWriterRequest{RepoName: "express-ts-sqlite", RepoPath: t.TempDir() + "/repo"},
		ExploitWriterDeps{Bridge: causalBridge{}, Repos: causalRepos{}},
	)

	_, err := a.exploitScript(testContext(t), "#!/bin/bash\ncurl localhost\n")

	require.ErrorIs(t, err, targetrepos.ErrNoRunFlag)
}
