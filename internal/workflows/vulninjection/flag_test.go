package vulninjection

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"graftyvul/internal/targetrepos"
	"graftyvul/pkg/lib/testctx"
)

func TestRunRefusesABridgeOnAnotherFlag(t *testing.T) {
	tests := []struct {
		name       string
		bridgeFlag string
		runFlag    string
		want       error
	}{
		{name: "bridge on another run flag", bridgeFlag: "NU11IFI3Dfedcba9876543210", runFlag: testFlag, want: targetrepos.ErrFlagMismatch},
		{name: "bridge on the static flag", bridgeFlag: "NU11IFI3D", runFlag: testFlag, want: targetrepos.ErrFlagMismatch},
		{name: "no run flag dispatched", bridgeFlag: testFlag, runFlag: "", want: targetrepos.ErrNoRunFlag},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			agents := &scriptedAgents{}
			wf := New(Deps{
				Blobs:      &fakeBlobs{},
				Repos:      &fakeRepos{},
				Topology:   fakeTopology{enabled: true, flag: tt.bridgeFlag},
				Agents:     agents,
				Signatures: fakeSignatures{},
				RepoBase:   testRepoBase(t),
				TraceID:    "trace123",
				Flag:       tt.runFlag,
			})

			_, err := wf.Run(testctx.GetTestLogger(t), baseRequest())

			require.ErrorIs(t, err, tt.want)
			component, _ := ComponentOf(err)
			require.Equal(t, ComponentSetup, component)
			require.Zero(t, agents.injectorRuns)
		})
	}
}

func TestMetadataHoldsNoFlag(t *testing.T) {
	tests := []struct {
		name   string
		agents *scriptedAgents
		status string
	}{
		{name: "accepted run", agents: &scriptedAgents{}, status: StatusSuccess},
		{
			name:   "rationale that quotes the flag",
			agents: &scriptedAgents{injectorNoInstructions: true, injectorMessage: "the exploit printed " + testFlag},
			status: StatusFailed,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			blobs := &fakeBlobs{}
			wf := newWorkflow(t, tt.agents, blobs)

			res, err := wf.Run(testctx.GetTestLogger(t), baseRequest())
			require.NoError(t, err)
			returned, err := json.Marshal(res)
			require.NoError(t, err)

			stored := blobs.put["pyvul/trace123"+MetadataSuffix]
			require.Equal(t, tt.status, res.Status)
			for _, body := range []string{stored, string(returned)} {
				var fields map[string]any
				require.NoError(t, json.Unmarshal([]byte(body), &fields))
				require.NotContains(t, fields, "flag")
				require.NotContains(t, body, testFlag)
			}
		})
	}
}

func TestMetadataHoldsTheSampleFields(t *testing.T) {
	tests := []struct {
		name        string
		codeContext string
		wantTenant  string
	}{
		{name: "finding run", wantTenant: "GitHub-12345"},
		{name: "finding context without a source", codeContext: `{"summary": "s", "source": ""}`, wantTenant: "GitHub-12345"},
		{name: "local code context", codeContext: `{"summary": "s", "source": "vul4py"}`, wantTenant: "vul4py"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			blobs := &fakeBlobs{}
			wf := newWorkflow(t, &scriptedAgents{}, blobs)
			req := baseRequest()
			req.TenantID = "GitHub-12345"
			req.Labels = map[string]string{"arm": "default"}
			req.Config.Injector = AgentConfig{Model: "z-ai/glm-5.3@wafer", Thinking: true}
			if tt.codeContext != "" {
				req.CodeContext = json.RawMessage(tt.codeContext)
			}

			before := time.Now().UTC()
			_, err := wf.Run(testctx.GetTestLogger(t), req)
			require.NoError(t, err)

			var stored Result
			require.NoError(t, json.Unmarshal([]byte(blobs.put["pyvul/trace123"+MetadataSuffix]), &stored))
			require.Equal(t, "trace123", stored.ExecutionName)
			require.Equal(t, tt.wantTenant, stored.Tenant)
			require.Equal(t, map[string]string{"arm": "default"}, stored.Labels)
			require.Equal(t, req.Config, stored.Config)
			require.Equal(t, "express-ts-sqlite", stored.TargetRepo)
			require.Equal(t, "finding-1", stored.FindingID)
			require.False(t, stored.StartedAt.Before(before.Truncate(time.Second)))
			require.False(t, stored.StoppedAt.Before(stored.StartedAt))
			require.Equal(t, "pyvul/trace123"+MetadataSuffix, stored.SavedArtifacts["metadata"])
		})
	}
}
