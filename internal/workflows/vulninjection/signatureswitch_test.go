package vulninjection

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
	agent "graftyvul/internal/agents/vulninjection"
	"graftyvul/pkg/agent/core"
	"graftyvul/pkg/lib/testctx"
)

type refusingSignatures struct{ t *testing.T }

func (f refusingSignatures) Extract(context.Context, string, string, []byte) (agent.ExtractedSignatures, *core.RunResult, error) {
	f.t.Error("the signature extractor ran although the request switched it off")
	return agent.ExtractedSignatures{}, nil, nil
}

func TestTheSignatureExtractorIsOnUnlessTheRequestSwitchesItOff(t *testing.T) {
	t.Run("a request that says nothing runs the extractor", func(t *testing.T) {
		req := baseRequest()
		req.CodeContext = json.RawMessage(`{"summary":"a sql injection in search"}`)

		res, err := newWorkflow(t, &scriptedAgents{}, &fakeBlobs{}).Run(
			testctx.GetTestLogger(t), req)

		require.NoError(t, err)
		require.Equal(t, agent.Signature{"trust_boundary": "network"}, res.VulnSignature)
		require.NotNil(t, res.FeatureSignature)
	})

	t.Run("a request that switches it off never calls it", func(t *testing.T) {
		req := baseRequest()
		req.CodeContext = json.RawMessage(`{"summary":"a sql injection in search"}`)
		req.SkipSignatureExtractor = true

		wf := New(Deps{
			Blobs:      &fakeBlobs{},
			Repos:      &fakeRepos{},
			Topology:   fakeTopology{enabled: true},
			Agents:     &scriptedAgents{},
			Signatures: refusingSignatures{t: t},
			RepoBase:   testRepoBase(t),
			Flag:       testFlag,
			TraceID:    "trace123",
		})

		res, err := wf.Run(testctx.GetTestLogger(t), req)

		require.NoError(t, err)
		require.Empty(t, res.VulnSignature)
		require.Nil(t, res.FeatureSignature)
	})
}
