package registry

import (
	"testing"

	"github.com/stretchr/testify/require"

	"graftyvul/pkg/agent/agenttest"
	"graftyvul/pkg/agent/core"
)

func model(name core.ModelID, provider core.ProviderID) core.ModelInfo {
	return core.ModelInfo{Neutral: name, WireID: "wire", Provider: provider, ContextWindow: 10, MaxOutput: 5, DefaultMaxTokens: 5}
}

func TestResolveNeedsARegisteredProvider(t *testing.T) {
	models := New()
	provider := &agenttest.FakeProvider{}
	require.NoError(t, models.Register(provider))
	require.NoError(t, models.RegisterModel(model("served", provider.Name())))
	require.NoError(t, models.RegisterModel(model("unserved", "absent")))

	resolved, info, err := models.Resolve("served")
	require.NoError(t, err)
	require.Same(t, provider, resolved)
	require.Equal(t, core.ModelID("served"), info.Neutral)
	require.True(t, models.Knows("served"))
	require.Equal(t, []core.ModelInfo{info}, models.Catalog())

	for _, name := range []core.ModelID{"unserved", "unknown"} {
		_, _, err = models.Resolve(name)
		require.ErrorIs(t, err, core.ErrUnknownModel)
		require.ErrorContains(t, err, string(name))
		require.False(t, models.Knows(name))
	}
}

func TestServeUnknownWithReplacesOnlyUnknownModels(t *testing.T) {
	models := New()
	provider := &agenttest.FakeProvider{}
	require.NoError(t, models.Register(provider))
	require.NoError(t, models.RegisterModel(model("first", provider.Name())))
	require.NoError(t, models.RegisterModel(model("second", provider.Name())))

	models.ServeUnknownWith("first")

	for asked, want := range map[core.ModelID]core.ModelID{"first": "first", "second": "second", "unknown": "first"} {
		_, info, err := models.Resolve(asked)
		require.NoError(t, err)
		require.Equal(t, want, info.Neutral)
	}
	require.False(t, models.Knows("unknown"))
}

func TestRegistrationRefusesDuplicatesAndGaps(t *testing.T) {
	models := New()
	require.NoError(t, models.Register(&agenttest.FakeProvider{}))
	require.ErrorContains(t, models.Register(&agenttest.FakeProvider{}), "already registered")

	require.NoError(t, models.RegisterModel(model("one", "absent")))
	require.ErrorContains(t, models.RegisterModel(model("one", "other")), "already registered")
	require.ErrorContains(t, models.RegisterModel(model("", "absent")), "needs a name")

	noWindow := model("two", "absent")
	noWindow.ContextWindow = 0
	require.ErrorContains(t, models.RegisterModel(noWindow), "needs a context window")
}
