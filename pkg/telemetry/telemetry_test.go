package telemetry

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
)

func TestStart(t *testing.T) {
	t.Setenv(endpointEnv, "")
	tracers := otel.GetTracerProvider()
	stop, err := Start(t.Context())
	require.NoError(t, err)
	require.NoError(t, stop(t.Context()))
	require.Same(t, tracers, otel.GetTracerProvider())

	var paths sync.Map
	collector := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { paths.Store(r.URL.Path, true) }))
	defer collector.Close()
	t.Setenv(endpointEnv, collector.URL)
	stop, err = Start(t.Context())
	require.NoError(t, err)

	_, span := otel.Tracer("test").Start(t.Context(), "run")
	span.End()
	calls, err := otel.Meter("test").Int64Counter("calls")
	require.NoError(t, err)
	calls.Add(t.Context(), 1)
	require.NoError(t, stop(t.Context()))

	for _, path := range []string{"/v1/traces", "/v1/metrics"} {
		_, sent := paths.Load(path)
		require.True(t, sent, path)
	}
}
