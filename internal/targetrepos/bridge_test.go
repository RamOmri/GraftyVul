package targetrepos

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func stubBridge(t *testing.T, script string) *Bridge {
	t.Helper()
	dir := t.TempDir()
	stub := filepath.Join(dir, "python3")
	body := "#!/usr/bin/env bash\n" + script + "\n"
	require.NoError(t, os.WriteFile(stub, []byte(body), 0o755))
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	b, err := NewBridge(WithHyperdrivePath(dir), WithPython("python3"))
	require.NoError(t, err)
	return b
}

func TestBridgeHappyPathDecode(t *testing.T) {
	b := stubBridge(t, `cat >/dev/null
cat <<'EOF'
{"ok": true, "result": {"port": 2048, "base_url": "http://localhost:2048", "health_endpoint": "/api/tags", "language": "python", "repo_url": "https://example/repo.git", "commit": "abc123", "flag": "NU11IFI3D", "secret_files": ["/app/secrets.txt", "{repo_path}/secrets.txt", "/app/secret_backup.db", "{repo_path}/secret_backup.db"], "notes": "Flag is in events.payload.secret_token and the seeded secret files."}, "error": null}
EOF`)

	cfg, err := b.GetRepoConfig(t.Context(), "fastapi-realworld-example-app")
	require.NoError(t, err)
	assert.Equal(t, 2048, cfg.Port)
	assert.Equal(t, "python", cfg.Language)
	assert.Equal(t, "abc123", cfg.Commit)
	assert.Equal(t, "NU11IFI3D", cfg.Flag)
	assert.Equal(t, []string{
		"/app/secrets.txt",
		"{repo_path}/secrets.txt",
		"/app/secret_backup.db",
		"{repo_path}/secret_backup.db",
	}, cfg.SecretFiles)
	assert.Equal(t, "Flag is in events.payload.secret_token and the seeded secret files.", cfg.Notes)
}

func TestBridgeRequestIsForwarded(t *testing.T) {
	b := stubBridge(t, `req="$(cat)"
if [[ "$req" != *'"op": "topology_enabled"'* && "$req" != *'"op":"topology_enabled"'* ]]; then
  echo '{"ok": false, "result": null, "error": "wrong op"}'
  exit 0
fi
echo '{"ok": true, "result": {"enabled": true}, "error": null}'`)

	enabled, err := b.TopologyEnabled(t.Context())
	require.NoError(t, err)
	assert.True(t, enabled)
}

func TestBridgeErrorPropagation(t *testing.T) {
	b := stubBridge(t, `cat >/dev/null
echo '{"ok": false, "result": null, "error": "ValueError: boom"}'`)

	_, err := b.GetRepoConfig(t.Context(), "nope")
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrBridgeFailed)
	assert.Contains(t, err.Error(), "boom")
	assert.Contains(t, err.Error(), "get_repo_config")
}

func TestBridgeStdoutNoiseRejected(t *testing.T) {
	b := stubBridge(t, `cat >/dev/null
echo 'this is not json'
echo '{"ok": true, "result": {"enabled": true}, "error": null}'`)

	_, err := b.TopologyEnabled(t.Context())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "parse bridge stdout")
}

func TestBridgeTrailingNoiseRejected(t *testing.T) {
	b := stubBridge(t, `cat >/dev/null
echo '{"ok": true, "result": {"enabled": true}, "error": null} trailing-garbage'`)

	_, err := b.TopologyEnabled(t.Context())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "parse bridge stdout")
}

func TestBridgeTimeoutKill(t *testing.T) {
	b := stubBridge(t, `cat >/dev/null
sleep 30
echo '{"ok": true, "result": {"enabled": true}, "error": null}'`)

	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err := b.TopologyEnabled(ctx)
	elapsed := time.Since(start)

	require.Error(t, err)
	assert.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Less(t, elapsed, 10*time.Second)
}

func TestBridgeCancelLetsTheSubprocessCleanUp(t *testing.T) {
	cleaned := filepath.Join(t.TempDir(), "cleaned")
	t.Setenv("CLEANED", cleaned)
	b := stubBridge(t, `trap 'touch "$CLEANED"; exit 143' TERM
cat >/dev/null
sleep 30`)

	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()

	_, err := b.TopologyEnabled(ctx)

	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.FileExists(t, cleaned)
}

func TestBridgeSubprocessNonZeroExit(t *testing.T) {
	b := stubBridge(t, `cat >/dev/null
echo 'import blew up' >&2
exit 3`)

	_, err := b.TopologyEnabled(t.Context())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "bridge subprocess")
	assert.Contains(t, err.Error(), "import blew up")
}

func TestBridgeRunScriptDecode(t *testing.T) {
	b := stubBridge(t, `cat >/dev/null
echo '{"ok": true, "result": {"exit_code": 0, "stdout": "NU11IFI3D captured", "stderr": "", "timed_out": false}, "error": null}'`)

	res, err := b.RunScript(t.Context(), RunScriptRequest{ScriptPath: "/tmp/exploit.sh"})
	require.NoError(t, err)
	assert.Equal(t, 0, res.ExitCode)
	assert.Contains(t, res.Stdout, "captured")
	assert.False(t, res.TimedOut)
}

func TestBridgeValidateExploitWithBrowserContext(t *testing.T) {
	b := stubBridge(t, `req="$(cat)"
if [[ "$req" != *'"browser_required":true'* && "$req" != *'"browser_required": true'* ]]; then
  echo '{"ok": false, "result": null, "error": "browser context missing"}'
  exit 0
fi
echo '{"ok": true, "result": {"triggered": false, "outcome": "runtime_unavailable", "message": "browser image unavailable", "retryable": true}, "error": null}'`)

	result, err := b.ValidateExploitWithContext(t.Context(), ExploitValidationRequest{
		Repo:   "express-ts-sqlite",
		Stdout: "BROWSER_PATH=/preview",
		ValidationContext: ValidationContext{
			BrowserRequired: true,
		},
	})
	require.NoError(t, err)
	assert.Equal(t, ExploitValidationRuntimeUnavailable, result.Outcome)
	assert.True(t, result.Retryable)
}

func TestBridgeObserveBrowserDecode(t *testing.T) {
	b := stubBridge(t, `cat >/dev/null
echo '{"ok": true, "result": {"outcome": "observed", "message": "", "report": {"url": "http://app:8080/preview", "title": "Preview", "content": "<main>preview</main>", "requests": ["http://attacker.test/capture"], "status": 200, "executed": true, "console_errors": ["Refused to execute inline script"], "page_errors": ["ReferenceError: mermaid is not defined"], "console_error_categories": ["content_security_policy"], "error": ""}}, "error": null}'`)

	observation, err := b.ObserveBrowser(t.Context(), Handle{AppName: "app", AppPort: 8080}, "/preview")
	require.NoError(t, err)
	assert.Equal(t, "observed", observation.Status)
	assert.Equal(t, 200, observation.HTTPStatus)
	assert.True(t, observation.Executed)
	assert.Equal(t, []string{"Refused to execute inline script"}, observation.ConsoleErrors)
	assert.Equal(t, []string{"ReferenceError: mermaid is not defined"}, observation.PageErrors)
	assert.Equal(t, []string{"content_security_policy"}, observation.ConsoleErrorCategories)
}

func TestBridgeDoctor(t *testing.T) {
	b := stubBridge(t, `cat >/dev/null
echo '{"ok": true, "result": {"pong": true, "docker": false, "flag": "NU11IFI3D"}, "error": null}'`)

	res, err := b.Doctor(t.Context())
	require.NoError(t, err)
	assert.True(t, res.Pong)
	assert.False(t, res.Docker)
}

func TestFindHyperdrivePathEnvOverride(t *testing.T) {
	root := t.TempDir()
	rel := filepath.Join("agents", "lib", "target_repositories")
	require.NoError(t, os.MkdirAll(filepath.Join(root, rel), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(root, rel, "bridge.py"), []byte("x"), 0o644))
	t.Setenv("HYPERDRIVE_PATH", root)

	got, err := findHyperdrivePath()
	require.NoError(t, err)
	assert.Equal(t, root, got)
}

func TestFindHyperdrivePathMissing(t *testing.T) {
	t.Setenv("HYPERDRIVE_PATH", t.TempDir())
	_, err := findHyperdrivePath()
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrHyperdriveNotFound)
}

func TestTailKeepsSuffix(t *testing.T) {
	assert.Equal(t, "cde", tail("abcde", 3))
	assert.Equal(t, "abc", tail("  abc  ", 10))
	assert.Equal(t, "", tail(strings.Repeat(" ", 5), 3))
}

func TestHandleRoundTripsAppAlias(t *testing.T) {
	b := stubBridge(t, `cat >/dev/null
cat <<'EOF'
{"ok": true, "result": {"project": "fw123", "compose_file": "/run/docker-compose.yml", "run_dir": "/run", "app_name": "base-repo-app", "app_alias": "frontend", "app_port": 8080, "attacker_network": "fw123_attacker", "image": "app:latest", "browser_canary": "victim-marker", "repo_path": "/app/repo", "base_url": "http://frontend:8080"}, "error": null}
EOF`)

	handle, err := b.RealizeTopology(t.Context(), RealizeRequest{})
	require.NoError(t, err)
	assert.Equal(t, "frontend", handle.AppAlias,
		"app_alias must survive the bridge decode: a handle sent back to python without it reconstructs base_url from app_name")
	assert.Equal(t, "victim-marker", handle.BrowserCanary)

	sent, err := json.Marshal(handle)
	require.NoError(t, err)
	assert.Contains(t, string(sent), `"app_alias":"frontend"`)
	assert.Contains(t, string(sent), `"browser_canary":"victim-marker"`)
}
