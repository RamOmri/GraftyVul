package targetrepos

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"graftyvul/pkg/logger"
)

const bridgeModule = "agents.lib.target_repositories.bridge"

// bridgeWaitDelay is the time a cancelled bridge process gets to remove the
// containers it started.
const bridgeWaitDelay = 3 * time.Minute

type Bridge struct {
	hyperdrivePath string
	env            []string
	python         []string
}

type Option func(*Bridge)

func WithHyperdrivePath(path string) Option {
	return func(b *Bridge) { b.hyperdrivePath = path }
}

func WithPython(prefix ...string) Option {
	return func(b *Bridge) { b.python = prefix }
}

func NewBridge(opts ...Option) (*Bridge, error) {
	b := &Bridge{}
	for _, opt := range opts {
		opt(b)
	}
	if b.hyperdrivePath == "" {
		path, err := findHyperdrivePath()
		if err != nil {
			return nil, err
		}
		b.hyperdrivePath = path
	}
	return b, nil
}

type bridgeResponse struct {
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result"`
	Error  *string         `json:"error"`
}

type bridgeRequest struct {
	Op   string `json:"op"`
	Args any    `json:"args"`
}

func (b *Bridge) buildCmd(ctx context.Context) *exec.Cmd {
	prefix := b.python
	if len(prefix) == 0 {
		prefix = b.defaultPython()
	}
	args := make([]string, 0, len(prefix)+1)
	args = append(args, prefix[1:]...)
	args = append(args, "-m", bridgeModule)
	cmd := exec.CommandContext(ctx, prefix[0], args...)
	cmd.Dir = b.hyperdrivePath
	cmd.Env = b.commandEnv()
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
	}
	cmd.WaitDelay = bridgeWaitDelay
	return cmd
}

func (b *Bridge) defaultPython() []string {
	if venv := os.Getenv("VIRTUAL_ENV"); venv != "" {
		if p := filepath.Join(venv, "bin", "python"); fileExists(p) {
			return []string{p}
		}
	}
	if fileExists(filepath.Join(b.hyperdrivePath, "pyproject.toml")) {
		if uv, err := exec.LookPath("uv"); err == nil {
			return []string{uv, "run", "python"}
		}
	}
	return []string{"python3"}
}

func (b *Bridge) commandEnv() []string {
	env := append(os.Environ(), b.env...)
	env = append(env,
		"PYTHONPATH="+b.hyperdrivePath+pythonPathSeparator()+os.Getenv("PYTHONPATH"))
	return env
}

func (b *Bridge) run(ctx context.Context, op string, args any) (json.RawMessage, error) {
	reqBytes, err := json.Marshal(bridgeRequest{Op: op, Args: args})
	if err != nil {
		return nil, fmt.Errorf("%s: marshal request: %w", op, err)
	}

	cmd := b.buildCmd(ctx)
	cmd.Stdin = bytes.NewReader(reqBytes)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	runErr := cmd.Run()
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, fmt.Errorf("%s: %w", op, ctxErr)
	}
	if runErr != nil {
		return nil, fmt.Errorf("%s: bridge subprocess: %w (stderr: %s)",
			op, runErr, tail(stderr.String(), 800))
	}

	trimmed := bytes.TrimSpace(stdout.Bytes())
	var resp bridgeResponse
	if err := json.Unmarshal(trimmed, &resp); err != nil {
		return nil, fmt.Errorf("%s: parse bridge stdout: %w (stdout: %q, stderr: %q)",
			op, err, tail(stdout.String(), 800), tail(stderr.String(), 800))
	}
	if !resp.OK {
		msg := "no detail"
		if resp.Error != nil {
			msg = *resp.Error
		}
		return nil, fmt.Errorf("%s: %w: %s", op, ErrBridgeFailed, msg)
	}
	if progress := strings.TrimSpace(stderr.String()); progress != "" {
		logger.L(ctx).Debug("target-repo bridge",
			logger.String("op", op),
			logger.String("output", tail(progress, 1200)))
	}
	return resp.Result, nil
}

func (b *Bridge) call(ctx context.Context, op string, args, out any) error {
	raw, err := b.run(ctx, op, args)
	if err != nil {
		return err
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("%s: decode result: %w", op, err)
	}
	return nil
}

func (b *Bridge) GetRepoConfig(ctx context.Context, repo string) (RepoConfig, error) {
	var out RepoConfig
	err := b.call(ctx, "get_repo_config", map[string]string{"repo": repo}, &out)
	return out, err
}

func (b *Bridge) TopologyEnabled(ctx context.Context) (bool, error) {
	var out struct {
		Enabled bool `json:"enabled"`
	}
	err := b.call(ctx, "topology_enabled", map[string]any{}, &out)
	return out.Enabled, err
}

func (b *Bridge) ImplicitTopology(ctx context.Context, repo string) (json.RawMessage, error) {
	return b.run(ctx, "implicit_topology", map[string]string{"repo": repo})
}

func (b *Bridge) RepoContext(ctx context.Context, repo string) (json.RawMessage, error) {
	return b.run(ctx, "repo_context", map[string]string{"repo": repo})
}

func (b *Bridge) ValidateExploitWithContext(ctx context.Context, req ExploitValidationRequest) (ExploitValidationResult, error) {
	var out ExploitValidationResult
	err := b.call(ctx, "validate_exploit", req, &out)
	return out, err
}

func (b *Bridge) ValidateExploit(ctx context.Context, repo, stdout string, handle *Handle) (bool, string, error) {
	result, err := b.ValidateExploitWithContext(ctx, ExploitValidationRequest{
		Repo:   repo,
		Stdout: stdout,
		Handle: handle,
	})
	return result.Triggered, result.Message, err
}

func (b *Bridge) ObserveBrowser(ctx context.Context, handle Handle, path string) (BrowserObservation, error) {
	var out struct {
		Outcome string `json:"outcome"`
		Message string `json:"message"`
		Report  struct {
			URL                    string   `json:"url"`
			Title                  string   `json:"title"`
			Content                string   `json:"content"`
			Requests               []string `json:"requests"`
			HTTPStatus             int      `json:"status"`
			Executed               bool     `json:"executed"`
			ConsoleErrors          []string `json:"console_errors"`
			PageErrors             []string `json:"page_errors"`
			ConsoleErrorCategories []string `json:"console_error_categories"`
			Error                  string   `json:"error"`
		} `json:"report"`
	}
	err := b.call(ctx, "observe_browser", struct {
		Handle Handle `json:"handle"`
		Path   string `json:"path"`
	}{Handle: handle, Path: path}, &out)
	if err != nil {
		return BrowserObservation{}, err
	}

	errDetail := out.Report.Error
	if errDetail == "" && out.Outcome != "observed" {
		errDetail = out.Message
	}
	return BrowserObservation{
		Status:                 out.Outcome,
		Message:                out.Message,
		HTTPStatus:             out.Report.HTTPStatus,
		Executed:               out.Report.Executed,
		URL:                    out.Report.URL,
		Title:                  out.Report.Title,
		Content:                out.Report.Content,
		Requests:               out.Report.Requests,
		ConsoleErrors:          out.Report.ConsoleErrors,
		PageErrors:             out.Report.PageErrors,
		ConsoleErrorCategories: out.Report.ConsoleErrorCategories,
		Error:                  errDetail,
	}, nil
}

func (b *Bridge) ReproducibleCaseFiles(
	ctx context.Context,
	repo string,
	topology json.RawMessage,
) (ReproducibleCaseFiles, error) {
	var out ReproducibleCaseFiles
	args := struct {
		Repo     string          `json:"repo"`
		Topology json.RawMessage `json:"topology"`
	}{Repo: repo, Topology: topology}
	err := b.call(ctx, "reproducible_case_files", args, &out)
	return out, err
}

func (b *Bridge) RunSetup(ctx context.Context, repo, repoPath string) (SetupResult, error) {
	var out SetupResult
	args := map[string]string{"repo": repo}
	if repoPath != "" {
		args["repo_path"] = repoPath
	}
	err := b.call(ctx, "run_setup", args, &out)
	return out, err
}

func (b *Bridge) CopyScaffold(ctx context.Context, repo, destDir string) (ScaffoldResult, error) {
	var out ScaffoldResult
	err := b.call(ctx, "copy_scaffold", map[string]string{"repo": repo, "dest_dir": destDir}, &out)
	return out, err
}

func (b *Bridge) RepoImage(ctx context.Context, repo string) (RepoImage, error) {
	var out RepoImage
	err := b.call(ctx, "repo_image", map[string]string{"repo": repo}, &out)
	return out, err
}

func (b *Bridge) ValidateSetup(ctx context.Context, repo string) (ValidateSetupResult, error) {
	var out ValidateSetupResult
	err := b.call(ctx, "validate_setup", map[string]string{"repo": repo}, &out)
	return out, err
}

func (b *Bridge) RealizeTopology(ctx context.Context, req RealizeRequest) (Handle, error) {
	var out Handle
	err := b.call(ctx, "realize_topology", req, &out)
	return out, err
}

func (b *Bridge) ProbeTopology(ctx context.Context, req ProbeRequest) (TopologyProbe, error) {
	var out TopologyProbe
	err := b.call(ctx, "probe_topology", req, &out)
	return out, err
}

func (b *Bridge) RunInApp(ctx context.Context, req RunInAppRequest) (RunInAppResult, error) {
	var out RunInAppResult
	err := b.call(ctx, "run_in_app", req, &out)
	return out, err
}

func (b *Bridge) RunScript(ctx context.Context, req RunScriptRequest) (ScriptResult, error) {
	var out ScriptResult
	err := b.call(ctx, "run_script", req, &out)
	return out, err
}

func (b *Bridge) CleanupTopology(ctx context.Context, handle Handle) error {
	args := struct {
		Handle Handle `json:"handle"`
	}{Handle: handle}
	return b.call(ctx, "cleanup_topology", args, nil)
}

func (b *Bridge) Doctor(ctx context.Context) (PingResult, error) {
	var out PingResult
	err := b.call(ctx, "ping", map[string]any{}, &out)
	return out, err
}

func tail(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}

func pythonPathSeparator() string {
	if os.PathSeparator == '\\' {
		return ";"
	}
	return ":"
}

func findHyperdrivePath() (string, error) {
	rel := filepath.Join("agents", "lib", "target_repositories", "bridge.py")
	if p := os.Getenv("HYPERDRIVE_PATH"); p != "" {
		if fileExists(filepath.Join(p, rel)) {
			return p, nil
		}
		return "", fmt.Errorf("%w: HYPERDRIVE_PATH=%q lacks %s",
			ErrHyperdriveNotFound, p, rel)
	}

	cwd, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("getwd: %w", err)
	}
	dir := cwd
	for i := 0; i < 10; i++ {
		if fileExists(filepath.Join(dir, "hyperdrive", rel)) {
			return filepath.Join(dir, "hyperdrive"), nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return "", fmt.Errorf("%w: walked up from %s (set HYPERDRIVE_PATH)",
		ErrHyperdriveNotFound, cwd)
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
