package preprocess

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/jtonl/custos/internal/config"
	"github.com/jtonl/custos/internal/shell"
)

// Worker is the delegated-worker context read by worker_guard. It is present in the policy input
// only when worker_guard is enabled and CUSTOS_WORKER_MODE=1.
type Worker struct {
	Mode      string          `json:"mode"`
	Root      string          `json:"root"` // canonical; empty when RootError is set
	RootError string          `json:"root_error,omitempty"`
	Branch    string          `json:"branch"`
	RemoteURL string          `json:"remote_url"`
	Shell     *shell.Analysis `json:"shell,omitempty"`
}

func buildWorker(ctx context.Context, ev Event, cwd string, cfg config.WorkerGuardConfig) *Worker {
	mode := os.Getenv("CUSTOS_WORKER_MODE")
	if !cfg.Enabled || mode != "1" {
		return nil
	}
	w := &Worker{
		Mode:      mode,
		Branch:    strings.TrimPrefix(strings.TrimSpace(os.Getenv("CUSTOS_WORKER_BRANCH")), "refs/heads/"),
		RemoteURL: strings.TrimSpace(os.Getenv("CUSTOS_WORKER_REMOTE_URL")),
	}
	root, err := canonicalRoot(os.Getenv("CUSTOS_WORKER_ROOT"))
	if err != nil {
		w.RootError = err.Error()
	}
	w.Root = root

	if ev.ToolName == "Bash" {
		// Codex passes the command's directory separately from the session's.
		if dir, ok := ev.ToolInput["workdir"].(string); ok && dir != "" {
			cwd = ResolvePath(cwd, dir)
		}
		if cmd, ok := ev.ToolInput["command"].(string); ok {
			analysis := shell.AnalyzeWorker(cmd, cwd)
			w.Shell = &analysis
		} else {
			w.Shell = &shell.Analysis{ParseError: "no command string in tool input", Commands: []shell.Command{}}
		}
	}
	return w
}

func canonicalRoot(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("CUSTOS_WORKER_ROOT is not set")
	}
	if !filepath.IsAbs(raw) {
		return "", fmt.Errorf("CUSTOS_WORKER_ROOT %q is not an absolute path", raw)
	}
	root, err := filepath.EvalSymlinks(raw)
	if err != nil {
		return "", fmt.Errorf("CUSTOS_WORKER_ROOT cannot be resolved: %w", err)
	}
	if info, err := os.Stat(root); err != nil || !info.IsDir() {
		return "", fmt.Errorf("CUSTOS_WORKER_ROOT %q is not a directory", raw)
	}
	return root, nil
}
