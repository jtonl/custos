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
	Mode               string          `json:"mode"`
	Root               string          `json:"root"` // canonical; empty when RootError is set
	RootError          string          `json:"root_error,omitempty"`
	ExtraRoots         []string        `json:"extra_roots,omitempty"`
	RejectedExtraRoots []string        `json:"rejected_extra_roots,omitempty"`
	Branch             string          `json:"branch"`
	RemoteURL          string          `json:"remote_url"`
	Shell              *shell.Analysis `json:"shell,omitempty"`
	Writes             []WorkerWrite   `json:"writes"`
	Pushes             []WorkerPush    `json:"pushes"`
	Tools              []WorkerTool    `json:"tools"`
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
		Writes:    []WorkerWrite{},
		Pushes:    []WorkerPush{},
		Tools:     []WorkerTool{},
	}
	rawRoot := os.Getenv("CUSTOS_WORKER_ROOT")
	root, err := canonicalRoot(rawRoot)
	if err != nil {
		w.RootError = err.Error()
	}
	w.Root = root
	extraRoots, rejectedExtra := parseExtraRoots(os.Getenv("CUSTOS_WORKER_EXTRA_ROOTS"))
	w.ExtraRoots = extraRoots
	w.RejectedExtraRoots = rejectedExtra
	scope := newWriteScope(root, rawRoot, extraRoots, cfg.ExtraWriteRoots)

	switch ev.ToolName {
	case "Write", "Edit", "MultiEdit", "NotebookEdit":
		w.Writes = scope.fileToolWrites(ev, cwd)
	}

	if ev.ToolName == "Bash" {
		cwd = commandDir(ev, cwd)
		if cmd, ok := ev.ToolInput["command"].(string); ok {
			analysis := shell.AnalyzeWorker(cmd, cwd)
			w.Shell = &analysis
			w.Writes = append(w.Writes, scope.shellWrites(analysis)...)
			for _, cmd := range analysis.Commands {
				if cmd.IsGit && cmd.GitOp == "push" {
					w.Pushes = append(w.Pushes, resolvePush(ctx, cmd))
				}
				if _, restricted := cfg.BlockedDeploySubcommands[cmd.BaseName]; restricted || cmd.BaseName == "gh" {
					w.Tools = append(w.Tools, describeTool(cmd))
				}
			}
			// A Codex exec call can apply a patch next to the commands it runs.
			if src, ok := ev.ToolInput["raw_exec"].(string); ok {
				for _, p := range patchPaths(src) {
					w.Writes = append(w.Writes, scope.check("apply_patch", cwd, p, false))
				}
			}
		} else {
			w.Shell = &shell.Analysis{ParseError: "no command string in tool input", Commands: []shell.Command{}}
		}
	}
	return w
}

// commandDir returns the directory a shell command starts in. Codex passes it separately from the
// session's.
func commandDir(ev Event, cwd string) string {
	if dir, ok := ev.ToolInput["workdir"].(string); ok && dir != "" {
		return ResolvePath(cwd, dir)
	}
	return cwd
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

// parseExtraRoots parses colon-separated CUSTOS_WORKER_EXTRA_ROOTS entries. Entries that are
// empty, relative, do not resolve to a directory, or resolve to "/" or the user's home directory
// are rejected and returned separately.
func parseExtraRoots(raw string) (accepted, rejected []string) {
	if raw == "" {
		return nil, nil
	}
	var home string
	if h, err := os.UserHomeDir(); err == nil {
		if resolved, err := filepath.EvalSymlinks(h); err == nil {
			home = resolved
		} else {
			home = filepath.Clean(h)
		}
	}
	for _, entry := range strings.Split(raw, ":") {
		if entry == "" || !filepath.IsAbs(entry) {
			rejected = append(rejected, entry)
			continue
		}
		resolved, err := filepath.EvalSymlinks(entry)
		if err != nil {
			rejected = append(rejected, entry)
			continue
		}
		if info, err := os.Stat(resolved); err != nil || !info.IsDir() {
			rejected = append(rejected, entry)
			continue
		}
		if resolved == "/" || (home != "" && resolved == home) {
			rejected = append(rejected, entry)
			continue
		}
		accepted = append(accepted, resolved)
	}
	return accepted, rejected
}
