// Package preprocess normalizes agent tool events into the OPA input document.
package preprocess

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/jtonl/custos/internal/config"
	"github.com/jtonl/custos/internal/shell"
)

// Event is the harness-independent representation of a tool hook invocation.
type Event struct {
	HookEventName string         `json:"hook_event_name"`
	ToolName      string         `json:"tool_name"`
	CWD           string         `json:"cwd"`
	SessionID     string         `json:"session_id,omitempty"`
	ToolUseID     string         `json:"tool_use_id,omitempty"`
	ToolInput     map[string]any `json:"tool_input"`
}

// Signals holds runtime context gathered during preprocessing (e.g., current git branch).
type Signals struct {
	CurrentBranch string `json:"current_branch,omitempty"`
	GitRepoRoot   string `json:"git_repo_root,omitempty"`
	HomeDir       string `json:"home_dir,omitempty"`
}

// Input is the complete document passed to OPA as `input`.
type Input struct {
	HookEventName    string          `json:"hook_event_name"`
	ToolName         string          `json:"tool_name"`
	CWD              string          `json:"cwd"`
	ToolInput        map[string]any  `json:"tool_input"`
	ResolvedFilePath string          `json:"resolved_file_path,omitempty"`
	EditPaths        []string        `json:"edit_paths,omitempty"`
	Shell            *shell.Analysis `json:"shell,omitempty"`
	Egress           Egress          `json:"egress"`
	Signals          Signals         `json:"signals"`
	Config           config.Config   `json:"config"`
}

// Build constructs the OPA Input document from a normalized Event and Config.
func Build(ctx context.Context, ev Event, cfg config.Config) Input {
	cwd := ev.CWD
	if cwd == "" {
		cwd, _ = os.Getwd()
	}
	home, _ := os.UserHomeDir()

	in := Input{
		HookEventName: ev.HookEventName,
		ToolName:      ev.ToolName,
		CWD:           cwd,
		ToolInput:     ev.ToolInput,
		Signals: Signals{
			HomeDir: home,
		},
		Config: cfg,
	}
	if in.ToolInput == nil {
		in.ToolInput = map[string]any{}
	}

	// Resolve canonical file path(s) for file-oriented tools (defeats symlink bypasses).
	if raw := extractPrimaryPath(in.ToolInput); raw != "" {
		in.ResolvedFilePath = ResolvePath(cwd, raw)
	}
	if edits, ok := in.ToolInput["edits"].([]any); ok {
		for _, item := range edits {
			if m, ok := item.(map[string]any); ok {
				if fp, ok := m["file_path"].(string); ok && fp != "" {
					in.EditPaths = append(in.EditPaths, ResolvePath(cwd, fp))
				}
			}
		}
	}

	// Analyze Bash commands with the AST parser.
	if ev.ToolName == "Bash" {
		if cmdStr, ok := in.ToolInput["command"].(string); ok {
			analysis := shell.Analyze(cmdStr, cwd)
			in.Shell = &analysis

			// Populate git branch signal when a git commit/merge/push is present.
			if gitDir := findGitMutationDir(analysis); gitDir != "" {
				in.Signals.CurrentBranch = gitCurrentBranch(ctx, gitDir)
				in.Signals.GitRepoRoot = gitRepoRoot(ctx, gitDir)
			}
		}
	}

	in.Egress = buildEgress(ctx, ev, in.ResolvedFilePath, in.Shell, cfg.EgressGuard)

	return in
}

func extractPrimaryPath(m map[string]any) string {
	for _, key := range []string{"file_path", "path", "pattern", "url", "notebook_path"} {
		if v, ok := m[key].(string); ok && v != "" {
			return v
		}
	}
	return ""
}

// ResolvePath expands ~, joins relative paths against cwd, and resolves symlinks on the deepest existing ancestor.
func ResolvePath(cwd, raw string) string {
	p := raw
	if strings.HasPrefix(p, "file://") {
		p = strings.TrimPrefix(p, "file://")
	}
	if p == "~" || strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			if p == "~" {
				p = home
			} else {
				p = filepath.Join(home, p[2:])
			}
		}
	}
	if !filepath.IsAbs(p) && cwd != "" {
		p = filepath.Join(cwd, p)
	}
	p = filepath.Clean(p)
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		return resolved
	}
	var tail []string
	cur := p
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return p
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			slices.Reverse(tail)
			return filepath.Join(append([]string{resolved}, tail...)...)
		}
	}
}

func findGitMutationDir(a shell.Analysis) string {
	for _, cmd := range a.Commands {
		if !cmd.IsGit {
			continue
		}
		switch cmd.GitOp {
		case "commit", "merge", "push", "add":
			if cmd.GitDir != "" {
				return cmd.GitDir
			}
			return cmd.CWD
		}
	}
	return ""
}

func gitCurrentBranch(ctx context.Context, dir string) string {
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, "git", "-C", dir, "rev-parse", "--abbrev-ref", "HEAD").Output()
	if err != nil {
		return ""
	}
	branch := strings.TrimSpace(string(out))
	if branch == "HEAD" {
		return "" // detached HEAD
	}
	return branch
}

func gitRepoRoot(ctx context.Context, dir string) string {
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, "git", "-C", dir, "rev-parse", "--show-toplevel").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}
