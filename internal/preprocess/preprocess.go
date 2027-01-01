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
	HookEventName  string         `json:"hook_event_name"`
	ToolName       string         `json:"tool_name"`
	CWD            string         `json:"cwd"`
	SessionID      string         `json:"session_id,omitempty"`
	ToolUseID      string         `json:"tool_use_id,omitempty"`
	TranscriptPath string         `json:"transcript_path,omitempty"`
	ToolInput      map[string]any `json:"tool_input"`
	Harness        string         `json:"-"` // set by the adapter, never read from the payload
}

// Signals holds runtime context gathered during preprocessing (e.g., current git branch, transcript metrics).
type Signals struct {
	CurrentBranch           string `json:"current_branch,omitempty"`
	BranchError             string `json:"branch_error,omitempty"` // why the branch is unknown
	GitRepoRoot             string `json:"git_repo_root,omitempty"`
	HomeDir                 string `json:"home_dir,omitempty"`
	ContextTokens           int    `json:"context_tokens,omitempty"`
	ModelContextWindow      int    `json:"model_context_window,omitempty"`
	RateLimit5hPct          int    `json:"rate_limit_5h_pct,omitempty"`
	TurnToolCalls           int    `json:"turn_tool_calls,omitempty"`
	TurnInputTokens         int    `json:"turn_input_tokens,omitempty"`
	EffectiveTurnBudget     int    `json:"effective_turn_budget,omitempty"`
	EstimatedCallsRemaining int    `json:"estimated_calls_remaining,omitempty"`
	PollStreak              int    `json:"poll_streak,omitempty"`
	IsPollingCall           bool   `json:"is_polling_call,omitempty"`
}

// Input is the complete document passed to OPA as `input`.
type Input struct {
	HookEventName    string          `json:"hook_event_name"`
	ToolName         string          `json:"tool_name"`
	CWD              string          `json:"cwd"`
	SessionID        string          `json:"session_id"`
	Harness          string          `json:"harness"`
	ToolInput        map[string]any  `json:"tool_input"`
	ResolvedFilePath string          `json:"resolved_file_path,omitempty"`
	EditPaths        []string        `json:"edit_paths,omitempty"`
	Shell            *shell.Analysis `json:"shell,omitempty"`
	Egress           Egress          `json:"egress"`
	Credential       Credential      `json:"credential"`
	Attribution      []Attribution   `json:"attribution,omitempty"`
	Signals          Signals         `json:"signals"`
	Holds            Holds           `json:"holds"`
	Worker           *Worker         `json:"worker,omitempty"`
	Config           config.Config   `json:"config"`
}

// Build constructs the OPA Input document from a normalized Event and Config.
func Build(ctx context.Context, ev Event, cfg config.Config) Input {
	cwd := ev.CWD
	if cwd == "" {
		cwd, _ = os.Getwd()
	}
	// Canonical, like the command paths that policies compare with it.
	home, _ := os.UserHomeDir()
	if home != "" {
		home = ResolvePath("", home)
	}

	in := Input{
		HookEventName: ev.HookEventName,
		ToolName:      ev.ToolName,
		CWD:           cwd,
		SessionID:     ev.SessionID,
		Harness:       ev.Harness,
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

			// Populate the git branch when a git commit/merge/push is present.
			resolveGitBranches(ctx, in.Shell, &in.Signals)
		}
	}

	in.Credential = buildCredential(ctx, ev, cwd, in.Shell, cfg.CredentialGuard)
	in.Attribution = buildAttribution(ev, cwd, cfg.GitGuard)

	if ev.HookEventName == "PreToolUse" {
		in.Holds = buildHolds(ev, cwd, cfg.Holds, time.Now())
	}
	in.Worker = buildWorker(ctx, ev, cwd, cfg.WorkerGuard)

	in.Egress = buildEgress(ctx, ev, in.ResolvedFilePath, in.Shell, cfg.EgressGuard)

	// Populate context/quota/polling signals from transcript_path when available.
	tm := readTranscriptMetrics(ev.TranscriptPath)
	in.Signals.ContextTokens = tm.ContextTokens
	in.Signals.ModelContextWindow = tm.ModelContextWindow
	in.Signals.RateLimit5hPct = tm.RateLimit5hPct
	in.Signals.TurnToolCalls = tm.TurnToolCalls
	in.Signals.TurnInputTokens = tm.TurnInputTokens
	in.Signals.EffectiveTurnBudget = computeEffectiveTurnBudget(cfg.ContextGuard, tm.RateLimit5hPct)
	in.Signals.EstimatedCallsRemaining = computeEstimatedCallsRemaining(cfg.ContextGuard, tm.ContextTokens, tm.RateLimit5hPct)
	in.Signals.IsPollingCall = isCurrentCallPolling(ev, in.Shell)
	if in.Signals.IsPollingCall {
		in.Signals.PollStreak = tm.PriorPollStreak + 1
	} else {
		in.Signals.PollStreak = 0
	}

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

// findGitMutation returns the first git command that adds, commits, merges or pushes in the
// repository around the directory it runs in, or nil.
func findGitMutation(a shell.Analysis) *shell.Command {
	for i, cmd := range a.Commands {
		if !cmd.IsGit || cmd.GitRepo != nil {
			continue
		}
		switch cmd.GitOp {
		case "commit", "merge", "push", "add":
			return &a.Commands[i]
		}
	}
	return nil
}

// gitCurrentBranch returns the current branch for worker_guard, which refuses a push without one, so
// it does not tell a detached HEAD from a failed lookup.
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
