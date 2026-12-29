// Package audit writes append-only JSONL audit records without ever logging secret payloads.
package audit

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/jtonl/custos/internal/config"
	"github.com/jtonl/custos/internal/engine"
	"github.com/jtonl/custos/internal/preprocess"
)

// SchemaVersion is the current JSONL audit record schema version.
const SchemaVersion = 1

// Entry is a single metadata-only audit log record.
// Secret-bearing fields (file contents, diffs, PR bodies, raw Bash args) are excluded by design.
type Entry struct {
	Schema     int      `json:"schema"`
	Timestamp  string   `json:"ts"`
	Format     string   `json:"format"`
	Event      string   `json:"event"`
	SessionID  string   `json:"session_id,omitempty"`
	ToolUseID  string   `json:"tool_use_id,omitempty"`
	Tool       string   `json:"tool,omitempty"`
	CWD        string   `json:"cwd,omitempty"`
	Action     string   `json:"action"` // allow, ask, deny, halt, error
	RuleIDs    []string `json:"rule_ids,omitempty"`
	WarnIDs    []string `json:"warn_rule_ids,omitempty"` // advisory findings; they never block
	Commands   []string `json:"commands,omitempty"`
	Target     string   `json:"target,omitempty"`
	FailOpen   bool     `json:"fail_open,omitempty"`
	Error      string   `json:"error,omitempty"`
	DurationMS int64    `json:"duration_ms"`
}

// BuildVerdictEntry constructs a safe metadata-only Entry from an evaluated Input and Verdict.
func BuildVerdictEntry(format string, ev preprocess.Event, in preprocess.Input, v engine.Verdict, dur time.Duration) Entry {
	e := Entry{
		Schema:     SchemaVersion,
		Timestamp:  time.Now().UTC().Format(time.RFC3339Nano),
		Format:     format,
		Event:      ev.HookEventName,
		SessionID:  ev.SessionID,
		ToolUseID:  ev.ToolUseID,
		Tool:       ev.ToolName,
		CWD:        in.CWD,
		Action:     v.Action,
		DurationMS: dur.Milliseconds(),
	}

	if len(v.Decisions) > 0 {
		seen := make(map[string]struct{}, len(v.Decisions))
		for _, d := range v.Decisions {
			if d.RuleID != "" {
				if _, ok := seen[d.RuleID]; !ok {
					seen[d.RuleID] = struct{}{}
					e.RuleIDs = append(e.RuleIDs, d.RuleID)
				}
			}
		}
		slices.Sort(e.RuleIDs)
	}

	for _, w := range v.Warnings {
		if w.RuleID != "" && !slices.Contains(e.WarnIDs, w.RuleID) {
			e.WarnIDs = append(e.WarnIDs, w.RuleID)
		}
	}
	slices.Sort(e.WarnIDs)

	if in.Shell != nil && len(in.Shell.Commands) > 0 {
		seenCmd := make(map[string]struct{}, len(in.Shell.Commands))
		for _, cmd := range in.Shell.Commands {
			if cmd.BaseName != "" {
				if _, ok := seenCmd[cmd.BaseName]; !ok {
					seenCmd[cmd.BaseName] = struct{}{}
					e.Commands = append(e.Commands, cmd.BaseName)
				}
			}
		}
	}

	e.Target = safeTarget(in)
	return e
}

// BuildErrorEntry constructs an Entry for an engine/config/parse error.
func BuildErrorEntry(format, eventName string, failOpen bool, err error, dur time.Duration) Entry {
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	return Entry{
		Schema:     SchemaVersion,
		Timestamp:  time.Now().UTC().Format(time.RFC3339Nano),
		Format:     format,
		Event:      eventName,
		Action:     "error",
		FailOpen:   failOpen,
		Error:      msg,
		DurationMS: dur.Milliseconds(),
	}
}

func safeTarget(in preprocess.Input) string {
	if in.ResolvedFilePath != "" {
		return in.ResolvedFilePath
	}
	if in.Egress.Kind == "gh_body" {
		if in.Egress.TargetRepoOwner != "" {
			return "gh:" + in.Egress.TargetRepoOwner
		}
		return "gh"
	}
	if in.Shell != nil {
		for _, cmd := range in.Shell.Commands {
			if cmd.IsGit && cmd.GitOp != "" {
				return "git:" + cmd.GitOp
			}
		}
	}
	return ""
}

// Write appends entry as a single JSON line if audit logging is enabled and mode matches.
func Write(cfg config.AuditLogConfig, entry Entry) error {
	if !cfg.Enabled || strings.TrimSpace(cfg.Path) == "" {
		return nil
	}
	mode := strings.ToLower(strings.TrimSpace(cfg.Mode))
	if mode == "" {
		mode = "blocks"
	}
	if mode == "blocks" && entry.Action == "allow" && !entry.FailOpen && len(entry.WarnIDs) == 0 {
		return nil
	}

	path := expandPath(cfg.Path)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create audit log dir: %w", err)
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open audit log: %w", err)
	}
	defer f.Close()

	line, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("marshal audit entry: %w", err)
	}
	line = append(line, '\n')
	if _, err := f.Write(line); err != nil {
		return fmt.Errorf("write audit entry: %w", err)
	}
	return nil
}

func expandPath(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			if p == "~" {
				return home
			}
			return filepath.Join(home, p[2:])
		}
	}
	return p
}
