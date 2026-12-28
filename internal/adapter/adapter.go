// Package adapter translates agent-specific hook payloads to and from custos's canonical types.
package adapter

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/jtonl/custos/internal/engine"
	"github.com/jtonl/custos/internal/preprocess"
)

// Format identifies the calling agent harness.
type Format string

const (
	FormatClaude      Format = "claude"
	FormatAntigravity Format = "antigravity"
	FormatGeneric     Format = "generic"
)

// ParseFormat validates a format string.
func ParseFormat(s string) (Format, error) {
	switch Format(strings.ToLower(strings.TrimSpace(s))) {
	case "", FormatClaude:
		return FormatClaude, nil
	case FormatAntigravity:
		return FormatAntigravity, nil
	case FormatGeneric:
		return FormatGeneric, nil
	default:
		return "", fmt.Errorf("unsupported format %q (want claude, antigravity, or generic)", s)
	}
}

// ParseEvent decodes a raw stdin JSON payload into a normalized preprocess.Event.
func ParseEvent(format Format, raw []byte) (preprocess.Event, error) {
	switch format {
	case FormatClaude, FormatGeneric:
		var ev preprocess.Event
		if err := json.Unmarshal(raw, &ev); err != nil {
			return preprocess.Event{}, fmt.Errorf("parse %s event: %w", format, err)
		}
		if ev.HookEventName == "" {
			ev.HookEventName = "PreToolUse"
		}
		if ev.ToolInput == nil {
			ev.ToolInput = map[string]any{}
		}
		return ev, nil

	case FormatAntigravity:
		var payload struct {
			HookEventName  string   `json:"hookEventName"`
			CWD            string   `json:"cwd"`
			WorkspacePaths []string `json:"workspacePaths"`
			ToolCall       struct {
				Name string         `json:"name"`
				Args map[string]any `json:"args"`
			} `json:"toolCall"`
		}
		if err := json.Unmarshal(raw, &payload); err != nil {
			return preprocess.Event{}, fmt.Errorf("parse antigravity event: %w", err)
		}
		evName := payload.HookEventName
		if evName == "" {
			evName = "PreToolUse"
		}
		cwd := payload.CWD
		if cwd == "" && len(payload.WorkspacePaths) > 0 {
			cwd = payload.WorkspacePaths[0]
		}
		toolName, toolInput := mapAntigravityTool(payload.ToolCall.Name, payload.ToolCall.Args)
		return preprocess.Event{
			HookEventName: evName,
			ToolName:      toolName,
			CWD:           cwd,
			ToolInput:     toolInput,
		}, nil

	default:
		return preprocess.Event{}, fmt.Errorf("unsupported format %q", format)
	}
}

func mapAntigravityTool(name string, args map[string]any) (string, map[string]any) {
	out := map[string]any{}
	if args == nil {
		args = map[string]any{}
	}
	switch name {
	case "run_command":
		if cmd, ok := args["CommandLine"].(string); ok {
			out["command"] = cmd
		}
		return "Bash", out
	case "read_file", "view_file":
		if p, ok := firstString(args, "Path", "AbsolutePath", "file_path"); ok {
			out["file_path"] = p
		}
		return "Read", out
	case "write_file", "write_to_file":
		if p, ok := firstString(args, "Path", "TargetFile", "file_path"); ok {
			out["file_path"] = p
		}
		if c, ok := firstString(args, "Content", "CodeContent", "content"); ok {
			out["content"] = c
		}
		return "Write", out
	case "edit_file", "replace_file_content":
		if p, ok := firstString(args, "Path", "TargetFile", "file_path"); ok {
			out["file_path"] = p
		}
		if s, ok := firstString(args, "Target", "TargetContent", "old_string"); ok {
			out["old_string"] = s
		}
		if r, ok := firstString(args, "Replacement", "ReplacementContent", "new_string"); ok {
			out["new_string"] = r
		}
		return "Edit", out
	case "multi_replace_file_content":
		target, _ := firstString(args, "TargetFile", "Path", "file_path")
		if target != "" {
			out["file_path"] = target
		}
		if chunks, ok := args["ReplacementChunks"].([]any); ok {
			edits := make([]any, 0, len(chunks))
			for _, ch := range chunks {
				if m, ok := ch.(map[string]any); ok {
					e := map[string]any{"file_path": target}
					if s, ok := m["TargetContent"].(string); ok {
						e["old_string"] = s
					}
					if r, ok := m["ReplacementContent"].(string); ok {
						e["new_string"] = r
					}
					edits = append(edits, e)
				}
			}
			out["edits"] = edits
		}
		return "MultiEdit", out
	default:
		return name, args
	}
}

func firstString(m map[string]any, keys ...string) (string, bool) {
	for _, k := range keys {
		if v, ok := m[k].(string); ok && v != "" {
			return v, true
		}
	}
	return "", false
}

// RenderVerdict formats a Verdict for the target harness.
// Returns stdout bytes and the process exit code.
func RenderVerdict(format Format, eventName string, v engine.Verdict) ([]byte, int, error) {
	switch format {
	case FormatGeneric:
		b, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return nil, 2, err
		}
		b = append(b, '\n')
		if v.Action == "deny" || v.Action == "halt" {
			return b, 2, nil
		}
		return b, 0, nil

	case FormatClaude:
		if v.Action == "allow" {
			return nil, 0, nil
		}
		perm := "deny"
		if v.Action == "ask" {
			perm = "ask"
		}
		resp := map[string]any{
			"hookSpecificOutput": map[string]any{
				"hookEventName":            eventName,
				"permissionDecision":       perm,
				"permissionDecisionReason": formatReasons(v.Decisions),
			},
		}
		b, err := json.Marshal(resp)
		if err != nil {
			return nil, 2, err
		}
		return append(b, '\n'), 0, nil

	case FormatAntigravity:
		if eventName != "PreToolUse" || v.Action == "allow" {
			return []byte("{}\n"), 0, nil
		}
		perm := "deny"
		if v.Action == "ask" {
			perm = "ask"
		}
		resp := map[string]any{
			"permissionDecision":       perm,
			"permissionDecisionReason": formatReasons(v.Decisions),
		}
		b, err := json.Marshal(resp)
		if err != nil {
			return nil, 2, err
		}
		return append(b, '\n'), 0, nil

	default:
		return nil, 2, fmt.Errorf("unsupported format %q", format)
	}
}

func formatReasons(ds []engine.Decision) string {
	if len(ds) == 0 {
		return "Blocked by custos policy"
	}
	parts := make([]string, 0, len(ds))
	for _, d := range ds {
		if d.RuleID != "" {
			parts = append(parts, fmt.Sprintf("[%s] %s", d.RuleID, d.Reason))
		} else {
			parts = append(parts, d.Reason)
		}
	}
	return strings.Join(parts, "; ")
}
