// Package adapter translates agent-specific hook payloads to and from custos's canonical types.
package adapter

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/jtonl/custos/internal/engine"
	"github.com/jtonl/custos/internal/preprocess"
)

// Format identifies the calling agent harness.
type Format string

const (
	FormatClaude      Format = "claude"
	FormatCodex       Format = "codex"
	FormatAntigravity Format = "antigravity"
	FormatCopilot     Format = "copilot"
	FormatGeneric     Format = "generic"
)

// ParseFormat validates a format string.
func ParseFormat(s string) (Format, error) {
	switch Format(strings.ToLower(strings.TrimSpace(s))) {
	case "", FormatClaude:
		return FormatClaude, nil
	case FormatCodex:
		return FormatCodex, nil
	case FormatAntigravity:
		return FormatAntigravity, nil
	case FormatCopilot:
		return FormatCopilot, nil
	case FormatGeneric:
		return FormatGeneric, nil
	default:
		return "", fmt.Errorf("unsupported format %q (want claude, codex, antigravity, copilot, or generic)", s)
	}
}

// ParseEvent decodes a raw stdin JSON payload into a normalized preprocess.Event.
func ParseEvent(format Format, raw []byte) (preprocess.Event, error) {
	ev, err := parseEvent(format, raw)
	ev.Harness = string(format)
	return ev, err
}

func parseEvent(format Format, raw []byte) (preprocess.Event, error) {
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

	case FormatCodex:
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
		ev.ToolName, ev.ToolInput = mapCodexTool(ev.ToolName, ev.ToolInput)
		return ev, nil

	case FormatAntigravity:
		var payload struct {
			HookEventName  string   `json:"hookEventName"`
			CWD            string   `json:"cwd"`
			SessionID      string   `json:"sessionId"`
			ConversationID string   `json:"conversationId"`
			TranscriptPath string   `json:"transcriptPath"`
			WorkspacePaths []string `json:"workspacePaths"`
			ToolCall       struct {
				ID   string         `json:"id"`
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
		sessionID := payload.SessionID
		if sessionID == "" {
			sessionID = payload.ConversationID
		}
		toolName, toolInput := mapAntigravityTool(payload.ToolCall.Name, payload.ToolCall.Args)
		return preprocess.Event{
			HookEventName:  evName,
			ToolName:       toolName,
			CWD:            cwd,
			SessionID:      sessionID,
			ToolUseID:      payload.ToolCall.ID,
			TranscriptPath: payload.TranscriptPath,
			ToolInput:      toolInput,
		}, nil

	case FormatCopilot:
		return parseCopilotEvent(raw)

	default:
		return preprocess.Event{}, fmt.Errorf("unsupported format %q", format)
	}
}

var (
	rePatchFileLine  = regexp.MustCompile(`(?m)^\*\*\*\s+(?:Update|Add|Delete)\s+File:\s+(.+?)\s*$`)
	reExecWriteStdin = regexp.MustCompile(`write_stdin\s*\(`)
	reExecCommand    = regexp.MustCompile(`exec_command\s*\(`)
	reExecApplyPatch = regexp.MustCompile(`apply_patch\s*\(`)
	reJSFieldCmd     = regexp.MustCompile(`(?:^|[{,\s])(?:cmd|command)\s*:\s*`)
)

func mapCodexTool(name string, args map[string]any) (string, map[string]any) {
	if args == nil {
		args = map[string]any{}
	}
	lower := strings.ToLower(strings.TrimSpace(name))
	switch lower {
	case "bash", "shell", "local_shell", "local_shell_call", "exec_command", "tools.exec_command":
		out := cloneMap(args)
		if cmd, ok := firstString(args, "command", "cmd", "script"); ok {
			out["command"] = cmd
		}
		return "Bash", out

	case "write_stdin", "tools.write_stdin":
		out := cloneMap(args)
		out["is_poll"] = isWriteStdinPoll(args)
		return "WriteStdin", out

	case "apply_patch", "tools.apply_patch":
		patchText, _ := firstString(args, "input", "patch", "content")
		return mapApplyPatch(patchText, args)

	case "exec":
		src, _ := firstString(args, "input", "code", "script", "command", "cmd")
		return mapCodexExecJS(src, args)

	default:
		return name, args
	}
}

func parseCopilotEvent(raw []byte) (preprocess.Event, error) {
	var payload struct {
		HookEventName string          `json:"hook_event_name"`
		EventName     string          `json:"event"`
		CWD           string          `json:"cwd"`
		SessionID     string          `json:"session_id"`
		SessionIDCC   string          `json:"sessionId"`
		ToolUseID     string          `json:"tool_use_id"`
		ToolCallID    string          `json:"toolCallId"`
		ToolName      string          `json:"toolName"`
		ToolNameSnake string          `json:"tool_name"`
		ToolArgs      json.RawMessage `json:"toolArgs"`
		ToolInput     map[string]any  `json:"tool_input"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return preprocess.Event{}, fmt.Errorf("parse copilot event: %w", err)
	}

	evName := payload.HookEventName
	if evName == "" {
		evName = payload.EventName
	}
	if evName == "" || strings.EqualFold(evName, "preToolUse") {
		evName = "PreToolUse"
	}

	rawTool := payload.ToolName
	if rawTool == "" {
		rawTool = payload.ToolNameSnake
	}

	rawArgs := payload.ToolInput
	if len(payload.ToolArgs) > 0 && rawArgs == nil {
		// Copilot sends toolArgs either as a JSON-encoded string or directly as a JSON object.
		var asStr string
		if err := json.Unmarshal(payload.ToolArgs, &asStr); err == nil {
			_ = json.Unmarshal([]byte(asStr), &rawArgs)
		} else {
			_ = json.Unmarshal(payload.ToolArgs, &rawArgs)
		}
	}

	sessID := payload.SessionID
	if sessID == "" {
		sessID = payload.SessionIDCC
	}
	toolUseID := payload.ToolUseID
	if toolUseID == "" {
		toolUseID = payload.ToolCallID
	}

	toolName, toolInput := mapCopilotTool(rawTool, rawArgs)
	return preprocess.Event{
		HookEventName: evName,
		ToolName:      toolName,
		CWD:           payload.CWD,
		SessionID:     sessID,
		ToolUseID:     toolUseID,
		ToolInput:     toolInput,
	}, nil
}

func mapCopilotTool(name string, args map[string]any) (string, map[string]any) {
	out := map[string]any{}
	if args == nil {
		args = map[string]any{}
	}
	switch strings.ToLower(name) {
	case "bash", "shell", "run_in_terminal":
		if cmd, ok := firstString(args, "command", "cmd", "script"); ok {
			out["command"] = cmd
		}
		return "Bash", out
	case "view", "read", "read_file":
		if p, ok := firstString(args, "path", "file_path", "filePath"); ok {
			out["file_path"] = p
		}
		return "Read", out
	case "create", "write", "write_file":
		if p, ok := firstString(args, "path", "file_path", "filePath"); ok {
			out["file_path"] = p
		}
		if c, ok := firstString(args, "file_text", "content"); ok {
			out["content"] = c
		}
		return "Write", out
	case "edit", "str_replace_editor", "replace_string_in_file":
		if p, ok := firstString(args, "path", "file_path", "filePath"); ok {
			out["file_path"] = p
		}
		if s, ok := firstString(args, "old_str", "old_string", "oldString"); ok {
			out["old_string"] = s
		}
		if r, ok := firstString(args, "new_str", "new_string", "newString"); ok {
			out["new_string"] = r
		}
		return "Edit", out
	case "grep", "grep_search":
		if p, ok := firstString(args, "path", "file_path"); ok {
			out["path"] = p
		}
		return "Grep", out
	case "glob", "file_search":
		if p, ok := firstString(args, "pattern", "path"); ok {
			out["pattern"] = p
		}
		return "Glob", out
	default:
		return name, args
	}
}

func mapCodexExecJS(src string, orig map[string]any) (string, map[string]any) {
	if strings.TrimSpace(src) == "" {
		return "CodexExec", cloneMap(orig)
	}
	hasExecCmd := reExecCommand.MatchString(src)
	hasWriteStdin := reExecWriteStdin.MatchString(src)
	hasApplyPatch := reExecApplyPatch.MatchString(src)

	if hasExecCmd {
		cmds := extractExecCommands(src)
		out := cloneMap(orig)
		if len(cmds) > 0 {
			out["command"] = strings.Join(cmds, "\n")
		} else {
			out["command"] = src
		}
		out["raw_exec"] = src
		return "Bash", out
	}

	if hasWriteStdin {
		out := cloneMap(orig)
		out["raw_exec"] = src
		out["is_poll"] = strings.Contains(src, "chars:''") ||
			strings.Contains(src, `chars:""`) ||
			strings.Contains(src, "chars: ''") ||
			strings.Contains(src, `chars: ""`) ||
			strings.Contains(src, "yield_time_ms")
		return "WriteStdin", out
	}

	if hasApplyPatch {
		return mapApplyPatch(src, orig)
	}

	out := cloneMap(orig)
	out["raw_exec"] = src
	return "CodexExec", out
}

// extractExecCommands extracts string literals assigned to cmd: or command: in JS exec_command({...}) calls.
func extractExecCommands(src string) []string {
	var cmds []string
	locs := reJSFieldCmd.FindAllStringIndex(src, -1)
	for _, loc := range locs {
		rest := src[loc[1]:]
		if lit, ok := parseJSStringLiteral(rest); ok && strings.TrimSpace(lit) != "" {
			cmds = append(cmds, lit)
		}
	}
	return cmds
}

func parseJSStringLiteral(s string) (string, bool) {
	if len(s) == 0 {
		return "", false
	}
	quote := s[0]
	if quote != '`' && quote != '"' && quote != '\'' {
		return "", false
	}
	var b strings.Builder
	escaped := false
	for i := 1; i < len(s); i++ {
		ch := s[i]
		if escaped {
			switch ch {
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			case 'r':
				b.WriteByte('\r')
			default:
				b.WriteByte(ch)
			}
			escaped = false
			continue
		}
		if ch == '\\' {
			escaped = true
			continue
		}
		if ch == quote {
			return b.String(), true
		}
		b.WriteByte(ch)
	}
	return "", false
}

func mapApplyPatch(patchText string, orig map[string]any) (string, map[string]any) {
	matches := rePatchFileLine.FindAllStringSubmatch(patchText, -1)
	out := cloneMap(orig)
	if len(matches) == 0 {
		return "Edit", out
	}
	var paths []string
	seen := map[string]bool{}
	for _, m := range matches {
		p := strings.TrimSpace(m[1])
		// Ignore template interpolations like ${load('hist')}
		if p == "" || strings.Contains(p, "${") || seen[p] {
			continue
		}
		seen[p] = true
		paths = append(paths, p)
	}
	if len(paths) == 1 {
		out["file_path"] = paths[0]
		return "Edit", out
	}
	if len(paths) > 1 {
		out["file_path"] = paths[0]
		edits := make([]any, 0, len(paths))
		for _, p := range paths {
			edits = append(edits, map[string]any{"file_path": p})
		}
		out["edits"] = edits
		return "MultiEdit", out
	}
	return "Edit", out
}

func isWriteStdinPoll(args map[string]any) bool {
	chars, hasChars := args["chars"].(string)
	if !hasChars || strings.TrimSpace(chars) == "" {
		return true
	}
	return false
}

func cloneMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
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

	case FormatClaude, FormatCodex:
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

	case FormatCopilot:
		if v.Action == "allow" {
			return nil, 0, nil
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

	case FormatAntigravity:
		if eventName != "PreToolUse" || v.Action == "allow" {
			return []byte("{}\n"), 0, nil
		}
		decision := "deny"
		if v.Action == "ask" {
			decision = "force_ask"
		}
		resp := map[string]any{
			"decision": decision,
			"reason":   formatReasons(v.Decisions),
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
