package adapter

import (
	"encoding/json"
	"testing"

	"github.com/jtonl/custos/internal/engine"
)

func TestParseFormatCodex(t *testing.T) {
	f, err := ParseFormat("codex")
	if err != nil {
		t.Fatalf("ParseFormat(codex) error: %v", err)
	}
	if f != FormatCodex {
		t.Fatalf("got %q, want %q", f, FormatCodex)
	}
}

func TestParseEventCodexNormalization(t *testing.T) {
	tests := []struct {
		name     string
		raw      string
		wantTool string
		wantCmd  string
		wantPath string
		wantPoll bool
	}{
		{
			name:     "exec_command cmd field",
			raw:      `{"hook_event_name":"PreToolUse","tool_name":"exec_command","cwd":"/app","transcript_path":"/tmp/rollout.jsonl","tool_input":{"cmd":"git status"}}`,
			wantTool: "Bash",
			wantCmd:  "git status",
		},
		{
			name:     "codex JS exec wrapping exec_command",
			raw:      `{"hook_event_name":"PreToolUse","tool_name":"exec","cwd":"/app","tool_input":{"input":"text((await tools.exec_command({cmd:` + "`cat .env`" + `,max_output_tokens:5000})).output)"}}`,
			wantTool: "Bash",
			wantCmd:  "cat .env",
		},
		{
			name:     "codex JS exec wrapping write_stdin poll",
			raw:      `{"hook_event_name":"PreToolUse","tool_name":"exec","cwd":"/app","tool_input":{"input":"text(await tools.write_stdin({session_id:load('op'),chars:'',yield_time_ms:15000}))"}}`,
			wantTool: "WriteStdin",
			wantPoll: true,
		},
		{
			name:     "direct write_stdin poll",
			raw:      `{"hook_event_name":"PreToolUse","tool_name":"write_stdin","cwd":"/app","tool_input":{"session_id":42,"chars":"","yield_time_ms":10000}}`,
			wantTool: "WriteStdin",
			wantPoll: true,
		},
		{
			name:     "direct write_stdin with input is not poll",
			raw:      `{"hook_event_name":"PreToolUse","tool_name":"write_stdin","cwd":"/app","tool_input":{"session_id":42,"chars":"y\n"}}`,
			wantTool: "WriteStdin",
			wantPoll: false,
		},
		{
			name:     "apply_patch single file",
			raw:      `{"hook_event_name":"PreToolUse","tool_name":"apply_patch","cwd":"/app","tool_input":{"input":"*** Begin Patch\n*** Update File: /etc/hosts\n@@\n*** End Patch"}}`,
			wantTool: "Edit",
			wantPath: "/etc/hosts",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ev, err := ParseEvent(FormatCodex, []byte(tc.raw))
			if err != nil {
				t.Fatalf("ParseEvent error: %v", err)
			}
			if ev.ToolName != tc.wantTool {
				t.Fatalf("ToolName = %q, want %q", ev.ToolName, tc.wantTool)
			}
			if tc.wantCmd != "" {
				got, _ := ev.ToolInput["command"].(string)
				if got != tc.wantCmd {
					t.Fatalf("command = %q, want %q", got, tc.wantCmd)
				}
			}
			if tc.wantPath != "" {
				got, _ := ev.ToolInput["file_path"].(string)
				if got != tc.wantPath {
					t.Fatalf("file_path = %q, want %q", got, tc.wantPath)
				}
			}
			if tc.wantTool == "WriteStdin" {
				got, _ := ev.ToolInput["is_poll"].(bool)
				if got != tc.wantPoll {
					t.Fatalf("is_poll = %v, want %v", got, tc.wantPoll)
				}
			}
		})
	}
}

func TestParseEventTranscriptPaths(t *testing.T) {
	codexRaw := `{"tool_name":"exec_command","cwd":"/app","transcript_path":"/tmp/rollout.jsonl","tool_input":{"cmd":"ls"}}`
	ev, err := ParseEvent(FormatCodex, []byte(codexRaw))
	if err != nil {
		t.Fatalf("codex parse error: %v", err)
	}
	if ev.TranscriptPath != "/tmp/rollout.jsonl" {
		t.Fatalf("codex TranscriptPath = %q, want /tmp/rollout.jsonl", ev.TranscriptPath)
	}

	agyRaw := `{"hookEventName":"PreToolUse","cwd":"/app","transcriptPath":"/tmp/agy.jsonl","toolCall":{"name":"run_command","args":{"CommandLine":"ls"}}}`
	ev2, err := ParseEvent(FormatAntigravity, []byte(agyRaw))
	if err != nil {
		t.Fatalf("antigravity parse error: %v", err)
	}
	if ev2.TranscriptPath != "/tmp/agy.jsonl" {
		t.Fatalf("antigravity TranscriptPath = %q, want /tmp/agy.jsonl", ev2.TranscriptPath)
	}
}

func TestRenderVerdictCodex(t *testing.T) {
	out, code, err := RenderVerdict(FormatCodex, "PreToolUse", engine.Verdict{Action: "allow"})
	if err != nil || code != 0 || len(out) != 0 {
		t.Fatalf("allow: out=%q code=%d err=%v", string(out), code, err)
	}

	out, code, err = RenderVerdict(FormatCodex, "PreToolUse", engine.Verdict{
		Action: "ask",
		Decisions: []engine.Decision{{
			RuleID: "CUSTOS-CTX-001",
			Reason: "Context exceeds 180k soft gate",
		}},
	})
	if err != nil || code != 0 {
		t.Fatalf("ask: code=%d err=%v", code, err)
	}
	var resp struct {
		HookSpecificOutput struct {
			HookEventName            string `json:"hookEventName"`
			PermissionDecision       string `json:"permissionDecision"`
			PermissionDecisionReason string `json:"permissionDecisionReason"`
		} `json:"hookSpecificOutput"`
	}
	if err := json.Unmarshal(out, &resp); err != nil {
		t.Fatalf("unmarshal verdict: %v", err)
	}
	if resp.HookSpecificOutput.PermissionDecision != "ask" {
		t.Fatalf("permissionDecision = %q, want ask", resp.HookSpecificOutput.PermissionDecision)
	}
}

func TestRenderVerdictAntigravity(t *testing.T) {
	out, code, err := RenderVerdict(FormatAntigravity, "PreToolUse", engine.Verdict{Action: "allow"})
	if err != nil || code != 0 || string(out) != "{}\n" {
		t.Fatalf("allow: out=%q code=%d err=%v", string(out), code, err)
	}

	out, code, err = RenderVerdict(FormatAntigravity, "PostToolUse", engine.Verdict{Action: "deny"})
	if err != nil || code != 0 || string(out) != "{}\n" {
		t.Fatalf("non-PreToolUse: out=%q code=%d err=%v", string(out), code, err)
	}

	tests := []struct {
		name         string
		action       string
		wantDecision string
	}{
		{name: "deny maps to deny", action: "deny", wantDecision: "deny"},
		{name: "halt maps to deny", action: "halt", wantDecision: "deny"},
		{name: "ask maps to force_ask", action: "ask", wantDecision: "force_ask"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out, code, err := RenderVerdict(FormatAntigravity, "PreToolUse", engine.Verdict{
				Action: tc.action,
				Decisions: []engine.Decision{{
					RuleID: "CUSTOS-TEST-001",
					Reason: "Policy triggered",
				}},
			})
			if err != nil || code != 0 {
				t.Fatalf("RenderVerdict(%s): code=%d err=%v", tc.action, code, err)
			}
			var resp map[string]any
			if err := json.Unmarshal(out, &resp); err != nil {
				t.Fatalf("unmarshal verdict %q: %v", string(out), err)
			}
			if resp["decision"] != tc.wantDecision {
				t.Fatalf("decision = %v, want %q (full=%+v)", resp["decision"], tc.wantDecision, resp)
			}
			if resp["reason"] != "[CUSTOS-TEST-001] Policy triggered" {
				t.Fatalf("reason = %v, want formatted reason", resp["reason"])
			}
			if _, hasLegacy := resp["permissionDecision"]; hasLegacy {
				t.Fatalf("unexpected permissionDecision key in antigravity output: %+v", resp)
			}
		})
	}
}
