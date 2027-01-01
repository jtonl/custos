package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// TestAttributionEveryFormat sends one commit through the entry point in the form of each harness, with
// and without the attribution line.
func TestAttributionEveryFormat(t *testing.T) {
	const line = "Co-Authored-By: Claude <noreply@anthropic.com>"
	payload := func(format, dir, command string) string {
		args := map[string]any{"command": command}
		event := map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": dir, "tool_input": args}
		switch format {
		case "codex":
			event["tool_name"] = "exec_command"
			event["tool_input"] = map[string]any{"cmd": command}
		case "antigravity":
			event = map[string]any{"hookEventName": "PreToolUse", "cwd": dir, "toolCall": map[string]any{
				"name": "run_command", "args": map[string]any{"CommandLine": command},
			}}
		case "copilot":
			b, err := json.Marshal(args)
			if err != nil {
				t.Fatal(err)
			}
			event = map[string]any{"cwd": dir, "toolName": "bash", "toolArgs": string(b)}
		}
		b, err := json.Marshal(event)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	for format, allowed := range map[string]string{
		"claude": "", "codex": "", "copilot": "", "antigravity": "{}\n", "generic": "{\n  \"action\": \"allow\"\n}\n",
	} {
		t.Run(format, func(t *testing.T) {
			r := newRig(t)
			cfg := `{"git_guard": {"block_attribution": true}, "audit_log": {"enabled": true, "path": "` + r.audit + `", "mode": "all"}}`
			if err := os.WriteFile(r.config, []byte(cfg), 0o600); err != nil {
				t.Fatal(err)
			}
			command := "git commit -m \"$(cat <<'EOF'\nFix the parser\n\n" + line + "\nEOF\n)\""
			code, out := r.raw(format, payload(format, r.dir, command))
			wantCode := 0
			if format == "generic" {
				wantCode = 2
			}
			if code != wantCode || !strings.Contains(out, "deny") || !strings.Contains(out, "git commit, message: Co-Authored-By line") {
				t.Errorf("with the line: exit %d, %s", code, out)
			}
			if log := r.auditLog(); !strings.Contains(log, `"rule_ids":["CUSTOS-GIT-004"]`) || strings.Contains(log, "noreply") || strings.Contains(out, "noreply") {
				t.Errorf("output %s\naudit log %s", out, log)
			}

			command = strings.Replace(command, line, "Refuse "+line, 1)
			if code, out := r.raw(format, payload(format, r.dir, command)); code != 0 || out != allowed {
				t.Errorf("without the line: exit %d, %q, want %q", code, out, allowed)
			}
		})
	}
}

func TestAttributionPatternThatDoesNotCompile(t *testing.T) {
	r := newRig(t)
	if err := os.WriteFile(r.config, []byte(`{"git_guard": {"attribution_patterns": ["a("]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _ := r.raw("claude", `{"tool_name":"Bash","tool_input":{"command":"ls"}}`); code != 2 {
		t.Errorf("eval: exit %d, want 2", code)
	}
	var out, errBuf strings.Builder
	if code := run([]string{"check", "--config", r.config}, strings.NewReader(""), &out, &errBuf); code != 1 || !strings.Contains(errBuf.String(), "git_guard.attribution_patterns[0]") {
		t.Errorf("check: exit %d, %s", code, errBuf.String())
	}
}
