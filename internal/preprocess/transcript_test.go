package preprocess

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jtonl/custos/internal/config"
)

func TestReadTranscriptMetricsCodex(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "rollout.jsonl")
	lines := []string{
		`{"type":"event_msg","payload":{"type":"task_started"}}`,
		`{"type":"response_item","payload":{"type":"custom_tool_call","name":"exec","input":"text(await tools.write_stdin({session_id:1,chars:'',yield_time_ms:10000}))"}}`,
		`{"type":"response_item","payload":{"type":"custom_tool_call","name":"exec","input":"text(await tools.write_stdin({session_id:1,chars:'',yield_time_ms:15000}))"}}`,
		`{"type":"event_msg","payload":{"type":"token_count","info":{"last_token_usage":{"input_tokens":273190},"model_context_window":828400},"rate_limits":{"primary":{"used_percent":62.0}}}}`,
	}
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	ev := Event{
		HookEventName:  "PreToolUse",
		ToolName:       "WriteStdin",
		CWD:            dir,
		TranscriptPath: p,
		ToolInput:      map[string]any{"is_poll": true},
	}
	in := Build(context.Background(), ev, config.Default())

	if in.Signals.ContextTokens != 273190 {
		t.Fatalf("ContextTokens = %d, want 273190", in.Signals.ContextTokens)
	}
	if in.Signals.ModelContextWindow != 828400 {
		t.Fatalf("ModelContextWindow = %d, want 828400", in.Signals.ModelContextWindow)
	}
	if in.Signals.RateLimit5hPct != 62 {
		t.Fatalf("RateLimit5hPct = %d, want 62", in.Signals.RateLimit5hPct)
	}
	if in.Signals.TurnToolCalls != 2 {
		t.Fatalf("TurnToolCalls = %d, want 2", in.Signals.TurnToolCalls)
	}
	if !in.Signals.IsPollingCall || in.Signals.PollStreak != 3 {
		t.Fatalf("IsPollingCall=%v PollStreak=%d, want true, 3", in.Signals.IsPollingCall, in.Signals.PollStreak)
	}
}

func TestReadTranscriptMetricsClaude(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "claude.jsonl")
	lines := []string{
		`{"type":"user","message":{"role":"user","content":"Check status"}}`,
		`{"type":"assistant","message":{"model":"claude-opus-5-6","usage":{"input_tokens":10,"cache_creation_input_tokens":15000,"cache_read_input_tokens":185000},"content":[{"type":"tool_use","name":"Bash","input":{"command":"ps aux | grep worker"}}]}}`,
		`{"type":"user","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"1","content":"running"}]}}`,
		`{"type":"assistant","message":{"model":"<synthetic>","usage":{"input_tokens":999999},"content":[]}}`,
	}
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	ev := Event{
		HookEventName:  "PreToolUse",
		ToolName:       "Bash",
		CWD:            dir,
		TranscriptPath: p,
		ToolInput:      map[string]any{"command": "sleep 15"},
	}
	in := Build(context.Background(), ev, config.Default())

	if in.Signals.ContextTokens != 200010 {
		t.Fatalf("ContextTokens = %d, want 200010", in.Signals.ContextTokens)
	}
	if in.Signals.TurnToolCalls != 1 {
		t.Fatalf("TurnToolCalls = %d, want 1", in.Signals.TurnToolCalls)
	}
	if !in.Signals.IsPollingCall || in.Signals.PollStreak != 2 {
		t.Fatalf("IsPollingCall=%v PollStreak=%d, want true, 2", in.Signals.IsPollingCall, in.Signals.PollStreak)
	}
}

func TestReadTranscriptMetricsAntigravity(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "transcript.jsonl")
	lines := []string{
		`{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"Check worker"}`,
		`{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","model":"gemini-4-neon-medium","input_tokens":5193,"cache_read_tokens":180000,"output_tokens":200,"tool_calls":[{"name":"run_command","args":{"CommandLine":"ps aux | grep worker"}}]}`,
		`{"step_index":2,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","model":"gemini-4-neon-medium","input_tokens":2100,"cache_read_tokens":185000,"output_tokens":150,"tool_calls":[{"name":"run_command","args":{"CommandLine":"sleep 10"}}]}`,
	}
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	ev := Event{
		HookEventName:  "PreToolUse",
		ToolName:       "Bash",
		CWD:            dir,
		TranscriptPath: p,
		ToolInput:      map[string]any{"command": "ps -eo pid,comm"},
	}
	in := Build(context.Background(), ev, config.Default())

	if in.Signals.ContextTokens != 187100 {
		t.Fatalf("ContextTokens = %d, want 187100", in.Signals.ContextTokens)
	}
	if in.Signals.TurnToolCalls != 2 {
		t.Fatalf("TurnToolCalls = %d, want 2", in.Signals.TurnToolCalls)
	}
	if !in.Signals.IsPollingCall || in.Signals.PollStreak != 3 {
		t.Fatalf("IsPollingCall=%v PollStreak=%d, want true, 3", in.Signals.IsPollingCall, in.Signals.PollStreak)
	}
}

func TestReadTranscriptMetricsLargeFileTail(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "large.jsonl")
	var b strings.Builder
	// Write > 80 KB of padding lines before the final token_count record.
	pad := `{"type":"response_item","payload":{"type":"message","content":"` + strings.Repeat("x", 1000) + `"}}` + "\n"
	for i := 0; i < 90; i++ {
		b.WriteString(pad)
	}
	b.WriteString(`{"type":"event_msg","payload":{"type":"token_count","info":{"last_token_usage":{"input_tokens":195000},"model_context_window":828400},"rate_limits":{"primary":{"used_percent":45.0}}}}` + "\n")
	if err := os.WriteFile(p, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	m := readTranscriptMetrics(p)
	if m.ContextTokens != 195000 || m.ModelContextWindow != 828400 || m.RateLimit5hPct != 45 {
		t.Fatalf("unexpected tail metrics: %+v", m)
	}
}

func TestReadTranscriptMetricsMissingFileFailsSafe(t *testing.T) {
	m := readTranscriptMetrics("/nonexistent/path/rollout.jsonl")
	if m.ContextTokens != 0 || m.TurnToolCalls != 0 || m.PriorPollStreak != 0 {
		t.Fatalf("expected zero metrics for missing file, got %+v", m)
	}
}
