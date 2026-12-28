package engine_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jtonl/custos/internal/adapter"
	"github.com/jtonl/custos/internal/config"
	"github.com/jtonl/custos/internal/engine"
	"github.com/jtonl/custos/internal/preprocess"
)

func TestContextGuardDisabledByDefault(t *testing.T) {
	ctx := context.Background()
	eng, err := engine.New(ctx, "")
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}

	dir := t.TempDir()
	tp := filepath.Join(dir, "rollout.jsonl")
	_ = os.WriteFile(tp, []byte(`{"type":"event_msg","payload":{"type":"token_count","info":{"last_token_usage":{"input_tokens":250000},"model_context_window":828400},"rate_limits":{"primary":{"used_percent":80.0}}}}`+"\n"), 0o600)

	in := preprocess.Build(ctx, preprocess.Event{
		HookEventName:  "PreToolUse",
		ToolName:       "Bash",
		CWD:            dir,
		TranscriptPath: tp,
		ToolInput:      map[string]any{"command": "ls"},
	}, config.Default())

	v, err := eng.Evaluate(ctx, in)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if v.Action != "allow" {
		t.Fatalf("Action = %q, want allow when context_guard is disabled", v.Action)
	}
}

func TestContextGuardAskAboveSoftGate(t *testing.T) {
	ctx := context.Background()
	eng, err := engine.New(ctx, "")
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}

	cfg := config.Default()
	cfg.ContextGuard.Enabled = true
	cfg.ContextGuard.AskThresholdTokens = 180000

	dir := t.TempDir()
	tp := filepath.Join(dir, "rollout.jsonl")
	_ = os.WriteFile(tp, []byte(`{"type":"event_msg","payload":{"type":"token_count","info":{"last_token_usage":{"input_tokens":212238},"model_context_window":828400},"rate_limits":{"primary":{"used_percent":29.0}}}}`+"\n"), 0o600)

	in := preprocess.Build(ctx, preprocess.Event{
		HookEventName:  "PreToolUse",
		ToolName:       "Bash",
		CWD:            dir,
		TranscriptPath: tp,
		ToolInput:      map[string]any{"command": "git status"},
	}, cfg)

	v, err := eng.Evaluate(ctx, in)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if v.Action != "ask" {
		t.Fatalf("Action = %q, want ask (decisions=%+v)", v.Action, v.Decisions)
	}
	if len(v.Decisions) == 0 || v.Decisions[0].RuleID != "CUSTOS-CTX-001" {
		t.Fatalf("unexpected decisions: %+v", v.Decisions)
	}
	if !strings.Contains(v.Decisions[0].Reason, "212238 / 828400 tokens") {
		t.Fatalf("expected model window in reason, got %q", v.Decisions[0].Reason)
	}
}

func TestContextGuardDenyPollingLoop(t *testing.T) {
	ctx := context.Background()
	eng, err := engine.New(ctx, "")
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}

	cfg := config.Default()
	cfg.ContextGuard.Enabled = true

	dir := t.TempDir()
	tp := filepath.Join(dir, "rollout.jsonl")
	lines := []string{
		`{"type":"event_msg","payload":{"type":"task_started"}}`,
		`{"type":"response_item","payload":{"type":"custom_tool_call","name":"exec","input":"text(await tools.write_stdin({session_id:1,chars:'',yield_time_ms:10000}))"}}`,
		`{"type":"response_item","payload":{"type":"custom_tool_call","name":"exec","input":"text(await tools.write_stdin({session_id:1,chars:'',yield_time_ms:15000}))"}}`,
		`{"type":"event_msg","payload":{"type":"token_count","info":{"last_token_usage":{"input_tokens":273190},"model_context_window":828400},"rate_limits":{"primary":{"used_percent":62.0}}}}`,
	}
	_ = os.WriteFile(tp, []byte(strings.Join(lines, "\n")+"\n"), 0o600)

	raw := `{"hook_event_name":"PreToolUse","tool_name":"exec","cwd":"` + dir + `","transcript_path":"` + tp + `","tool_input":{"input":"text(await tools.write_stdin({session_id:1,chars:'',yield_time_ms:20000}))"}}`
	ev, err := adapter.ParseEvent(adapter.FormatCodex, []byte(raw))
	if err != nil {
		t.Fatalf("ParseEvent: %v", err)
	}

	in := preprocess.Build(ctx, ev, cfg)
	v, err := eng.Evaluate(ctx, in)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if v.Action != "deny" {
		t.Fatalf("Action = %q, want deny (decisions=%+v)", v.Action, v.Decisions)
	}
	if len(v.Decisions) == 0 || v.Decisions[0].RuleID != "CUSTOS-POLL-001" {
		t.Fatalf("unexpected decisions: %+v", v.Decisions)
	}
}

func TestCodexExecWrappedSecretReadBlocked(t *testing.T) {
	ctx := context.Background()
	eng, err := engine.New(ctx, "")
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}

	dir := t.TempDir()
	raw := `{"hook_event_name":"PreToolUse","tool_name":"exec","cwd":"` + dir + `","tool_input":{"input":"text((await tools.exec_command({cmd:` + "`cat .env`" + `})).output)"}}`
	ev, err := adapter.ParseEvent(adapter.FormatCodex, []byte(raw))
	if err != nil {
		t.Fatalf("ParseEvent: %v", err)
	}

	in := preprocess.Build(ctx, ev, config.Default())
	v, err := eng.Evaluate(ctx, in)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if v.Action != "deny" {
		t.Fatalf("Action = %q, want deny for Codex exec cat .env", v.Action)
	}
	if len(v.Decisions) == 0 || v.Decisions[0].RuleID != "CUSTOS-CRED-001" {
		t.Fatalf("unexpected decisions: %+v", v.Decisions)
	}
}

func TestDynamicTurnInputBudgetAllowAndTrigger(t *testing.T) {
	ctx := context.Background()
	eng, err := engine.New(ctx, "")
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}

	cfg := config.Default()
	cfg.ContextGuard.Enabled = true
	cfg.ContextGuard.AskThresholdTokens = 350000 // high outer backstop
	cfg.ContextGuard.AskTurnInputTokens = 3000000
	cfg.ContextGuard.MinHeadroomScale = 0.15

	dir := t.TempDir()

	// Case 1 (NOT triggered): 2 calls at 195k tokens = 390k < 3M budget -> allow.
	tpShort := filepath.Join(dir, "short.jsonl")
	_ = os.WriteFile(tpShort, []byte(strings.Join([]string{
		`{"type":"event_msg","payload":{"type":"task_started"}}`,
		`{"type":"event_msg","payload":{"type":"token_count","info":{"last_token_usage":{"input_tokens":195000},"model_context_window":828400},"rate_limits":{"primary":{"used_percent":10.0}}}}`,
		`{"type":"event_msg","payload":{"type":"token_count","info":{"last_token_usage":{"input_tokens":195000},"model_context_window":828400},"rate_limits":{"primary":{"used_percent":10.0}}}}`,
	}, "\n")+"\n"), 0o600)

	inShort := preprocess.Build(ctx, preprocess.Event{
		HookEventName:  "PreToolUse",
		ToolName:       "Bash",
		CWD:            dir,
		TranscriptPath: tpShort,
		ToolInput:      map[string]any{"command": "git status"},
	}, cfg)
	vShort, err := eng.Evaluate(ctx, inShort)
	if err != nil {
		t.Fatalf("Evaluate short: %v", err)
	}
	if vShort.Action != "allow" {
		t.Fatalf("short 2-call turn at 195k: got %q, want allow (decisions=%+v)", vShort.Action, vShort.Decisions)
	}

	// Case 2 (Triggered via headroom scaling): 4 calls at 200k = 800k, at 75% 5h quota -> B_eff = 750k -> ask.
	tpTight := filepath.Join(dir, "tight.jsonl")
	_ = os.WriteFile(tpTight, []byte(strings.Join([]string{
		`{"type":"event_msg","payload":{"type":"task_started"}}`,
		`{"type":"event_msg","payload":{"type":"token_count","info":{"last_token_usage":{"input_tokens":200000},"model_context_window":828400},"rate_limits":{"primary":{"used_percent":75.0}}}}`,
		`{"type":"event_msg","payload":{"type":"token_count","info":{"last_token_usage":{"input_tokens":200000},"model_context_window":828400},"rate_limits":{"primary":{"used_percent":75.0}}}}`,
		`{"type":"event_msg","payload":{"type":"token_count","info":{"last_token_usage":{"input_tokens":200000},"model_context_window":828400},"rate_limits":{"primary":{"used_percent":75.0}}}}`,
		`{"type":"event_msg","payload":{"type":"token_count","info":{"last_token_usage":{"input_tokens":200000},"model_context_window":828400},"rate_limits":{"primary":{"used_percent":75.0}}}}`,
	}, "\n")+"\n"), 0o600)

	inTight := preprocess.Build(ctx, preprocess.Event{
		HookEventName:  "PreToolUse",
		ToolName:       "Bash",
		CWD:            dir,
		TranscriptPath: tpTight,
		ToolInput:      map[string]any{"command": "git status"},
	}, cfg)
	vTight, err := eng.Evaluate(ctx, inTight)
	if err != nil {
		t.Fatalf("Evaluate tight: %v", err)
	}
	if vTight.Action != "ask" || len(vTight.Decisions) == 0 || vTight.Decisions[0].RuleID != "CUSTOS-CTX-001" {
		t.Fatalf("expected CUSTOS-CTX-001 ask at 800k >= 750k scaled budget, got %+v", vTight)
	}
	if !strings.Contains(vTight.Decisions[0].Reason, "800000 tokens (exceeds dynamic budget 750000") {
		t.Fatalf("unexpected reason: %q", vTight.Decisions[0].Reason)
	}
}
