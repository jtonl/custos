package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIEvalAndFailClosed(t *testing.T) {
	t.Run("claude format denies reading .env", func(t *testing.T) {
		in := `{"hook_event_name":"PreToolUse","tool_name":"Read","cwd":"/app","tool_input":{"file_path":"/app/.env"}}`
		var out, errBuf bytes.Buffer
		code := run([]string{"eval", "--format", "claude"}, strings.NewReader(in), &out, &errBuf)
		if code != 0 {
			t.Fatalf("expected exit 0 with permissionDecision JSON, got %d (stderr=%s)", code, errBuf.String())
		}
		var resp struct {
			HookSpecificOutput struct {
				PermissionDecision string `json:"permissionDecision"`
			} `json:"hookSpecificOutput"`
		}
		if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
			t.Fatalf("invalid output JSON %q: %v", out.String(), err)
		}
		if resp.HookSpecificOutput.PermissionDecision != "deny" {
			t.Fatalf("expected deny, got %q", resp.HookSpecificOutput.PermissionDecision)
		}
	})

	t.Run("antigravity format maps run_command and denies sourcing env", func(t *testing.T) {
		in := `{"hookEventName":"PreToolUse","cwd":"/app","toolCall":{"name":"run_command","args":{"CommandLine":"source /home/svc/.config/app/env"}}}`
		var out, errBuf bytes.Buffer
		code := run([]string{"eval", "--format", "antigravity"}, strings.NewReader(in), &out, &errBuf)
		if code != 0 {
			t.Fatalf("expected exit 0, got %d (stderr=%s)", code, errBuf.String())
		}
		var resp map[string]any
		if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
			t.Fatalf("invalid output JSON %q: %v", out.String(), err)
		}
		if resp["decision"] != "deny" {
			t.Fatalf("expected decision=deny, got %+v", resp)
		}
		if reason, _ := resp["reason"].(string); reason == "" {
			t.Fatalf("expected non-empty reason, got %+v", resp)
		}
	})

	t.Run("fail-closed on malformed JSON input", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := run([]string{"eval", "--format", "claude"}, strings.NewReader("{bad json"), &out, &errBuf)
		if code != 2 {
			t.Fatalf("expected fail-closed exit 2, got %d", code)
		}
	})

	t.Run("check and config init succeed", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		if code := run([]string{"check"}, strings.NewReader(""), &out, &errBuf); code != 0 {
			t.Fatalf("check failed (%d): %s", code, errBuf.String())
		}
		out.Reset()
		if code := run([]string{"config", "init"}, strings.NewReader(""), &out, &errBuf); code != 0 {
			t.Fatalf("config init failed (%d): %s", code, errBuf.String())
		}
		var cfg map[string]any
		if err := json.Unmarshal(out.Bytes(), &cfg); err != nil {
			t.Fatalf("config init output invalid JSON: %v", err)
		}
	})

	t.Run("fingerprint CLI redacts secret values", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, "creds.env")
		secret := "NeverPrintThisSecretValue99"
		_ = os.WriteFile(p, []byte("SECRET_TOKEN="+secret+"\n"), 0o600)
		var out, errBuf bytes.Buffer
		code := run([]string{"fingerprint", p}, strings.NewReader(""), &out, &errBuf)
		if code != 0 {
			t.Fatalf("fingerprint failed (%d): %s", code, errBuf.String())
		}
		if strings.Contains(out.String(), secret) {
			t.Fatalf("fingerprint leaked secret: %s", out.String())
		}
		if !strings.Contains(out.String(), "SECRET_TOKEN") {
			t.Fatalf("fingerprint missing key name: %s", out.String())
		}
	})

	t.Run("copilot format denies reading .env and writes audit log", func(t *testing.T) {
		dir := t.TempDir()
		logPath := filepath.Join(dir, "audit.jsonl")
		in := `{"timestamp":1700000000,"cwd":"/app","toolName":"view","toolArgs":"{\"path\":\"/app/.env\"}"}`
		var out, errBuf bytes.Buffer
		code := run([]string{"eval", "--format", "copilot", "--audit-log", logPath, "--audit-mode", "all"}, strings.NewReader(in), &out, &errBuf)
		if code != 0 {
			t.Fatalf("expected exit 0, got %d (stderr=%s)", code, errBuf.String())
		}
		var resp map[string]any
		if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
			t.Fatalf("invalid output JSON %q: %v", out.String(), err)
		}
		if resp["permissionDecision"] != "deny" {
			t.Fatalf("expected deny, got %+v", resp)
		}
		logBytes, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatalf("read audit log: %v", err)
		}
		if !strings.Contains(string(logBytes), `"format":"copilot"`) || !strings.Contains(string(logBytes), `"CUSTOS-CRED-001"`) {
			t.Fatalf("unexpected audit log entry: %s", string(logBytes))
		}
	})
}
