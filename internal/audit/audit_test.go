package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jtonl/custos/internal/config"
	"github.com/jtonl/custos/internal/engine"
	"github.com/jtonl/custos/internal/preprocess"
	"github.com/jtonl/custos/internal/shell"
)

func TestAuditLogModesAndNoSecretLeakage(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "nested", "audit.jsonl")

	secret := "TOP_SECRET_VALUE_999"
	ev := preprocess.Event{
		HookEventName: "PreToolUse",
		ToolName:      "Bash",
		CWD:           "/app",
		SessionID:     "sess-1",
		ToolUseID:     "tool-1",
		ToolInput:     map[string]any{"command": "source /app/.env && echo " + secret},
	}
	sh := shell.Analyze(ev.ToolInput["command"].(string), "/app")
	in := preprocess.Input{
		HookEventName: ev.HookEventName,
		ToolName:      ev.ToolName,
		CWD:           ev.CWD,
		Shell:         &sh,
	}

	// Mode "blocks": allow must not be logged.
	cfgBlocks := config.AuditLogConfig{Enabled: true, Path: logPath, Mode: "blocks"}
	allowEntry := BuildVerdictEntry("claude", ev, in, engine.Verdict{Action: "allow"}, 5*time.Millisecond)
	if err := Write(cfgBlocks, allowEntry); err != nil {
		t.Fatalf("Write allow: %v", err)
	}
	if _, err := os.Stat(logPath); !os.IsNotExist(err) {
		t.Fatalf("expected no log file for allow in blocks mode")
	}

	// Mode "blocks": deny must be logged with 0600 perms and zero raw secret text.
	denyEntry := BuildVerdictEntry("claude", ev, in, engine.Verdict{
		Action: "deny",
		Decisions: []engine.Decision{
			{RuleID: "CUSTOS-CRED-002", Severity: "HIGH", Reason: "blocked"},
			{RuleID: "CUSTOS-CRED-001", Severity: "HIGH", Reason: "blocked"},
		},
	}, 9*time.Millisecond)
	if err := Write(cfgBlocks, denyEntry); err != nil {
		t.Fatalf("Write deny: %v", err)
	}

	info, err := os.Stat(logPath)
	if err != nil {
		t.Fatalf("Stat log: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions, got %o", info.Mode().Perm())
	}

	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), secret) {
		t.Fatalf("audit log leaked raw command argument secret: %s", string(data))
	}

	var decoded Entry
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("invalid JSONL: %v", err)
	}
	if decoded.Schema != 1 || decoded.Action != "deny" || decoded.SessionID != "sess-1" {
		t.Fatalf("unexpected entry: %+v", decoded)
	}
	if len(decoded.RuleIDs) != 2 || decoded.RuleIDs[0] != "CUSTOS-CRED-001" || decoded.RuleIDs[1] != "CUSTOS-CRED-002" {
		t.Fatalf("expected sorted rule_ids, got %+v", decoded.RuleIDs)
	}
	if len(decoded.Commands) != 2 || decoded.Commands[0] != "source" || decoded.Commands[1] != "echo" {
		t.Fatalf("expected base command names only, got %+v", decoded.Commands)
	}

	// Mode "all": allow is logged.
	cfgAll := config.AuditLogConfig{Enabled: true, Path: logPath, Mode: "all"}
	if err := Write(cfgAll, allowEntry); err != nil {
		t.Fatalf("Write allow in all mode: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(mustRead(t, logPath))), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 JSONL lines, got %d", len(lines))
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestWriteLogsAllowWithWarningsInBlocksMode(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	cfg := config.AuditLogConfig{Enabled: true, Path: logPath, Mode: "blocks"}
	entry := Entry{Schema: SchemaVersion, Action: "allow", WarnIDs: []string{"CUSTOS-CRED-005"}}
	if err := Write(cfg, entry); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("expected a record for an allow with a warning: %v", err)
	}
	if !strings.Contains(string(data), "CUSTOS-CRED-005") {
		t.Fatalf("warning rule id missing from %s", data)
	}
}
