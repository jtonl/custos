package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func runExplainCLI(t *testing.T, args ...string) string {
	t.Helper()
	var out, errBuf bytes.Buffer
	if code := run(append([]string{"explain"}, args...), strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("explain %v: exit %d: %s", args, code, errBuf.String())
	}
	return out.String()
}

func TestExplain(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfg, []byte(`{"worker_guard":{"enabled":true}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CUSTOS_WORKER_MODE", "1")
	t.Setenv("CUSTOS_WORKER_ROOT", dir)

	if out := runExplainCLI(t, "--config", cfg, "terraform plan"); !strings.Contains(out, "verdict: allow\n") || strings.Contains(out, "CUSTOS-") {
		t.Errorf("terraform plan: %s", out)
	}
	if out := runExplainCLI(t, "--config", cfg, "terraform apply"); !strings.Contains(out, "verdict: deny\n") || !strings.Contains(out, "[CUSTOS-WORK-002]") {
		t.Errorf("terraform apply: %s", out)
	}
	// A halt decides the verdict, and the weaker matches are still listed.
	out := runExplainCLI(t, "--config", cfg, "echo x > /etc/hosts")
	if !strings.Contains(out, "verdict: halt\n") || !strings.Contains(out, "[CUSTOS-PATH-001]") || !strings.Contains(out, "[CUSTOS-WORK-001]") {
		t.Errorf("redirect to a system path: %s", out)
	}

	extra := t.TempDir()
	target := filepath.Join(extra, "report.md")
	if out := runExplainCLI(t, "--config", cfg, "cat > "+target); !strings.Contains(out, "verdict: deny\n") || !strings.Contains(out, "[CUSTOS-WORK-001]") {
		t.Errorf("redirect outside extra roots: %s", out)
	}
	t.Setenv("CUSTOS_WORKER_EXTRA_ROOTS", extra)
	if out := runExplainCLI(t, "--config", cfg, "cat > "+target); !strings.Contains(out, "verdict: allow\n") || strings.Contains(out, "CUSTOS-") {
		t.Errorf("redirect inside CUSTOS_WORKER_EXTRA_ROOTS: %s", out)
	}
}

func TestExplainActionPrecedence(t *testing.T) {
	dir := t.TempDir()
	var policy strings.Builder
	policy.WriteString("package custos.policies.precedence\n\nimport rego.v1\n")
	actions := []string{"halt", "deny", "block", "ask", "warn"} // strictest first
	for _, a := range actions {
		policy.WriteString("\n" + a + ` contains {"rule_id": "T-` + a + `", "severity": "LOW", "reason": "r"} if {
	some arg in input.shell.commands[0].args
	arg == "` + a + "\"\n}\n")
	}
	if err := os.WriteFile(filepath.Join(dir, "p.rego"), []byte(policy.String()), 0o644); err != nil {
		t.Fatal(err)
	}

	hookAction := map[string]string{"halt": "halt", "deny": "deny", "block": "deny", "ask": "ask", "warn": "allow"}
	for i, want := range actions {
		// Every action from this one down matches; the strictest must win.
		out := runExplainCLI(t, "--policy-dir", dir, "--format", "json", "run "+strings.Join(actions[i:], " "))
		var e explanation
		if err := json.Unmarshal([]byte(out), &e); err != nil {
			t.Fatalf("invalid JSON %q: %v", out, err)
		}
		if e.Verdict != want || e.HookAction != hookAction[want] || len(e.Matches) != len(actions)-i {
			t.Errorf("%s: got %+v", want, e)
		}
		for j, m := range e.Matches {
			if m.Action != actions[i+j] || m.RuleID != "T-"+actions[i+j] || m.Reason != "r" {
				t.Errorf("%s: match %d is %+v", want, j, m)
			}
		}
	}
}

func TestExplainUsage(t *testing.T) {
	for _, args := range [][]string{{"explain"}, {"explain", "ls", "-l"}, {"explain", "--format", "claude", "ls"}} {
		var out, errBuf bytes.Buffer
		if code := run(args, strings.NewReader(""), &out, &errBuf); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
}
