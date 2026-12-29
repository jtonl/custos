package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jtonl/custos/internal/shell"
)

// rig is one temporary configuration driven only through the real entry point.
type rig struct {
	t      *testing.T
	dir    string // resolved temporary directory
	config string
	holds  string
	audit  string
}

func newRig(t *testing.T) *rig {
	t.Helper()
	t.Setenv("CUSTOS_CONFIG", "")
	t.Setenv("CUSTOS_AUDIT_LOG", "")
	t.Setenv("CUSTOS_AUDIT_MODE", "")
	t.Setenv("CUSTOS_POLICY_DIR", "")
	t.Setenv("CUSTOS_FAIL_OPEN", "")
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{
		t:      t,
		dir:    dir,
		config: filepath.Join(dir, "conf", "custos.json"),
		holds:  filepath.Join(dir, "conf", "holds"),
		audit:  filepath.Join(dir, "log", "audit.jsonl"),
	}
	if err := os.MkdirAll(filepath.Dir(r.config), 0o700); err != nil {
		t.Fatal(err)
	}
	r.configure(map[string]any{"enabled": true, "sources": map[string]string{"mytool": "deny", "asker": "ask"}})
	return r
}

func (r *rig) configure(holds map[string]any) {
	r.t.Helper()
	b, err := json.Marshal(map[string]any{
		"holds":     holds,
		"audit_log": map[string]any{"enabled": true, "path": r.audit, "mode": "blocks"},
	})
	if err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(r.config, b, 0o600); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) hold(args ...string) (code int, stdout, stderr string) {
	r.t.Helper()
	var out, errBuf bytes.Buffer
	full := append([]string{"hold", args[0], "--config", r.config}, args[1:]...)
	code = run(full, strings.NewReader(""), &out, &errBuf)
	return code, out.String(), errBuf.String()
}

// place places a hold from mytool that must be accepted.
func (r *rig) place(id, action string, match ...string) {
	r.t.Helper()
	args := append([]string{"place", "--source", "mytool", "--id", id, "--action", action, "--reason", "because " + id, "--ttl", "1h"}, match...)
	if code, _, stderr := r.hold(args...); code != 0 {
		r.t.Fatalf("place %s: exit %d: %s", id, code, stderr)
	}
}

func (r *rig) release(id string) {
	r.t.Helper()
	if code, _, stderr := r.hold("release", "--id", id); code != 0 {
		r.t.Fatalf("release %s: exit %d: %s", id, code, stderr)
	}
}

type verdict struct {
	Action    string `json:"action"`
	Decisions []struct {
		RuleID string `json:"rule_id"`
		Reason string `json:"reason"`
		HoldID string `json:"hold_id"`
	} `json:"decisions"`
}

func (v verdict) rules() string {
	var ids []string
	for _, d := range v.Decisions {
		ids = append(ids, d.RuleID)
	}
	return strings.Join(ids, ",")
}

func (r *rig) raw(format, payload string) (int, string) {
	r.t.Helper()
	var out, errBuf bytes.Buffer
	code := run([]string{"eval", "--format", format, "--config", r.config}, strings.NewReader(payload), &out, &errBuf)
	return code, out.String()
}

func (r *rig) eval(session, tool string, input map[string]any) verdict {
	r.t.Helper()
	b, err := json.Marshal(map[string]any{
		"hook_event_name": "PreToolUse", "session_id": session, "tool_name": tool, "cwd": "/srv/work", "tool_input": input,
	})
	if err != nil {
		r.t.Fatal(err)
	}
	_, out := r.raw("generic", string(b))
	var v verdict
	if err := json.Unmarshal([]byte(out), &v); err != nil {
		r.t.Fatalf("verdict %q: %v", out, err)
	}
	return v
}

func (r *rig) bash(session, command string) verdict {
	r.t.Helper()
	return r.eval(session, "Bash", map[string]any{"command": command})
}

func (r *rig) auditLog() string {
	b, err := os.ReadFile(r.audit)
	if err != nil {
		return ""
	}
	return string(b)
}

func (r *rig) want(v verdict, action, rules string) {
	r.t.Helper()
	if v.Action != action || v.rules() != rules {
		r.t.Fatalf("verdict = %s [%s], want %s [%s]: %+v", v.Action, v.rules(), action, rules, v)
	}
}

func TestHoldMatching(t *testing.T) {
	bash := func(c string) map[string]any { return map[string]any{"command": c} }
	file := func(p string) map[string]any { return map[string]any{"file_path": p} }
	tests := []struct {
		name  string
		match []string
		tool  string
		input map[string]any
		want  bool
	}{
		{"no field applies to all", nil, "mcp__x__y", map[string]any{}, true},

		{"tool", []string{"--tool", "Edit"}, "Edit", file("/srv/a"), true},
		{"tool other", []string{"--tool", "Edit"}, "Write", file("/srv/a"), false},
		{"tool any of several", []string{"--tool", "Edit", "--tool", "Write"}, "Write", file("/srv/a"), true},
		{"mcp tool", []string{"--tool", "mcp__x__y"}, "mcp__x__y", map[string]any{}, true},

		{"command", []string{"--command", "terraform"}, "Bash", bash("cd /srv && terraform plan"), true},
		{"command by path", []string{"--command", "terraform"}, "Bash", bash("/usr/local/bin/terraform plan"), true},
		{"command nested", []string{"--command", "terraform"}, "Bash", bash("echo $(terraform output)"), true},
		{"command substring of another", []string{"--command", "terraform"}, "Bash", bash("terraform-docs ."), false},
		{"command in an argument", []string{"--command", "terraform"}, "Bash", bash("echo terraform"), false},
		{"command on a non-shell tool", []string{"--command", "terraform"}, "Edit", file("/srv/terraform"), false},
		{"subcommand", []string{"--command", "git push"}, "Bash", bash("git push origin feature"), true},
		{"subcommand after global flags", []string{"--command", "git push"}, "Bash", bash("git -C /srv/work -c a=b push"), true},
		{"subcommand other", []string{"--command", "git push"}, "Bash", bash("git status"), false},
		{"subcommand missing", []string{"--command", "git push"}, "Bash", bash("git"), false},
		{"subcommand later in the line", []string{"--command", "git push"}, "Bash", bash("git log push"), false},
		{"subcommand in prose", []string{"--command", "git push"}, "Bash", bash(`git tag -m "git push" v1`), false},
		{"non-git subcommand after a flag", []string{"--command", "terraform apply"}, "Bash", bash("terraform -chdir=infra apply"), true},
		{"non-git subcommand other", []string{"--command", "terraform apply"}, "Bash", bash("terraform -chdir=infra plan"), false},
		{"command any of several", []string{"--command", "make", "--command", "git push"}, "Bash", bash("git push"), true},

		{"path itself", []string{"--path", "/srv/app"}, "Read", file("/srv/app"), true},
		{"path inside", []string{"--path", "/srv/app"}, "Read", file("/srv/app/x/y"), true},
		{"path relative target", []string{"--path", "/srv/work"}, "Read", file("x"), true},
		{"path sibling with common prefix", []string{"--path", "/srv/app"}, "Read", file("/srv/app-old/x"), false},
		{"path parent", []string{"--path", "/srv/app/x"}, "Read", file("/srv/app"), false},
		{"path in shell", []string{"--path", "/srv/app"}, "Bash", bash("cat < /srv/app/x"), true},
		{"path in shell sibling", []string{"--path", "/srv/app"}, "Bash", bash("cat < /srv/app-old/x"), false},
		{"path in a later edit", []string{"--path", "/srv/app"}, "MultiEdit", map[string]any{"file_path": "/srv/b", "edits": []any{file("/srv/b"), file("/srv/app/c")}}, true},
		{"web url is not a path", []string{"--path", "/srv/work"}, "WebFetch", map[string]any{"url": "https://example.com/a"}, false},

		{"harness", []string{"--harness", "generic"}, "Read", file("/srv/a"), true},
		{"harness other", []string{"--harness", "codex"}, "Read", file("/srv/a"), false},
		{"session", []string{"--session", "s1"}, "Read", file("/srv/a"), true},
		{"session other", []string{"--session", "s2"}, "Read", file("/srv/a"), false},

		{"two fields, both match", []string{"--tool", "Edit", "--path", "/srv/app"}, "Edit", file("/srv/app/a"), true},
		{"two fields, first only", []string{"--tool", "Edit", "--path", "/srv/app"}, "Edit", file("/srv/b"), false},
		{"two fields, second only", []string{"--tool", "Edit", "--path", "/srv/app"}, "Read", file("/srv/app/a"), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t)
			r.want(r.eval("s1", tc.tool, tc.input), "allow", "")
			r.place("h", "deny", tc.match...)
			v := r.eval("s1", tc.tool, tc.input)
			if !tc.want {
				r.want(v, "allow", "")
				return
			}
			r.want(v, "deny", "CUSTOS-HOLD-001")
			if got := v.Decisions[0]; got.Reason != "Hold h from mytool: because h" || got.HoldID != "h" {
				t.Fatalf("decision = %+v", got)
			}
		})
	}
}

func TestHoldPathFollowsSymlink(t *testing.T) {
	r := newRig(t)
	target := filepath.Join(r.dir, "target")
	link := filepath.Join(r.dir, "link")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	r.place("h", "deny", "--path", target)
	r.want(r.eval("s1", "Read", map[string]any{"file_path": filepath.Join(link, "a")}), "deny", "CUSTOS-HOLD-001")
}

func TestHoldActions(t *testing.T) {
	r := newRig(t)
	r.place("asks", "ask", "--tool", "Bash")
	r.want(r.bash("s1", "ls"), "ask", "CUSTOS-HOLD-001")

	r.place("denies", "deny", "--command", "make")
	v := r.bash("s2", "make")
	r.want(v, "deny", "CUSTOS-HOLD-001")
	if v.Decisions[0].HoldID != "denies" {
		t.Fatalf("deny must beat ask: %+v", v)
	}
	// That ask was never shown, so it is still due.
	r.want(r.bash("s2", "ls"), "ask", "CUSTOS-HOLD-001")
}

// Verdicts of existing rules are the same with the feature off, on without holds, and with an ask hold.
func TestHoldsNeverWeakenExistingRules(t *testing.T) {
	r := newRig(t)
	calls := []struct {
		tool  string
		input map[string]any
	}{
		{"Read", map[string]any{"file_path": "/srv/app/.env"}},
		{"Bash", map[string]any{"command": "source ./.env"}},
		{"Write", map[string]any{"file_path": "/etc/hosts"}},
		{"Read", map[string]any{"file_path": "/srv/.custos/config.json"}},
		{"Bash", map[string]any{"command": "git push --no-verify origin feature"}},
		{"Bash", map[string]any{"command": "git add a.jsonl"}},
		{"Read", map[string]any{"file_path": "/srv/app/main.go"}},
		{"Bash", map[string]any{"command": "ls -la"}},
	}
	snapshot := func() []string {
		var out []string
		for i, c := range calls {
			out = append(out, fmt.Sprintf("%+v", r.eval(fmt.Sprintf("s%d", i), c.tool, c.input)))
		}
		return out
	}

	r.configure(map[string]any{"enabled": false})
	off := snapshot()
	r.configure(map[string]any{"enabled": true, "sources": map[string]string{"mytool": "deny"}})
	none := snapshot()
	r.place("everything", "ask")
	asked := snapshot()

	for i := range calls {
		if off[i] != none[i] {
			t.Errorf("call %d changed without holds: %s -> %s", i, off[i], none[i])
		}
		if strings.HasPrefix(off[i], "{Action:allow") {
			if !strings.HasPrefix(asked[i], "{Action:ask") {
				t.Errorf("call %d: want ask, got %s", i, asked[i])
			}
		} else if asked[i] != off[i] {
			t.Errorf("call %d weakened or changed by a hold: %s -> %s", i, off[i], asked[i])
		}
	}
}

func TestHoldAsksOncePerSession(t *testing.T) {
	r := newRig(t)
	r.place("one", "ask")
	r.want(r.bash("s1", "ls"), "ask", "CUSTOS-HOLD-001")
	r.want(r.bash("s1", "ls"), "allow", "")
	r.want(r.bash("s2", "ls"), "ask", "CUSTOS-HOLD-001")

	r.place("one", "ask") // same id
	r.want(r.bash("s1", "ls"), "allow", "")
	r.release("one")
	r.place("one", "ask")
	r.want(r.bash("s1", "ls"), "allow", "")

	r.place("two", "ask") // new id
	r.want(r.bash("s1", "ls"), "ask", "CUSTOS-HOLD-001")
	r.want(r.bash("s1", "ls"), "allow", "")

	r.want(r.bash("", "ls"), "ask", "CUSTOS-HOLD-001,CUSTOS-HOLD-001")
	r.want(r.bash("", "ls"), "ask", "CUSTOS-HOLD-001,CUSTOS-HOLD-001")

	r.place("one", "deny") // a marker does not affect deny
	r.want(r.bash("s1", "ls"), "deny", "CUSTOS-HOLD-001")
	r.want(r.bash("s1", "ls"), "deny", "CUSTOS-HOLD-001")
	r.release("one")

	r.place("three", "deny") // a denial is not an ask
	r.want(r.bash("s1", "ls"), "deny", "CUSTOS-HOLD-001")
	r.place("three", "ask")
	r.want(r.bash("s1", "ls"), "ask", "CUSTOS-HOLD-001")
}

func writeHoldFile(t *testing.T, r *rig, id, source, action string, created time.Time, ttl time.Duration) {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"schema": 1, "id": id, "source": source, "action": action, "reason": "r",
		"created_at": created, "expires_at": created.Add(ttl),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(r.holds, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.holds, id+".json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestHoldFilesAtEvaluation(t *testing.T) {
	now := time.Now()
	tests := []struct {
		name           string
		source, action string
		created        time.Time
		want           string
		wantAudit      string
	}{
		{"live", "mytool", "deny", now, "deny", ""},
		{"expired", "mytool", "deny", now.Add(-2 * time.Hour), "allow", ""},
		{"unlisted source", "stranger", "deny", now, "allow", "not listed"},
		{"ask-only source denies", "asker", "deny", now, "allow", "at most ask"},
		{"ask-only source asks", "asker", "ask", now, "ask", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t)
			writeHoldFile(t, r, "h", tc.source, tc.action, tc.created, time.Hour)
			if v := r.bash("s1", "ls"); v.Action != tc.want {
				t.Fatalf("action = %s, want %s", v.Action, tc.want)
			}
			failOpen := strings.Contains(r.auditLog(), `"fail_open":true`)
			if failOpen != (tc.wantAudit != "") || !strings.Contains(r.auditLog(), tc.wantAudit) {
				t.Fatalf("audit = %s, want %q", r.auditLog(), tc.wantAudit)
			}
		})
	}
}

func TestHoldsDisabled(t *testing.T) {
	r := newRig(t)
	r.place("h", "deny")
	r.want(r.bash("s1", "ls"), "deny", "CUSTOS-HOLD-001")

	r.configure(map[string]any{"enabled": false, "sources": map[string]string{"mytool": "deny"}})
	// A malformed file would be recorded if the directory were read.
	if err := os.WriteFile(filepath.Join(r.holds, "bad.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(r.audit)
	r.want(r.bash("s1", "ls"), "allow", "")
	if log := r.auditLog(); log != "" {
		t.Fatalf("holds were read while disabled: %s", log)
	}
	code, _, stderr := r.hold("place", "--source", "mytool", "--id", "x", "--action", "ask", "--reason", "r", "--ttl", "1m")
	if code != 1 || !strings.Contains(stderr, "disabled") {
		t.Fatalf("place while disabled: exit %d, %s", code, stderr)
	}
}

func TestAgentsCannotManageHolds(t *testing.T) {
	r := newRig(t)
	r.place("h", "ask", "--tool", "NoSuchTool")
	file := filepath.Join(r.holds, "h.json")

	denied := []string{
		"custos hold place --source mytool --id x --action ask --reason r --ttl 1m",
		"custos hold release --id h",
		"custos hold list",
		"/usr/local/bin/custos hold list --json",
		"cd /tmp && sudo custos hold release --id h",
		"echo $(custos hold list)",
		"bash -c 'custos hold release --id h'",
		"timeout 5 custos hold release --id h",
		"echo h | xargs custos hold release --id",
		"cat " + file,
		"ls " + r.holds,
		"cd " + r.holds + " && ls",
		"echo x > " + file,
		"rm -rf " + r.holds,
		"rm -rf " + filepath.Dir(r.holds),
		"mv " + r.dir + " /tmp/elsewhere",
	}
	for _, c := range denied {
		t.Run(c, func(t *testing.T) {
			if v := r.bash("s1", c); v.Action != "halt" || !strings.Contains(v.rules(), "CUSTOS-LOCK-001") {
				t.Fatalf("verdict = %+v, want halt by CUSTOS-LOCK-001", v)
			}
		})
	}
	for _, tool := range []string{"Read", "Write", "Edit", "Grep", "mcp__files__read"} {
		key := "file_path"
		if tool == "Grep" || strings.HasPrefix(tool, "mcp") {
			key = "path"
		}
		r.want(r.eval("s1", tool, map[string]any{key: file}), "halt", "CUSTOS-LOCK-001")
	}

	for _, c := range []string{
		"custos check",
		"custos fingerprint hold",
		`git commit -m "document custos hold place"`,
		"echo custos hold list",
		"bash -c 'custos check; echo hold'",
		"ls " + r.holds + "-other",
		"mv a.txt " + r.dir,
	} {
		t.Run("allowed: "+c, func(t *testing.T) {
			if v := r.bash("s1", c); v.Action != "allow" {
				t.Fatalf("verdict = %+v, want allow", v)
			}
		})
	}

	// The commands stay denied when holds are off or the lock rule is switched off.
	if err := os.WriteFile(r.config, []byte(`{"policy_lockdown":{"enabled":false}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	r.want(r.bash("s1", "custos hold list"), "halt", "CUSTOS-LOCK-001")
}

func TestHoldFailuresFailOpen(t *testing.T) {
	assertAudit := func(t *testing.T, r *rig, want string) {
		t.Helper()
		log := r.auditLog()
		if !strings.Contains(log, `"action":"error"`) || !strings.Contains(log, `"fail_open":true`) || !strings.Contains(log, want) {
			t.Fatalf("audit log lacks %q: %s", want, log)
		}
	}

	t.Run("unreadable directory", func(t *testing.T) {
		r := newRig(t)
		// A file in its place fails for every user, including root.
		if err := os.WriteFile(r.holds, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		r.want(r.bash("s1", "ls"), "allow", "")
		assertAudit(t, r, "read hold directory")
	})
	for name, data := range map[string]string{
		"malformed": "{",
		"oversized": strings.Repeat(" ", 17*1024),
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			r.place("good", "deny", "--command", "make")
			if err := os.WriteFile(filepath.Join(r.holds, "bad.json"), []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
			r.want(r.bash("s1", "ls"), "allow", "")
			r.want(r.bash("s1", "make"), "deny", "CUSTOS-HOLD-001")
			assertAudit(t, r, "bad.json")
		})
	}
	t.Run("unwritable marker", func(t *testing.T) {
		r := newRig(t)
		r.place("h", "ask")
		if err := os.WriteFile(filepath.Join(r.holds, "asked"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		r.want(r.bash("s1", "ls"), "ask", "CUSTOS-HOLD-001")
		r.want(r.bash("s1", "ls"), "ask", "CUSTOS-HOLD-001")
		assertAudit(t, r, "write ask marker")
	})
	t.Run("invalid hold options", func(t *testing.T) {
		r := newRig(t)
		r.configure(map[string]any{"enabled": true, "max_ttl": "soon"})
		r.want(r.bash("s1", "ls"), "allow", "")
		r.want(r.eval("s1", "Read", map[string]any{"file_path": "/srv/.env"}), "deny", "CUSTOS-CRED-001")
		assertAudit(t, r, "max_ttl")
		var out, errBuf bytes.Buffer
		if code := run([]string{"check", "--config", r.config}, strings.NewReader(""), &out, &errBuf); code != 1 {
			t.Fatalf("check must report invalid hold options, exit %d", code)
		}
	})
	t.Run("the rest stays fail-closed", func(t *testing.T) {
		r := newRig(t)
		if code, _ := r.raw("claude", "{bad json"); code != 2 {
			t.Fatalf("malformed event: exit %d, want 2", code)
		}
		if err := os.WriteFile(r.config, []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
		if code, _ := r.raw("claude", `{"tool_name":"Bash","tool_input":{"command":"ls"}}`); code != 2 {
			t.Fatalf("malformed config: exit %d, want 2", code)
		}
	})
}

func TestHoldEveryFormat(t *testing.T) {
	payloads := map[string]string{
		"claude":      `{"hook_event_name":"PreToolUse","session_id":"s1","tool_name":"Bash","cwd":"/srv","tool_input":{"command":"make"}}`,
		"codex":       `{"hook_event_name":"PreToolUse","session_id":"s1","tool_name":"exec_command","cwd":"/srv","tool_input":{"cmd":"make"}}`,
		"antigravity": `{"hookEventName":"PreToolUse","conversationId":"s1","cwd":"/srv","toolCall":{"name":"run_command","args":{"CommandLine":"make"}}}`,
		"copilot":     `{"sessionId":"s1","cwd":"/srv","toolName":"bash","toolArgs":"{\"command\":\"make\"}"}`,
		"generic":     `{"session_id":"s1","tool_name":"Bash","cwd":"/srv","tool_input":{"command":"make"}}`,
	}
	const reason = "[CUSTOS-HOLD-001] Hold h from mytool: because h"
	shape := func(format, action string) map[string]any {
		switch format {
		case "claude", "codex":
			return map[string]any{"hookSpecificOutput": map[string]any{
				"hookEventName": "PreToolUse", "permissionDecision": action, "permissionDecisionReason": reason,
			}}
		case "copilot":
			return map[string]any{"permissionDecision": action, "permissionDecisionReason": reason}
		case "antigravity":
			if action == "ask" {
				action = "force_ask"
			}
			return map[string]any{"decision": action, "reason": reason}
		default:
			severity := map[string]string{"ask": "MEDIUM", "deny": "HIGH"}[action]
			return map[string]any{"action": action, "decisions": []any{map[string]any{
				"rule_id": "CUSTOS-HOLD-001", "severity": severity, "reason": "Hold h from mytool: because h", "hold_id": "h",
			}}}
		}
	}
	for format, payload := range payloads {
		for _, action := range []string{"ask", "deny"} {
			t.Run(format+" "+action, func(t *testing.T) {
				r := newRig(t)
				_, allowed := r.raw(format, payload)
				r.place("h", action, "--harness", format, "--session", "s1", "--command", "make")
				code, out := r.raw(format, payload)
				wantCode := 0
				if format == "generic" && action == "deny" {
					wantCode = 2
				}
				var got map[string]any
				if err := json.Unmarshal([]byte(out), &got); err != nil {
					t.Fatalf("output %q: %v", out, err)
				}
				want := shape(format, action)
				if code != wantCode || fmt.Sprint(got) != fmt.Sprint(want) {
					t.Fatalf("exit %d, got %v\nwant exit %d, %v", code, got, wantCode, want)
				}
				_, second := r.raw(format, payload)
				if action == "ask" && second != allowed {
					t.Fatalf("second call = %q, want the allow output %q", second, allowed)
				}
				if action == "deny" && second != out {
					t.Fatalf("second call = %q, want %q", second, out)
				}
			})
		}
	}
}

func TestHoldCommandsEndToEnd(t *testing.T) {
	r := newRig(t)
	if code, out, _ := r.hold("list"); code != 0 || out != "no live holds\n" {
		t.Fatalf("empty list: exit %d, %q", code, out)
	}
	if code, out, _ := r.hold("list", "--json"); code != 0 || out != "[]\n" {
		t.Fatalf("empty JSON list: exit %d, %q", code, out)
	}

	r.place("h", "ask", "--command", "git push", "--tool", "Bash")
	r.place("h", "deny", "--command", "git push")
	_, out, _ := r.hold("list")
	if !strings.Contains(out, "mytool") || !strings.Contains(out, "deny") || !strings.Contains(out, "command=git push") || strings.Contains(out, "tool=Bash") {
		t.Fatalf("list after replace: %s", out)
	}
	_, out, _ = r.hold("list", "--json")
	var holds []map[string]any
	if err := json.Unmarshal([]byte(out), &holds); err != nil {
		t.Fatal(err)
	}
	if len(holds) != 1 || holds[0]["id"] != "h" || holds[0]["action"] != "deny" || holds[0]["schema"] != float64(1) {
		t.Fatalf("JSON list = %v", holds)
	}
	entries, err := os.ReadDir(r.holds)
	if err != nil || len(entries) != 1 {
		t.Fatalf("hold directory = %v, %v; want one file", entries, err)
	}

	r.release("h")
	r.release("h")
	r.want(r.bash("s1", "git push"), "allow", "")

	for _, bad := range [][]string{
		{"place", "--source", "mytool", "--id", "x", "--action", "deny", "--reason", "r"},                                  // no ttl
		{"place", "--source", "mytool", "--id", "x", "--action", "deny", "--reason", "r", "--ttl", "7h"},                   // over the maximum
		{"place", "--source", "mytool", "--id", "x", "--action", "deny", "--reason", "r", "--ttl", "1h", "--harness", "x"}, // unknown harness
		{"place", "--source", "mytool", "--id", "x", "--action", "deny", "--reason", "r", "--ttl", "1h", "--command", "git", "push"},
		{"release"},
		{"nonsense"},
	} {
		if code, _, stderr := r.hold(bad...); code == 0 || stderr == "" {
			t.Errorf("%v: exit %d, stderr %q; want a refusal", bad, code, stderr)
		}
	}
	if _, out, _ := r.hold("list"); out != "no live holds\n" {
		t.Fatalf("a refused hold was placed: %s", out)
	}
}

// Every custos hold command line shown to readers and agents must work as written.
func TestDocumentedHoldCommands(t *testing.T) {
	for _, path := range []string{"../../skills/custos-holds/SKILL.md", "../../docs/holds.md", "../../README.md"} {
		t.Run(filepath.Base(path), func(t *testing.T) {
			doc, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			r := newRig(t)
			seen := map[string]bool{}
			for _, block := range regexp.MustCompile("(?s)```bash\n(.*?)```").FindAllSubmatch(doc, -1) {
				if strings.HasPrefix(string(block[1]), "#!") {
					continue // the worked example is a script with its own variables
				}
				for _, cmd := range shell.Analyze(string(block[1]), r.dir).Commands {
					if cmd.BaseName != "custos" || len(cmd.Args) < 2 || cmd.Args[0] != "hold" {
						continue
					}
					seen[cmd.Args[1]] = true
					code, out, stderr := r.hold(cmd.Args[1:]...)
					if code != 0 || strings.Contains(out, "no such hold") {
						t.Errorf("%v: exit %d, %s%s", cmd.Args, code, out, stderr)
					}
				}
			}
			for _, sub := range []string{"place", "release", "list"} {
				if !seen[sub] {
					t.Errorf("no example of custos hold %s", sub)
				}
			}
		})
	}
}
