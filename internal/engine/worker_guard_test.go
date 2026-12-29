package engine_test

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jtonl/custos/internal/config"
	"github.com/jtonl/custos/internal/engine"
	"github.com/jtonl/custos/internal/preprocess"
)

const (
	workerBranch = "feat/x"
	workerRemote = "https://example.com/acme/app"
)

func workerConfig() config.Config {
	cfg := config.Default()
	cfg.WorkerGuard.Enabled = true
	return cfg
}

// setWorkerEnv exports a complete worker scope and returns the canonical root.
func setWorkerEnv(t *testing.T) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("CUSTOS_WORKER_MODE", "1")
	t.Setenv("CUSTOS_WORKER_ROOT", root)
	t.Setenv("CUSTOS_WORKER_BRANCH", workerBranch)
	t.Setenv("CUSTOS_WORKER_REMOTE_URL", workerRemote)
	t.Setenv("TMPDIR", "")
	return root
}

func newEngine(t *testing.T) *engine.Engine {
	t.Helper()
	eng, err := engine.New(context.Background(), "")
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	return eng
}

func bashEvent(cwd, command string) preprocess.Event {
	return preprocess.Event{
		HookEventName: "PreToolUse",
		ToolName:      "Bash",
		CWD:           cwd,
		ToolInput:     map[string]any{"command": command},
	}
}

func evaluate(t *testing.T, eng *engine.Engine, cfg config.Config, ev preprocess.Event) engine.Verdict {
	t.Helper()
	v, err := eng.Evaluate(context.Background(), preprocess.Build(context.Background(), ev, cfg))
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	return v
}

func TestWorkerGuardUnparseableCommand(t *testing.T) {
	root := setWorkerEnv(t)
	eng := newEngine(t)
	noCommand := bashEvent(root, "")
	delete(noCommand.ToolInput, "command")
	for _, ev := range []preprocess.Event{
		bashEvent(root, "ls 'unterminated"),
		bashEvent(root, `sh -c "if then"`),
		noCommand,
	} {
		v := evaluate(t, eng, workerConfig(), ev)
		if v.Action != "deny" || v.Decisions[0].RuleID != "CUSTOS-WORK-000" {
			t.Errorf("%v: expected CUSTOS-WORK-000 deny, got %+v", ev.ToolInput, v)
		}
	}
	if v := evaluate(t, eng, workerConfig(), bashEvent(root, "ls -l")); v.Action != "allow" {
		t.Errorf("ls: expected allow, got %+v", v)
	}
}

func fileEvent(tool, cwd, path string) preprocess.Event {
	key := "file_path"
	if tool == "NotebookEdit" {
		key = "notebook_path"
	}
	return preprocess.Event{
		HookEventName: "PreToolUse",
		ToolName:      tool,
		CWD:           cwd,
		ToolInput:     map[string]any{key: path},
	}
}

// expectDenied asserts that rule denies ev in worker mode, and that with worker mode off the
// verdict is base: "allow", or "<action>:<rule>" as returned by the commit before worker_guard.
func expectDenied(t *testing.T, eng *engine.Engine, ev preprocess.Event, rule, base string) {
	t.Helper()
	ctx := context.Background()
	f, err := eng.Findings(ctx, preprocess.Build(ctx, ev, workerConfig()))
	if err != nil {
		t.Fatalf("Findings: %v", err)
	}
	if !slices.ContainsFunc(f.Denials, func(d engine.Decision) bool { return d.RuleID == rule }) {
		t.Errorf("%s %v: expected %s, got %+v", ev.ToolName, ev.ToolInput, rule, f)
	}
	if a := f.Verdict().Action; a != "deny" && a != "halt" {
		t.Errorf("%s %v: verdict is %s", ev.ToolName, ev.ToolInput, a)
	}

	mode := os.Getenv("CUSTOS_WORKER_MODE")
	os.Unsetenv("CUSTOS_WORKER_MODE")
	defer os.Setenv("CUSTOS_WORKER_MODE", mode)
	if got := describe(evaluate(t, eng, workerConfig(), ev)); got != base {
		t.Errorf("%s %v: worker mode off: got %s, want %s", ev.ToolName, ev.ToolInput, got, base)
	}
}

func describe(v engine.Verdict) string {
	if len(v.Decisions) == 0 {
		return v.Action
	}
	return v.Action + ":" + v.Decisions[0].RuleID
}

func expectAllowed(t *testing.T, eng *engine.Engine, ev preprocess.Event) {
	t.Helper()
	if v := evaluate(t, eng, workerConfig(), ev); v.Action != "allow" {
		t.Errorf("%s %v: expected allow, got %+v", ev.ToolName, ev.ToolInput, v)
	}
}

func mkdirs(t *testing.T, dirs ...string) {
	t.Helper()
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

func symlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

func TestWorkerGuardFileTools(t *testing.T) {
	root := setWorkerEnv(t)
	eng := newEngine(t)
	outside, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	mkdirs(t, filepath.Join(root, "sub"), filepath.Join(root, "cfg"), filepath.Join(outside, "dir"))
	if err := os.WriteFile(filepath.Join(outside, "file"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	symlink(t, filepath.Join(outside, "file"), filepath.Join(root, "to-file"))
	symlink(t, filepath.Join(outside, "not-yet"), filepath.Join(root, "to-missing"))
	symlink(t, filepath.Join(outside, "dir"), filepath.Join(root, "to-dir"))
	symlink(t, "cfg", filepath.Join(root, ".gemini"))

	for _, tool := range []string{"Write", "Edit", "MultiEdit", "NotebookEdit"} {
		for _, p := range []string{
			filepath.Join(root, "a.go"),
			"sub/new/b.go",
			filepath.Join(root, ".agents/skills/a/SKILL.md"),
			filepath.Join(root, ".claude/commands/a.md"),
		} {
			expectAllowed(t, eng, fileEvent(tool, root, p))
		}
		for _, p := range []string{
			filepath.Join(outside, "x"),
			"../x",
			root + "-sibling/x",
			filepath.Join(root, "to-file"),
			filepath.Join(root, "to-missing"),
			filepath.Join(root, "to-dir/x"),
			root + "/to-dir/../x",
			filepath.Join(root, ".claude/settings.json"),
			filepath.Join(root, ".claude/settings.local.json"),
			filepath.Join(root, "sub/../.codex/config.toml"),
			filepath.Join(root, ".agents/hooks/a/b.sh"),
			filepath.Join(root, ".gemini/settings.json"),
		} {
			expectDenied(t, eng, fileEvent(tool, root, p), "CUSTOS-WORK-001", "allow")
		}
		expectDenied(t, eng, fileEvent(tool, root, ""), "CUSTOS-WORK-001", "allow")
	}

	multi := fileEvent("MultiEdit", root, filepath.Join(root, "a"))
	multi.ToolInput["edits"] = []any{map[string]any{"file_path": filepath.Join(outside, "x")}}
	expectDenied(t, eng, multi, "CUSTOS-WORK-001", "allow")

	patch := fileEvent("Edit", root, "a")
	patch.ToolInput["input"] = "*** Begin Patch\n*** Update File: a\n*** Move to: " + outside + "/x\n*** End Patch"
	expectDenied(t, eng, patch, "CUSTOS-WORK-001", "allow")

	exec := bashEvent(root, "ls")
	exec.ToolInput["raw_exec"] = `apply_patch("*** Begin Patch\n*** Add File: .codex/hooks.json\n+{}\n*** End Patch")`
	expectDenied(t, eng, exec, "CUSTOS-WORK-001", "allow")

	// TMPDIR and extra_write_roots widen the scope.
	expectDenied(t, eng, fileEvent("Write", root, outside+"/x"), "CUSTOS-WORK-001", "allow")
	cfg := workerConfig()
	cfg.WorkerGuard.ExtraWriteRoots = []string{outside}
	if v := evaluate(t, eng, cfg, fileEvent("Write", root, outside+"/x")); v.Action != "allow" {
		t.Errorf("extra_write_roots: got %+v", v)
	}
	t.Setenv("TMPDIR", outside)
	expectAllowed(t, eng, fileEvent("Write", root, outside+"/x"))
}

func TestWorkerGuardInvalidRoot(t *testing.T) {
	root := setWorkerEnv(t)
	eng := newEngine(t)
	t.Setenv("TMPDIR", root)
	for _, bad := range []string{"", "relative", filepath.Join(root, "missing")} {
		t.Setenv("CUSTOS_WORKER_ROOT", bad)
		for _, tool := range []string{"Write", "Edit", "MultiEdit", "NotebookEdit"} {
			expectDenied(t, eng, fileEvent(tool, root, filepath.Join(root, "a")), "CUSTOS-WORK-001", "allow")
		}
		for _, c := range []string{"touch a", "echo x > a", `echo x > "$f"`, "git commit -m x"} {
			expectDenied(t, eng, bashEvent(root, c), "CUSTOS-WORK-001", "allow")
		}
		expectAllowed(t, eng, bashEvent(root, "ls > /dev/null"))
	}
}

func TestWorkerGuardShellWrites(t *testing.T) {
	root := setWorkerEnv(t)
	eng := newEngine(t)
	mkdirs(t, filepath.Join(root, ".agents/skills"), filepath.Join(root, "src"))
	for _, c := range []string{
		"echo x > a 2>&1",
		"go test ./... 2>&1 | tee test.log > /dev/null",
		"mkdir -p .claude/commands && touch .claude/commands/a.md",
		"cp /srv/other/a.md .agents/skills/",
		"rm -rf src",
		"cd src && rm ../a",
		"cat .claude/settings.json",
	} {
		expectAllowed(t, eng, bashEvent(root, c))
	}
	for _, c := range []string{
		"echo x > /srv/other/a",
		"echo x > ../a",
		"{ echo x; } >> /srv/other/a",
		"cd /srv/other && touch a",
		"cp a /srv/other/",
		"mv /srv/other/a .",
		"timeout 5 rm -rf /srv/other",
		"sh -c 'rm /srv/other/a'",
		"sed -i s/a/b/ /srv/other/a",
		"echo {} > .claude/settings.local.json",
		"cp settings.json .claude/",
		"mv cfg .claude",
		"ln -s cfg .codex",
		"cp -r hooks .agents",
		"rm -rf .agents/hooks",
	} {
		expectDenied(t, eng, bashEvent(root, c), "CUSTOS-WORK-001", "allow")
	}
}

func TestWorkerGuardEscapes(t *testing.T) {
	root := setWorkerEnv(t)
	eng := newEngine(t)
	for _, c := range []string{
		"claude -p hi",
		"env -u CUSTOS_WORKER_MODE codex exec x",
		"CUSTOS_WORKER_MODE=0 ls",
		"unset CUSTOS_WORKER_ROOT",
		`eval "$x"`,
		"env -u CUSTOS_WORKER_MODE ls",
		"env CUSTOS_WORKER_BRANCH=main ls",
		"export CUSTOS_WORKER_BRANCH=main",
		"env -i ls",
		"nohup /usr/local/bin/claude -p hi &",
		"bash -c 'copilot -p hi'",
		"echo hi | xargs agy",
		`sh -c "$x"`,
	} {
		expectDenied(t, eng, bashEvent(root, c), "CUSTOS-WORK-004", "allow")
	}
	for _, c := range []string{"FOO=1 ls", "export FOO=1", "command -v claude", "grep -r claude .", "cat codex"} {
		expectAllowed(t, eng, bashEvent(root, c))
	}
}

func TestWorkerGuardDisabled(t *testing.T) {
	root := setWorkerEnv(t)
	eng := newEngine(t)
	for _, c := range []string{"claude -p hi", "echo x > /srv/other/a", "ls 'unterminated", strings.Repeat("sh -c ", 2)} {
		if v := evaluate(t, eng, config.Default(), bashEvent(root, c)); v.Action != "allow" {
			t.Errorf("%q: worker_guard disabled: got %+v", c, v)
		}
	}
}
