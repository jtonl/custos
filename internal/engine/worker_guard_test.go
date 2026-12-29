package engine_test

import (
	"context"
	"path/filepath"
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
