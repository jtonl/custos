package preprocess

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/jtonl/custos/internal/config"
)

func buildWorkerInput(t *testing.T, enabled bool) *Worker {
	t.Helper()
	cfg := config.Default()
	cfg.WorkerGuard.Enabled = enabled
	return Build(context.Background(), Event{
		HookEventName: "PreToolUse", ToolName: "Bash", CWD: "/", ToolInput: map[string]any{"command": "ls"},
	}, cfg).Worker
}

func TestWorkerEnvironmentCapture(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	real := filepath.Join(dir, "real")
	link := filepath.Join(dir, "link")
	file := filepath.Join(dir, "file")
	if err := os.Mkdir(real, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CUSTOS_WORKER_MODE", "1")
	t.Setenv("CUSTOS_WORKER_ROOT", link)
	t.Setenv("CUSTOS_WORKER_BRANCH", "feat/x")
	t.Setenv("CUSTOS_WORKER_REMOTE_URL", "https://example.com/o/r")

	w := buildWorkerInput(t, true)
	if w == nil || w.Root != real || w.RootError != "" || w.Branch != "feat/x" || w.RemoteURL != "https://example.com/o/r" {
		t.Fatalf("unexpected worker context: %+v", w)
	}

	for _, root := range []string{"", "relative/dir", filepath.Join(dir, "missing"), file} {
		t.Setenv("CUSTOS_WORKER_ROOT", root)
		if w := buildWorkerInput(t, true); w.Root != "" || w.RootError == "" {
			t.Errorf("root %q: expected a root error, got %+v", root, w)
		}
	}

	if w := buildWorkerInput(t, false); w != nil {
		t.Errorf("disabled worker_guard still captured %+v", w)
	}
	for _, mode := range []string{"", "0", "true"} {
		t.Setenv("CUSTOS_WORKER_MODE", mode)
		if w := buildWorkerInput(t, true); w != nil {
			t.Errorf("mode %q still captured %+v", mode, w)
		}
	}
}
