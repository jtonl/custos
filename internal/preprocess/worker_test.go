package preprocess

import (
	"context"
	"os"
	"path/filepath"
	"slices"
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

func TestWorkerExtraRoots(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(dir, "root")
	realA := filepath.Join(dir, "real-a")
	linkA := filepath.Join(dir, "link-a")
	realB := filepath.Join(dir, "real-b")
	file := filepath.Join(dir, "file")
	home := filepath.Join(dir, "home")
	for _, d := range []string{root, realA, realB, home} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(realA, linkA); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("CUSTOS_WORKER_MODE", "1")
	t.Setenv("CUSTOS_WORKER_ROOT", root)
	t.Setenv("CUSTOS_WORKER_EXTRA_ROOTS", "")

	w := buildWorkerInput(t, true)
	if len(w.ExtraRoots) != 0 || len(w.RejectedExtraRoots) != 0 {
		t.Fatalf("empty extra roots: got accepted=%v rejected=%v", w.ExtraRoots, w.RejectedExtraRoots)
	}

	missing := filepath.Join(dir, "missing")
	t.Setenv("CUSTOS_WORKER_EXTRA_ROOTS", linkA+"::relative/dir:"+missing+":"+file+":/:"+home+":"+realB)
	w = buildWorkerInput(t, true)
	wantAccepted := []string{realA, realB}
	wantRejected := []string{"", "relative/dir", missing, file, "/", home}
	if !slices.Equal(w.ExtraRoots, wantAccepted) {
		t.Errorf("accepted: got %v, want %v", w.ExtraRoots, wantAccepted)
	}
	if !slices.Equal(w.RejectedExtraRoots, wantRejected) {
		t.Errorf("rejected: got %v, want %v", w.RejectedExtraRoots, wantRejected)
	}
}
