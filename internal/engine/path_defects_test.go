package engine_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/jtonl/custos/internal/config"
)

// realTempDir returns a canonical temporary directory outside any git repository.
func realTempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestDestructiveCommandsOnRootAndSymlinkedHome(t *testing.T) {
	base := realTempDir(t)
	home := filepath.Join(base, "real", "user")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "home")
	if err := os.Symlink(filepath.Join(base, "real"), link); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", filepath.Join(link, "user"))
	cfg := config.Default()
	cfg.ProtectedPaths.Paths = []string{"~/.ssh/"}
	eng := newEngine(t)

	for _, tc := range []struct{ command, want string }{
		{"rm -rf /", "halt:CUSTOS-PATH-001"},
		{"rm -rf ~/", "halt:CUSTOS-PATH-001"},
		{"rm -rf ~", "halt:CUSTOS-PATH-001"},
		{"cd && rm -rf .", "halt:CUSTOS-PATH-001"},
		{"rm -rf " + link, "halt:CUSTOS-PATH-001"},
		{"rm -rf " + home, "halt:CUSTOS-PATH-001"},
		{"rm -rf ~/project", "allow"},
		{"rm -rf build", "allow"},
		{"ls /", "allow"},
	} {
		if got := describe(evaluate(t, eng, cfg, bashEvent(base, tc.command))); got != tc.want {
			t.Errorf("%s: got %s, want %s", tc.command, got, tc.want)
		}
	}

	t.Run("default paths", func(t *testing.T) {
		if got := describe(evaluate(t, eng, config.Default(), bashEvent(base, "rm -rf /"))); got != "halt:CUSTOS-PATH-001" {
			t.Errorf("rm -rf /: got %s", got)
		}
	})
	t.Run("hold directory", func(t *testing.T) {
		cfg := config.Default()
		cfg.ProtectedPaths.Enabled = false
		cfg.Holds.Enabled = true
		cfg.Holds.Dir = filepath.Join(base, "holds")
		if got := describe(evaluate(t, eng, cfg, bashEvent(base, "rm -rf /"))); got != "halt:CUSTOS-LOCK-001" {
			t.Errorf("rm -rf /: got %s", got)
		}
	})
}
