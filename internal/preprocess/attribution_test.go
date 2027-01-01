package preprocess

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/jtonl/custos/internal/config"
)

const coAuthor = "Co-Authored-By: Claude <noreply@anthropic.com>"

func attributionConfig() config.Config {
	cfg := config.Default()
	cfg.GitGuard.BlockAttribution = true
	return cfg
}

func buildBash(cfg config.Config, cwd string, input map[string]any) Input {
	return Build(context.Background(), Event{HookEventName: "PreToolUse", ToolName: "Bash", CWD: cwd, ToolInput: input}, cfg)
}

func TestAttributionFromFiles(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	filler := strings.Repeat("a line of text\n", maxContentBytes/15+1)
	write("msg.txt", "Fix\r\n\r\n"+coAuthor+"\r\n")
	write("clean.txt", "Fix\n")
	write("sub/msg.txt", "Fix\n")
	write("sub/only.txt", "Fix\n\n🤖 Generated with [Claude Code](https://claude.com/claude-code)\n")
	write("early.txt", coAuthor+"\n"+filler)
	write("late.txt", filler+coAuthor+"\n")
	if err := os.Symlink("msg.txt", filepath.Join(dir, "link.txt")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "pipe"), 0o644); err != nil {
		t.Fatal(err)
	}

	hit := func(where, kind string) []Attribution {
		return []Attribution{{Command: "git commit", Where: where, Kind: kind}}
	}
	for _, tc := range []struct {
		command, workdir string
		want             []Attribution
	}{
		{"git commit -F msg.txt", "", hit("msg.txt", "Co-Authored-By")},
		{"git commit -F link.txt", "", hit("link.txt", "Co-Authored-By")},
		{"git commit -F clean.txt", "", nil},
		{"git commit -F msg.txt", "sub", nil},
		{"git commit -F only.txt", "sub", hit("only.txt", "Generated with/by")},
		{"git commit -F only.txt", "", nil},
		{"git commit -F early.txt", "", hit("early.txt", "Co-Authored-By")},
		{"git commit -F late.txt", "", nil}, // beyond the size cap
		{"git commit -F pipe", "", nil},
		{"git commit -F sub", "", nil},
		{"git commit -F missing.txt", "", nil},
		{"git commit -F msg.txt -F msg.txt", "", hit("msg.txt", "Co-Authored-By")},
	} {
		in := buildBash(attributionConfig(), dir, map[string]any{"command": tc.command, "workdir": tc.workdir})
		if !slices.Equal(in.Attribution, tc.want) {
			t.Errorf("%s in %q: got %+v, want %+v", tc.command, tc.workdir, in.Attribution, tc.want)
		}
		if doc, err := json.Marshal(in); err != nil || strings.Contains(string(doc), "noreply@") || strings.Contains(string(doc), "claude.com") {
			t.Errorf("%s: the policy input holds text from the file (error %v)", tc.command, err)
		}
	}
}

func TestAttributionFactHoldsNoText(t *testing.T) {
	in := buildBash(attributionConfig(), t.TempDir(), map[string]any{
		"command": "git commit -m 'Fix' -m 'Co-Authored-By: marker-one' -m 'Made by marker-two' -m 'Generated with Claude marker-three'",
	})
	doc, err := json.Marshal(in.Attribution)
	if err != nil {
		t.Fatal(err)
	}
	if len(in.Attribution) != 2 || strings.Contains(string(doc), "marker") {
		t.Errorf("got %s", doc)
	}
}

func TestAttributionConfiguration(t *testing.T) {
	input := map[string]any{"command": "git commit -m '" + coAuthor + "' -m 'Made-by: a robot'"}
	with := func(change func(*config.GitGuardConfig)) config.Config {
		cfg := attributionConfig()
		change(&cfg.GitGuard)
		return cfg
	}
	for name, tc := range map[string]struct {
		cfg  config.Config
		want []Attribution
	}{
		"default configuration": {config.Default(), nil},
		"git_guard disabled":    {with(func(g *config.GitGuardConfig) { g.Enabled = false }), nil},
		"no patterns":           {with(func(g *config.GitGuardConfig) { g.AttributionPatterns = nil }), nil},
		"own pattern": {
			with(func(g *config.GitGuardConfig) { g.AttributionPatterns = []string{"^made-by:"} }),
			[]Attribution{{Command: "git commit", Where: "message", Kind: "attribution"}},
		},
	} {
		if got := buildBash(tc.cfg, t.TempDir(), input).Attribution; !slices.Equal(got, tc.want) {
			t.Errorf("%s: got %+v, want %+v", name, got, tc.want)
		}
	}
	after := Event{HookEventName: "PostToolUse", ToolName: "Bash", CWD: t.TempDir(), ToolInput: input}
	if got := Build(context.Background(), after, attributionConfig()).Attribution; got != nil {
		t.Errorf("PostToolUse: got %+v", got)
	}
}
