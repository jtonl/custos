package shell

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestAnalyzeBashAST(t *testing.T) {
	t.Run("source and dot commands", func(t *testing.T) {
		a := Analyze("source /home/app/.config/service/env", "/tmp")
		if !a.Parsed {
			t.Fatalf("expected parse success, got %s", a.ParseError)
		}
		if len(a.Commands) != 1 || !a.Commands[0].IsSource {
			t.Fatalf("expected source command, got %+v", a.Commands)
		}
		if a.Commands[0].SourceTarget != "/home/app/.config/service/env" {
			t.Fatalf("unexpected source target: %q", a.Commands[0].SourceTarget)
		}

		b := Analyze(". ./.env", "/work")
		if len(b.Commands) != 1 || !b.Commands[0].IsSource || b.Commands[0].SourceTarget != "/work/.env" {
			t.Fatalf("expected dot source /work/.env, got %+v", b.Commands)
		}
	})

	t.Run("git prose flags do not leak into git flags or paths", func(t *testing.T) {
		a := Analyze(`git commit -m "never pass --no-verify or -n or .env" && jq -nc '{}'`, "/repo")
		if !a.Parsed {
			t.Fatalf("parse failed: %s", a.ParseError)
		}
		if len(a.Commands) != 2 {
			t.Fatalf("expected 2 commands, got %d", len(a.Commands))
		}
		gitCmd := a.Commands[0]
		if !gitCmd.IsGit || gitCmd.GitOp != "commit" {
			t.Fatalf("expected git commit, got %+v", gitCmd)
		}
		if slices.Contains(gitCmd.GitFlags, "--no-verify") || slices.Contains(gitCmd.GitFlags, "-n") {
			t.Fatalf("prose leaked into git flags: %+v", gitCmd.GitFlags)
		}
		if slices.Contains(gitCmd.PathCandidates, ".env") {
			t.Fatalf("prose leaked into path candidates: %+v", gitCmd.PathCandidates)
		}
		// jq's -nc must belong to jq, not git.
		if a.Commands[1].BaseName != "jq" || a.Commands[1].IsGit {
			t.Fatalf("expected second command to be jq, got %+v", a.Commands[1])
		}
	})

	t.Run("git -C and cd chain track effective directory", func(t *testing.T) {
		a := Analyze("cd /tmp && git -C sub commit --no-verify -m 'msg'", "/start")
		if !a.Parsed {
			t.Fatalf("parse failed: %s", a.ParseError)
		}
		if len(a.Commands) != 2 {
			t.Fatalf("expected 2 commands, got %d", len(a.Commands))
		}
		gitCmd := a.Commands[1]
		if !gitCmd.IsGit || gitCmd.GitOp != "commit" {
			t.Fatalf("expected git commit, got %+v", gitCmd)
		}
		if !slices.Contains(gitCmd.GitFlags, "--no-verify") {
			t.Fatalf("expected --no-verify flag, got %+v", gitCmd.GitFlags)
		}
		if gitCmd.GitDir != "/tmp/sub" {
			t.Fatalf("expected GitDir /tmp/sub, got %q", gitCmd.GitDir)
		}
	})

	t.Run("nested command substitution inside double quotes is inspected", func(t *testing.T) {
		a := Analyze(`git commit -m "$(cat /home/app/.env)"`, "/repo")
		if !a.Parsed {
			t.Fatalf("parse failed: %s", a.ParseError)
		}
		foundCat := false
		for _, c := range a.Commands {
			if c.BaseName == "cat" && slices.Contains(c.PathCandidates, "/home/app/.env") {
				foundCat = true
			}
		}
		if !foundCat {
			t.Fatalf("expected nested cat of /home/app/.env to be detected, got %+v", a.Commands)
		}
	})

	t.Run("redirects and symlink creation", func(t *testing.T) {
		a := Analyze("echo bad > /etc/hosts && ln -sf /etc/passwd /tmp/p", "/tmp")
		if !a.Parsed {
			t.Fatalf("parse failed: %s", a.ParseError)
		}
		if len(a.Commands) != 2 {
			t.Fatalf("expected 2 commands, got %d", len(a.Commands))
		}
		if len(a.Commands[0].Redirects) != 1 || a.Commands[0].Redirects[0].Op != ">" || a.Commands[0].Redirects[0].Target != "/etc/hosts" {
			t.Fatalf("unexpected redirects: %+v", a.Commands[0].Redirects)
		}
		if !a.Commands[1].IsSymlink {
			t.Fatalf("expected ln -sf to set IsSymlink")
		}
	})

	t.Run("sudo and env wrappers are unwrapped", func(t *testing.T) {
		a := Analyze("sudo -u root env FOO=1 cat /app/credentials.json", "/app")
		if len(a.Commands) != 1 || a.Commands[0].BaseName != "cat" {
			t.Fatalf("expected unwrapped cat, got %+v", a.Commands)
		}
		if !slices.Contains(a.Commands[0].PathCandidates, "/app/credentials.json") {
			t.Fatalf("expected credentials.json path candidate, got %+v", a.Commands[0].PathCandidates)
		}
	})
}

func TestAnalyzeBareCDResolvesHome(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	home, link := filepath.Join(base, "real"), filepath.Join(base, "link")
	if err := os.Mkdir(home, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(home, link); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", link)
	for _, command := range []string{"cd && ls", "cd -- && ls", "cd ~ && ls"} {
		a := Analyze(command, "/start")
		if got := a.Commands[1].CWD; got != home {
			t.Errorf("%s: got %q, want %q", command, got, home)
		}
	}
}
