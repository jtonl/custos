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

func TestAnalyzeGitDirectory(t *testing.T) {
	home := t.TempDir()
	home, err := filepath.EvalSymlinks(home)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	for _, tc := range []struct {
		command  string
		dir      string // not compared when computed
		computed bool
	}{
		{"git commit", "/start", false},
		{"git -C sub -C deeper commit", "/start/sub/deeper", false},
		{"git -C '' commit", "/start", false},
		{`git -C '$W' commit`, "/start/$W", false},
		{"cd /a && git -C b commit", "/a/b", false},
		{`cd a\ b && git commit`, "/start/a b", false},
		{"if cd /a; then git commit; fi", "/a", false},
		{"while cd /a; do git commit; done", "/a", false},
		{"(cd $W); git commit", "/start", false},

		{"git -C $W commit", "", true},
		{`git -C "$W" commit`, "", true},
		{`git -C "${W}/x" commit`, "", true},
		{`git -C "${HOME:-/a}" commit`, "", true},
		{"git -C $(pwd) commit", "", true},
		{"git -C `pwd` commit", "", true},
		{"git -c a=b -C $W commit", "", true},
		{"git -C $W -C sub commit", "", true},
		{"cd $W && git commit", "", true},
		{"cd -P -- $W && git commit", "", true},
		{"cd -e $W && git commit", "", true},
		{"command cd $W && git commit", "", true},
		{"cd $W; cd sub; git commit", "", true},
		{`cd $W && cd "$PWD/x" && git commit`, "", true},
		{"cd $W && git -C sub commit", "", true},
		{"cd - && git commit", "", true},
		{"cd /a && cd - && git commit", "", true},
		{"if cd $W; then git commit; fi", "", true},

		// A cd in a condition applies to the body that its success leads to, and is uncertain elsewhere.
		{"if [ -d a ] && cd /a; then git commit; fi", "/a", false},
		{"if ! [ -d a ] && cd /a; then git commit; fi", "/a", false},
		{"if true; then :; elif cd /a; then git commit; fi", "/a", false},
		{"if cd /b; then :; elif cd /a; then git commit; fi", "/a", false},
		{"! cd /b; if cd /a; then git commit; fi", "/a", false},
		{"if cd /a; then :; else git commit; fi", "", true},
		{"if cd /a; then :; elif git commit; then :; fi", "", true},
		{"if cd /a; then :; elif true; then git commit; fi", "", true},
		{"if cd /a; then :; elif cd b; then git commit; fi", "", true},
		{"if cd /a; then :; fi; git commit", "", true},
		{"if cd /start; then :; fi; git commit", "", true},
		{"if [ -d a ] && cd /a; then :; fi; git commit", "", true},
		{"if true; then :; elif cd /a; then :; fi; git commit", "", true},
		{"if ! cd /a; then git commit; fi", "", true},
		{"if ! { cd /a; }; then git commit; fi", "", true},
		{"if ! cd /a && true; then git commit; fi", "", true},
		{"if if cd /a; then :; fi; then git commit; fi", "", true},
		{"{ if cd /a; then :; fi; } && git commit", "", true},
		{"while cd /a; do :; done; git commit", "", true},
		{"while ! cd /a; do git commit; done", "", true},
		{"until cd /a; do git commit; done", "", true},
		{"until ! cd /a; do git commit; done", "", true},
		{"until cd /a; do :; done; git commit", "", true},
		{"if cd /a; then :; fi; cd b; git commit", "", true},
		{"if cd /a; then :; fi; cd /b; git commit", "/b", false},
		{"if true; then :; else :; fi; git commit", "/start", false},
		{"while true; do :; done; git commit", "/start", false},
		{"if (cd /a); then :; fi; git commit", "/start", false},

		// A known directory after a computed one.
		{"cd $W && cd /a && git commit", "/a", false},
		{"cd $W && git -C /a commit", "/a", false},
		{"git -C $W -C /a commit", "/a", false},
		{"cd $W && cd && git commit", home, false},
		{"cd $W && cd ~/x && git commit", home + "/x", false},

		{"cd && git commit", home, false},
		{"cd ~ && git commit", home, false},
		{`cd "$HOME" && git commit`, home, false},
		{`git -C "$HOME/x" commit`, home + "/x", false},
		{`cd /a && git -C "$PWD/b" commit`, "/a/b", false},
	} {
		a := Analyze(tc.command, "/start")
		i := slices.IndexFunc(a.Commands, func(c Command) bool { return c.IsGit })
		if i < 0 {
			t.Errorf("%s: no git command in %+v", tc.command, a.Commands)
			continue
		}
		cmd := a.Commands[i]
		if cmd.GitOp != "commit" || cmd.GitDirComputed != tc.computed || (!tc.computed && cmd.GitDir != tc.dir) {
			t.Errorf("%s: got %q in %q, computed %t", tc.command, cmd.GitOp, cmd.GitDir, cmd.GitDirComputed)
		}
	}
}

func TestAnalyzeGitRepoInComputedDirectory(t *testing.T) {
	for _, tc := range []struct {
		command string
		want    GitRepo
	}{
		{"cd $W && git --git-dir=.git commit", GitRepo{Computed: true}},
		{"GIT_DIR=.git git -C $W commit", GitRepo{Computed: true}},
		{"cd $W && git --git-dir=/a/.git commit", GitRepo{Dir: "/a/.git"}},
		{"cd $W && git -C /a --git-dir=.git commit", GitRepo{Dir: "/a/.git"}},
	} {
		a := Analyze(tc.command, "/start")
		if got := a.Commands[len(a.Commands)-1].GitRepo; got == nil || *got != tc.want {
			t.Errorf("%s: got %+v, want %+v", tc.command, got, tc.want)
		}
	}
}

// TestAnalyzePathsAfterConditionalCD checks that paths outside the guarded body resolve against the
// directory before the statement.
func TestAnalyzePathsAfterConditionalCD(t *testing.T) {
	for _, tc := range []struct{ command, want string }{
		{"if cd /a; then rm f; fi", "/a/f"},
		{"while cd /a; do rm f; done", "/a/f"},
		{"if cd /a; then :; else rm f; fi", "/start/f"},
		{"if cd /a; then :; elif rm f; then :; fi", "/start/f"},
		{"if cd /a; then :; elif cd b; then rm f; fi", "/start/b/f"},
		{"if cd /a; then :; fi; rm f", "/start/f"},
		{"if cd /a; then :; fi; echo x > f", "/start/f"},
		{"if ! cd /a; then rm f; fi", "/start/f"},
		{"until cd /a; do rm f; done", "/start/f"},
		{"until cd /a; do :; done; rm f", "/start/f"},
		{"if test -d x && cd /a; then rm f; fi", "/a/f"},
		{"if cd /a && test -d x; then rm f; fi", "/a/f"},
		{"if builtin cd /a; then rm f; fi", "/a/f"},
		{"if cd /a || true; then rm f; fi", "/start/f"},
		{"if test -d x || cd /a; then rm f; fi", "/start/f"},
		{"if cd /a; true; then rm f; fi", "/start/f"},
		{"if cd /a | cat; then rm f; fi", "/start/f"},
		{"if (cd /a) && true; then rm f; fi", "/start/f"},
		{"while cd /a || true; do rm f; done", "/start/f"},
	} {
		a := Analyze(tc.command, "/start")
		if !slices.Contains(a.AllPaths, tc.want) || (tc.want != "/a/f" && slices.Contains(a.AllPaths, "/a/f")) {
			t.Errorf("%s: got %v, want %s", tc.command, a.AllPaths, tc.want)
		}
	}
}

// A condition that can hold without its cd leaves the directory of a commit in its body unknown.
func TestAnalyzeConditionThatDoesNotImplyCD(t *testing.T) {
	for _, tc := range []struct {
		command  string
		computed bool
	}{
		{"if cd /a; then git commit -m x; fi", false},
		{"if test -d x && cd /a; then git commit -m x; fi", false},
		{"while cd /a; do git commit -m x; done", false},
		{"if cd /a || true; then git commit -m x; fi", true},
		{"if command -- cd /a || true; then git commit -m x; fi", true},
		{"if builtin cd /a || true; then git commit -m x; fi", true},
		{"if command -- cd /a; then git commit -m x; fi", false},
		{"if test -d x || cd /a; then git commit -m x; fi", true},
		{"if cd /a; true; then git commit -m x; fi", true},
		{"if cd /a & true; then git commit -m x; fi", true},
		{"while cd /a || true; do git commit -m x; done", true},
	} {
		var got *Command
		a := Analyze(tc.command, "/start")
		for i := range a.Commands {
			if a.Commands[i].GitOp == "commit" {
				got = &a.Commands[i]
			}
		}
		if got == nil || got.GitDirComputed != tc.computed || (!tc.computed && got.GitDir != "/a") {
			t.Errorf("%s: got %+v, want computed %t", tc.command, got, tc.computed)
		}
	}
}
