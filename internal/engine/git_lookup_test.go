package engine_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jtonl/custos/internal/config"
	"github.com/jtonl/custos/internal/engine"
	"github.com/jtonl/custos/internal/preprocess"
)

// newRepo creates a repository with one commit on branch.
func newRepo(t *testing.T, branch string) string {
	t.Helper()
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	dir := realTempDir(t)
	git(t, dir, "init", "-q", "-b", branch)
	git(t, dir, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "--allow-empty", "-m", "x")
	return dir
}

// evaluateNoGit evaluates ev with every git lookup failing: git does not start under a canceled
// context.
func evaluateNoGit(t *testing.T, eng *engine.Engine, cfg config.Config, ev preprocess.Event) engine.Verdict {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	v, err := eng.Evaluate(context.Background(), preprocess.Build(ctx, ev, cfg))
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	return v
}

func TestGitGuardBranchLookup(t *testing.T) {
	eng := newEngine(t)
	cfg := config.Default()
	disabled := config.Default()
	disabled.GitGuard.Enabled = false
	unprotected := config.Default()
	unprotected.GitGuard.ProtectedBranches = []string{}

	plain := realTempDir(t)
	onMain, onFeature := newRepo(t, "main"), newRepo(t, "feat/x")
	sameNameTag := newRepo(t, "main")
	git(t, sameNameTag, "tag", "main")
	detached := newRepo(t, "main")
	git(t, detached, "checkout", "-q", "--detach")
	unbornMain, unbornFeature := realTempDir(t), realTempDir(t)
	git(t, unbornMain, "init", "-q", "-b", "main")
	git(t, unbornFeature, "init", "-q", "-b", "feat/x")
	bare := realTempDir(t)
	git(t, bare, "init", "-q", "--bare", "-b", "main")
	corrupt := realTempDir(t)
	if err := os.Mkdir(filepath.Join(corrupt, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(plain, "link")
	if err := os.Symlink(onMain, link); err != nil {
		t.Fatal(err)
	}

	const halted, denied = "halt:CUSTOS-GIT-001", "deny:CUSTOS-GIT-001"
	for _, tc := range []struct {
		name, dir, command string
		cfg                config.Config
		want, wantNoGit    string // wantNoGit: with every lookup failing
	}{
		{"protected branch", onMain, "git commit -m x", cfg, halted, denied},
		{"merge", onMain, "git merge other", cfg, halted, denied},
		{"push", onMain, "git push", cfg, halted, denied},
		{"feature branch", onFeature, "git commit -m x", cfg, "allow", denied},
		{"git -C", onFeature, "git -C " + onMain + " commit -m x", cfg, halted, denied},
		{"tag named like the branch", sameNameTag, "git commit -m x", cfg, halted, denied},
		{"symlinked directory", link, "git commit -m x", cfg, halted, denied},
		{"directory not created yet", onMain, "mkdir a && cd a && git commit -m x", cfg, halted, denied},
		{"detached HEAD", detached, "git commit -m x", cfg, "allow", denied},
		{"no commits, protected", unbornMain, "git commit -m x", cfg, halted, denied},
		{"no commits, feature", unbornFeature, "git commit -m x", cfg, "allow", denied},
		{"bare repository", bare, "git push origin feat/x", cfg, halted, denied},
		{"corrupt repository", corrupt, "git commit -m x", cfg, denied, denied},
		{"no .git in any parent", plain, "git commit -m x", cfg, "allow", "allow"},
		{"other git command", onMain, "git status", cfg, "allow", "allow"},
		{"git add", onMain, "git add x", cfg, "allow", "allow"},
		{"git_guard disabled", onMain, "git commit -m x", disabled, "allow", "allow"},
		{"no protected branches", onMain, "git commit -m x", unprotected, "allow", "allow"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := describe(evaluate(t, eng, tc.cfg, bashEvent(tc.dir, tc.command))); got != tc.want {
				t.Errorf("got %s, want %s", got, tc.want)
			}
			if got := describe(evaluateNoGit(t, eng, tc.cfg, bashEvent(tc.dir, tc.command))); got != tc.wantNoGit {
				t.Errorf("failing lookups: got %s, want %s", got, tc.wantNoGit)
			}
		})
	}

	t.Run("the reason names the lookup", func(t *testing.T) {
		v := evaluateNoGit(t, eng, cfg, bashEvent(onMain, "git commit -m x"))
		if len(v.Decisions) != 1 || !strings.Contains(v.Decisions[0].Reason, "symbolic-ref") {
			t.Errorf("got %+v", v)
		}
	})
	t.Run("inherited GIT_DIR", func(t *testing.T) {
		t.Setenv("GIT_DIR", filepath.Join(onMain, ".git"))
		if got := describe(evaluate(t, eng, cfg, bashEvent(plain, "git commit -m x"))); got != halted {
			t.Errorf("got %s, want %s", got, halted)
		}
	})
}

// fakeGit puts a git that runs the given shell script first on PATH. $REAL_GIT is the real one.
func fakeGit(t *testing.T, script string) {
	t.Helper()
	realGit, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "git"), []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("REAL_GIT", realGit)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// TestGitGuardLookupExitOne covers lookups that exit 1, which is also how git symbolic-ref reports
// a detached HEAD.
func TestGitGuardLookupExitOne(t *testing.T) {
	eng := newEngine(t)
	plain, onMain, detached := realTempDir(t), newRepo(t, "main"), newRepo(t, "main")
	git(t, detached, "checkout", "-q", "--detach")

	const denied = "deny:CUSTOS-GIT-001"
	const symbolicRefFails = `case "$*" in *symbolic-ref*) exit 1;; esac; exec "$REAL_GIT" "$@"`
	for _, tc := range []struct{ name, script, dir, want string }{
		{"silent", "exit 1", onMain, denied},
		{"with a message", "echo broken >&2; exit 1", onMain, denied},
		{"only symbolic-ref fails", symbolicRefFails, onMain, denied},
		{"confirmation succeeds without an answer", `case "$*" in *symbolic-ref*) exit 1;; esac`, onMain, denied},
		{"detached, confirmation works", symbolicRefFails, detached, "allow"},
		{"detached, confirmation fails", "exit 1", detached, denied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fakeGit(t, tc.script)
			for _, op := range []string{"commit -m x", "merge other", "push"} {
				if got := describe(evaluate(t, eng, config.Default(), bashEvent(tc.dir, "git "+op))); got != tc.want {
					t.Errorf("git %s: got %s, want %s", op, got, tc.want)
				}
				command := "git --git-dir=" + filepath.Join(tc.dir, ".git") + " " + op
				if got := describe(evaluate(t, eng, config.Default(), bashEvent(plain, command))); got != tc.want {
					t.Errorf("%s: got %s, want %s", command, got, tc.want)
				}
			}
		})
	}
}

// TestGitGuardLookupTimeLimit runs a git whose child outlives it and holds its output open.
// gitGuardOnly is the default configuration without the staged-diff scan of credential_guard, for
// tests that count or time the git calls git_guard itself makes.
func gitGuardOnly() config.Config {
	cfg := config.Default()
	cfg.CredentialGuard.ContentDetection = false
	return cfg
}

func TestGitGuardLookupTimeLimit(t *testing.T) {
	eng := newEngine(t)
	onMain := newRepo(t, "main")
	fakeGit(t, "sleep 10 & wait")

	start := time.Now()
	got := describe(evaluate(t, eng, gitGuardOnly(), bashEvent(onMain, "git commit -m x")))
	if elapsed := time.Since(start); elapsed > 3500*time.Millisecond {
		t.Errorf("the lookup took %s", elapsed)
	}
	if want := "deny:CUSTOS-GIT-001"; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}

// TestGitLookupCount checks that only a detached HEAD costs a second lookup.
func TestGitLookupCount(t *testing.T) {
	eng := newEngine(t)
	plain, onMain, detached, unborn := realTempDir(t), newRepo(t, "main"), newRepo(t, "main"), realTempDir(t)
	git(t, detached, "checkout", "-q", "--detach")
	git(t, unborn, "init", "-q", "-b", "main")
	log := filepath.Join(plain, "log")
	t.Setenv("GIT_LOG", log)
	fakeGit(t, `echo x >>"$GIT_LOG"; exec "$REAL_GIT" "$@"`)

	for _, tc := range []struct {
		name, dir, want string
		lookups         int
	}{
		{"branch", onMain, "halt:CUSTOS-GIT-001", 1},
		{"no commits", unborn, "halt:CUSTOS-GIT-001", 1},
		{"detached", detached, "allow", 2},
	} {
		if err := os.WriteFile(log, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		command := "git --git-dir=" + filepath.Join(tc.dir, ".git") + " commit -m x"
		if got := describe(evaluate(t, eng, gitGuardOnly(), bashEvent(plain, command))); got != tc.want {
			t.Errorf("%s: got %s, want %s", tc.name, got, tc.want)
		}
		calls, err := os.ReadFile(log)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Count(string(calls), "x"); got != tc.lookups {
			t.Errorf("%s: %d lookups, want %d", tc.name, got, tc.lookups)
		}
	}
}

func TestGitGuardRepositoryOverride(t *testing.T) {
	eng := newEngine(t)
	cwd, onMain, onFeature := newRepo(t, "feat/cwd"), newRepo(t, "main"), newRepo(t, "feat/x")
	cwdMain := newRepo(t, "master")
	t.Setenv("HOME", onMain)

	const halted, denied = "halt:CUSTOS-GIT-001", "deny:CUSTOS-GIT-001"
	// @ stands for the target repository.
	for _, tc := range []struct{ command, onMain, onFeature string }{
		{"git --git-dir=@/.git --work-tree=@ commit -m x", halted, "allow"},
		{"git --git-dir @/.git --work-tree @ commit -m x", halted, "allow"},
		{`git "--git-dir=@/.git" merge other`, halted, "allow"},
		{`git --git\-dir=@/.git commit -m x`, halted, "allow"},
		{"git -C @ --git-dir=.git commit -m x", halted, "allow"},
		{"git --git-dir=.git -C @ push", halted, "allow"},
		{"GIT_DIR=@/.git git commit -m x", halted, "allow"},
		{"GIT_DIR=@/.git GIT_WORK_TREE=@ git commit -m x", halted, "allow"},
		{"env GIT_DIR=@/.git git commit -m x", halted, "allow"},
		{"env -i GIT_DIR=@/.git git commit -m x", halted, "allow"},
		{"echo $(GIT_DIR=@/.git git commit -m x)", halted, "allow"},
		{"git add . && git --git-dir=@/.git commit -m x", halted, "allow"},
		{"GIT_DIR=/nonexistent git --git-dir=@/.git commit -m x", halted, "allow"},
		{"GIT_DIR=@/.git git status", "allow", "allow"},
		// The option may drop the variable before git runs.
		{"GIT_DIR=@/.git env -u GIT_DIR git commit -m x", denied, denied},
		{"GIT_DIR=@/.git sudo git commit -m x", denied, denied},
	} {
		for repo, want := range map[string]string{onMain: tc.onMain, onFeature: tc.onFeature} {
			command := strings.ReplaceAll(tc.command, "@", repo)
			for _, dir := range []string{cwd, cwdMain} {
				if dir == cwdMain && strings.HasPrefix(command, "git add") {
					continue
				}
				if got := describe(evaluate(t, eng, config.Default(), bashEvent(dir, command))); got != want {
					t.Errorf("%s: got %s, want %s", command, got, want)
				}
			}
			if want == "allow" && !strings.Contains(command, "status") {
				if got := describe(evaluateNoGit(t, eng, config.Default(), bashEvent(cwd, command))); got != denied {
					t.Errorf("%s with failing lookups: got %s, want %s", command, got, denied)
				}
			}
		}
	}

	for _, tc := range []struct{ command, want string }{
		{`git --git-dir="$D" commit -m x`, denied},
		{`git --git-dir $(cat dir) commit -m x`, denied},
		{`GIT_DIR=$D git commit -m x`, denied},
		{`GIT_DIR+=x git commit -m x`, denied},
		{`env GIT_DIR="$D/.git" git push`, denied},
		{"git --git-dir=/nonexistent/.git commit -m x", denied},
		{"git --git-dir= commit -m x", denied},
		{`git --git-dir="$HOME/.git" commit -m x`, halted},
		{"GIT_DIR=~/.git git commit -m x", halted},
		{`git --git-dir="$D" status`, "allow"},
		{"git --work-tree=" + onMain + " commit -m x", "allow"},
		{"GIT_WORK_TREE=" + onMain + " git commit -m x", "allow"},
	} {
		if got := describe(evaluate(t, eng, config.Default(), bashEvent(cwd, tc.command))); got != tc.want {
			t.Errorf("%s: got %s, want %s", tc.command, got, tc.want)
		}
	}

	disabled := config.Default()
	disabled.GitGuard.Enabled = false
	if got := describe(evaluate(t, eng, disabled, bashEvent(cwd, `git --git-dir="$D" commit -m x`))); got != "allow" {
		t.Errorf("git_guard disabled: got %s", got)
	}
}

func TestEgressGuardRepositoryLookup(t *testing.T) {
	eng := newEngine(t)
	enabled := config.Default()
	enabled.EgressGuard.Enabled = true
	enabled.EgressGuard.OwnOwners = []string{"acme"}
	enabled.EgressGuard.PrivatePatterns = []string{"internal-notes/"}

	plain, noOrigin, own := realTempDir(t), newRepo(t, "feat/x"), newRepo(t, "feat/x")
	git(t, own, "remote", "add", "origin", "https://github.com/acme/app.git")
	corrupt, loop := realTempDir(t), realTempDir(t)
	if err := os.Mkdir(filepath.Join(corrupt, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	// A stat error other than "does not exist", which also applies to root.
	if err := os.Symlink(".git", filepath.Join(loop, ".git")); err != nil {
		t.Fatal(err)
	}

	write := func(tool, dir string) preprocess.Event {
		path := filepath.Join(dir, "new", "sub", "a.md")
		return preprocess.Event{HookEventName: "PreToolUse", ToolName: tool, CWD: dir, ToolInput: map[string]any{
			"file_path": path, "content": "see internal-notes/a.md", "new_string": "see internal-notes/a.md", "new_source": "see internal-notes/a.md",
			"edits": []any{map[string]any{"file_path": path, "new_string": "see internal-notes/a.md"}},
		}}
	}
	const denied = "deny:CUSTOS-EGRESS-001"
	for _, tc := range []struct{ name, dir, want, wantNoGit string }{
		{"no .git in any parent", plain, "allow", "allow"},
		{"own repository", own, "allow", denied},
		{"unresolved origin is not owned", noOrigin, denied, denied},
		{"corrupt repository", corrupt, denied, denied},
		{"stat error", loop, denied, denied},
	} {
		for _, tool := range []string{"Write", "Edit", "MultiEdit", "NotebookEdit"} {
			t.Run(tc.name+"/"+tool, func(t *testing.T) {
				if got := describe(evaluate(t, eng, enabled, write(tool, tc.dir))); got != tc.want {
					t.Errorf("got %s, want %s", got, tc.want)
				}
				v := evaluateNoGit(t, eng, enabled, write(tool, tc.dir))
				if got := describe(v); got != tc.wantNoGit {
					t.Errorf("failing lookups: got %s, want %s", got, tc.wantNoGit)
				}
				if tc.dir == own && !strings.Contains(v.Decisions[0].Reason, "rev-parse --show-toplevel") {
					t.Errorf("reason does not name the lookup: %+v", v)
				}
				if got := describe(evaluateNoGit(t, eng, config.Default(), write(tool, tc.dir))); got != "allow" {
					t.Errorf("egress_guard disabled: got %s", got)
				}
			})
		}
	}

	t.Run("dubious ownership", func(t *testing.T) {
		t.Setenv("GIT_TEST_ASSUME_DIFFERENT_OWNER", "1")
		if got := describe(evaluate(t, eng, enabled, write("Write", own))); got != denied {
			t.Errorf("write: got %s, want %s", got, denied)
		}
		if got := describe(evaluate(t, eng, config.Default(), bashEvent(own, "git commit -m x"))); got != "deny:CUSTOS-GIT-001" {
			t.Errorf("commit: got %s", got)
		}
	})
}

// countLookups logs the arguments of every git call and returns how many branch lookups and other
// calls ran since the last count.
func countLookups(t *testing.T) func() (branch, other int) {
	t.Helper()
	log := filepath.Join(t.TempDir(), "log")
	t.Setenv("GIT_LOG", log)
	fakeGit(t, `echo "$*" >>"$GIT_LOG"; exec "$REAL_GIT" "$@"`)
	return func() (branch, other int) {
		calls, err := os.ReadFile(log)
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		if err := os.WriteFile(log, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		branch = strings.Count(string(calls), "symbolic-ref")
		return branch, strings.Count(string(calls), "\n") - branch
	}
}

func TestGitGuardComputedDirectory(t *testing.T) {
	eng := newEngine(t)
	plain, onFeature, onMain := realTempDir(t), newRepo(t, "feat/x"), newRepo(t, "main")
	lookups := countLookups(t)

	const denied = "deny:CUSTOS-GIT-001"
	for _, tc := range []struct{ command, want string }{
		{"W=" + onMain + "; git -C $W commit -m x", denied},
		{`git -C "$W" push`, denied},
		{"cd $W && git commit -m x", denied},
		{`cd "$(pwd)/x" && git merge y`, denied},
		{"cd - && git commit -m x", denied},
		{"cd `pwd` && git commit -m x", denied},
		{"cd $W && git --git-dir=.git commit -m x", denied},
		{"cd $W && git status", "allow"},
		{"git -C $W log", "allow"},
		{"git -C $W add .", "allow"},
		{"cd $W && git add .", "allow"},
		{"cd $W && ls", "allow"},
	} {
		for name, dir := range map[string]string{"no repository": plain, "feature": onFeature, "main": onMain} {
			v := evaluate(t, eng, gitGuardOnly(), bashEvent(dir, tc.command))
			if got := describe(v); got != tc.want {
				t.Errorf("%s from %s: got %s, want %s", tc.command, name, got, tc.want)
			}
			for _, d := range v.Decisions {
				if !strings.Contains(d.Reason, "computed at run time") || strings.Contains(d.Reason, "main") || strings.Contains(d.Reason, "feat/x") {
					t.Errorf("%s from %s: reason %q", tc.command, name, d.Reason)
				}
			}
			if branch, other := lookups(); branch+other != 0 {
				t.Errorf("%s from %s: %d git calls", tc.command, name, branch+other)
			}
		}
	}

	t.Run("home directory", func(t *testing.T) {
		for home, want := range map[string]string{plain: "allow", onFeature: "allow", onMain: "halt:CUSTOS-GIT-001"} {
			t.Setenv("HOME", home)
			for _, command := range []string{"cd ~ && git commit -m x", "cd && git commit -m x", "cd $HOME && git commit -m x"} {
				for _, dir := range []string{plain, onFeature, onMain} {
					if got := describe(evaluate(t, eng, config.Default(), bashEvent(dir, command))); got != want {
						t.Errorf("%s: got %s, want %s", command, got, want)
					}
				}
			}
		}
	})
}

// TestConditionalCD covers a cd in a condition, which is certain only in the body it guards.
func TestConditionalCD(t *testing.T) {
	eng := newEngine(t)
	onFeature, onMain := newRepo(t, "feat/x"), newRepo(t, "main")

	const halted, denied, path = "halt:CUSTOS-GIT-001", "deny:CUSTOS-GIT-001", "halt:CUSTOS-PATH-001"
	for _, tc := range []struct{ dir, command, want string }{
		{onMain, "if cd " + onFeature + "; then git pull; else git commit -m x; fi", denied},
		{onMain, "if cd /nonexistent; then :; fi; git commit -m x", denied},
		{onMain, "until cd " + onFeature + "; do git commit -m x; done", denied},
		{onMain, "if ! cd /nonexistent; then git commit -m x; fi", denied},
		{onMain, "if cd " + onFeature + "; then git commit -m x; fi", "allow"},
		{onMain, "if cd " + onFeature + "; then git commit -m x; fi; git push", denied},
		{onMain, "if [ -d a ] && cd " + onFeature + "; then git commit -m x; fi", "allow"},
		{onMain, "if [ -d a ] && cd " + onFeature + "; then :; fi; git merge y", denied},
		{onMain, "if cd /nonexistent; then :; elif true; then git commit -m x; fi", denied},
		{onMain, "if false; then :; elif cd " + onFeature + "; then git commit -m x; fi", "allow"},
		{onMain, "if false; then :; elif cd " + onFeature + "; then :; else git commit -m x; fi", denied},
		{onMain, "if false; then :; elif cd " + onFeature + "; then :; fi; git commit -m x", denied},
		{onMain, "while cd " + onFeature + "; do git commit -m x; done", "allow"},
		{onMain, "while cd " + onFeature + "; do git commit -m x; done; git commit -m x", denied},
		{onMain, "if [ -d a ]; then :; fi; git commit -m x", halted},

		{onFeature, "if cd " + onMain + "; then :; fi; git commit -m x", denied},
		{onFeature, "if cd " + onMain + "; then :; else git commit -m x; fi", denied},
		{onFeature, "if cd " + onMain + "; then git commit -m x; fi", halted},
		{onFeature, "if cd " + onMain + " && cd " + onFeature + "; then :; fi; git commit -m x", denied},
		{onFeature, "if cd " + onMain + "; then git status; fi; git status", "allow"},
		{onFeature, "if [ -d a ]; then :; fi; git commit -m x", "allow"},

		{onMain, "cd /etc && if cd /nonexistent; then :; fi; rm hosts", path},
		{onMain, "cd /etc && if cd /nonexistent; then :; else rm hosts; fi", path},
		{onMain, "if cd /etc; then rm hosts; fi", path},
	} {
		v := evaluate(t, eng, config.Default(), bashEvent(tc.dir, tc.command))
		if got := describe(v); got != tc.want {
			t.Errorf("%s: got %s, want %s", tc.command, got, tc.want)
		}
		if tc.want == denied && !strings.Contains(v.Decisions[0].Reason, "computed at run time") {
			t.Errorf("%s: reason %q", tc.command, v.Decisions[0].Reason)
		}
	}
}

func TestGitGuardJudgesEveryCommand(t *testing.T) {
	eng := newEngine(t)
	plain, onMain := realTempDir(t), newRepo(t, "main")
	feature, feature2 := newRepo(t, "feat/x"), newRepo(t, "feat/y")
	worktree := filepath.Join(plain, "worktree")
	git(t, onMain, "worktree", "add", "-q", "-b", "feat/z", worktree)
	lookups := countLookups(t)

	const halted, denied = "halt:CUSTOS-GIT-001", "deny:CUSTOS-GIT-001"
	for _, tc := range []struct {
		dir, command, want string
		lookups            int
	}{
		{feature, "git add . && git -C " + onMain + " commit -m x", halted, 2},
		{feature, "git commit -m a && git -C " + onMain + " push", halted, 2},
		{feature, "git commit -m a && cd " + onMain + " && git merge y", halted, 2},
		{feature, "git commit -m a; git -C $W push", denied, 1},
		{onMain, "git -C " + feature + " commit -m x && git -C " + feature2 + " commit -m x", "allow", 2},
		{onMain, "git -C " + feature + " commit -m x && git commit -m x", halted, 2},
		{onMain, "git add . && git -C " + plain + " commit -m x", "allow", 1},
		{onMain, "git add . && git -C " + worktree + " commit -m x", "allow", 2},
		{worktree, "git add . && git -C " + onMain + " commit -m x", halted, 2},
		// One lookup per repository, however it is named.
		{feature, "git add . && git commit -m x && git push", "allow", 1},
		{feature, "mkdir -p a && git commit -m x && git -C a push", "allow", 1},
		{feature, "git commit -m x && git --git-dir=.git push", "allow", 1},
		{plain, "git -C " + feature + " commit -m x && cd " + feature + " && git push", "allow", 1},
	} {
		if got := describe(evaluate(t, eng, config.Default(), bashEvent(tc.dir, tc.command))); got != tc.want {
			t.Errorf("%s: got %s, want %s", tc.command, got, tc.want)
		}
		if branch, _ := lookups(); branch != tc.lookups {
			t.Errorf("%s: %d branch lookups, want %d", tc.command, branch, tc.lookups)
		}
	}
}

// TestGitSignals checks that the signals still describe the first command only.
func TestGitSignals(t *testing.T) {
	onMain, feature := newRepo(t, "main"), newRepo(t, "feat/x")
	for _, tc := range []struct{ command, branch, root string }{
		{"git add . && git -C " + onMain + " commit -m x", "feat/x", feature},
		{"git -C " + onMain + " push && git push", "main", onMain},
		{"git --git-dir=" + onMain + "/.git push && git push", "feat/x", feature},
		{"git status", "", ""},
	} {
		s := preprocess.Build(context.Background(), bashEvent(feature, tc.command), config.Default()).Signals
		if s.CurrentBranch != tc.branch || s.GitRepoRoot != tc.root || s.BranchError != "" {
			t.Errorf("%s: got %q in %q, error %q", tc.command, s.CurrentBranch, s.GitRepoRoot, s.BranchError)
		}
	}
}
