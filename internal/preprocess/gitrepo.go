package preprocess

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/jtonl/custos/internal/shell"
)

// findGitRepo returns the nearest directory at or above dir that holds a .git directory or file, or
// "" when there is none. With bare set, a bare repository counts as well. It does not run git,
// whose exit code cannot tell "not a repository" from a repository that git refuses to read. An
// error means that the walk could not tell.
func findGitRepo(dir string, bare bool) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", fmt.Errorf("find the repository of %s: %w", dir, err)
	}
	// Parents that do not exist yet are passed over like parents without a .git.
	for cur := ResolvePath("", abs); ; {
		_, err := os.Stat(filepath.Join(cur, ".git"))
		if err == nil || (bare && isBareRepo(cur)) {
			return cur, nil
		}
		if !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR) {
			return "", fmt.Errorf("find the repository of %s: %w", dir, err)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", nil
		}
		cur = parent
	}
}

func isBareRepo(dir string) bool {
	for _, name := range []string{"HEAD", "objects", "refs"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			return false
		}
	}
	return true
}

// resolveGitBranches looks up the branch behind the git commands in a, once per repository. The
// command that findGitMutation selects decides the signals. A commit, merge or push that they do not
// describe gets its own answer in GitRepo.
func resolveGitBranches(ctx context.Context, a *shell.Analysis, s *Signals) {
	lookups := branchLookups{}
	if cmd := findGitMutation(*a); cmd != nil {
		branch, dir, err := lookups.workDir(ctx, cmd)
		switch {
		case err != nil:
			s.BranchError = err.Error()
		case dir != "":
			s.CurrentBranch = branch
			s.GitRepoRoot, _ = gitRepoRoot(ctx, dir)
		}
	}

	for i := range a.Commands {
		cmd := &a.Commands[i]
		if cmd.GitOp != "commit" && cmd.GitOp != "merge" && cmd.GitOp != "push" {
			continue
		}
		repo := cmd.GitRepo
		if repo == nil {
			repo = &shell.GitRepo{Computed: cmd.GitDirComputed}
		}
		var err error
		switch {
		case cmd.GitRepo == nil:
			repo.Branch, _, err = lookups.workDir(ctx, cmd)
		case repo.Computed && cmd.GitDirComputed:
			err = errDirComputed
		case repo.Computed:
			err = errors.New("--git-dir or GIT_DIR is computed at runtime")
		default:
			repo.Branch, err = lookups.head(ctx, repo.Dir, "--git-dir="+repo.Dir)
		}
		if err != nil {
			repo.BranchError = err.Error()
		}
		if cmd.GitRepo == nil && repo.Branch == s.CurrentBranch && repo.BranchError == s.BranchError {
			continue
		}
		cmd.GitRepo = repo
	}
}

var errDirComputed = errors.New("the directory it acts on is computed at run time; name it literally")

// branchLookups holds the finished branch lookups of one tool call by git directory.
type branchLookups map[string]branchLookup

type branchLookup struct {
	branch string
	err    error
}

func (l branchLookups) head(ctx context.Context, gitDir string, repo ...string) (string, error) {
	r, ok := l[gitDir]
	if !ok {
		r.branch, r.err = gitHeadBranch(ctx, repo...)
		l[gitDir] = r
	}
	return r.branch, r.err
}

// workDir returns the branch of the repository around the directory cmd runs in, and a directory
// inside that repository, which is "" when there is none.
func (l branchLookups) workDir(ctx context.Context, cmd *shell.Command) (branch, dir string, err error) {
	if cmd.GitDirComputed {
		return "", "", errDirComputed
	}
	// A GIT_DIR inherited by the hook applies to the command too, wherever it runs.
	if gitDir, inherited := os.LookupEnv("GIT_DIR"); inherited {
		branch, err = l.head(ctx, ResolvePath(cmd.GitDir, gitDir), "-C", cmd.GitDir)
		return branch, cmd.GitDir, err
	}
	root, err := findGitRepo(cmd.GitDir, true)
	if err != nil || root == "" {
		return "", "", err
	}
	gitDir := root // a bare repository
	if _, err := os.Stat(filepath.Join(root, ".git")); err == nil {
		gitDir = ResolvePath(root, ".git")
	}
	branch, err = l.head(ctx, gitDir, "-C", root)
	return branch, root, err
}

// gitHeadBranch returns the branch checked out in the repository that the global git options
// select, including a branch without commits. It returns "" for a detached HEAD.
func gitHeadBranch(ctx context.Context, repo ...string) (string, error) {
	ref, err := gitOutput(ctx, append(repo, "symbolic-ref", "--quiet", "HEAD")...)
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 1 && gitHeadDetached(ctx, repo...) {
		return "", nil
	}
	return strings.TrimPrefix(ref, "refs/heads/"), err
}

// gitHeadDetached reports whether git confirms that HEAD names a commit and not a branch. Exit
// status 1 from symbolic-ref is not enough: a git that fails for another reason can exit 1 too.
func gitHeadDetached(ctx context.Context, repo ...string) bool {
	out, err := gitOutput(ctx, append(repo, "rev-parse", "HEAD^{commit}", "--symbolic-full-name", "HEAD")...)
	// The commit, then the full name of HEAD: refs/heads/<name> on a branch, HEAD when detached.
	lines := strings.Fields(out)
	return err == nil && len(lines) == 2 && lines[1] == "HEAD"
}

func gitRepoRoot(ctx context.Context, dir string) (string, error) {
	return gitOutput(ctx, "-C", dir, "rev-parse", "--show-toplevel")
}

// gitWaitDelay is how long a git call may outlive its limit when a child process keeps its output
// open.
const gitWaitDelay = 500 * time.Millisecond

// gitOutput runs one git lookup, limited to 2 s plus 500 ms for its output to close. Its error names
// the lookup.
func gitOutput(ctx context.Context, args ...string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, "git", args...)
	// Only git itself is killed at the limit; a child it started can keep the output open.
	cmd.WaitDelay = gitWaitDelay
	out, err := cmd.Output()
	if err == nil {
		return strings.TrimSpace(string(out)), nil
	}
	lookup := "git " + strings.Join(args, " ")
	if cctx.Err() != nil {
		return "", fmt.Errorf("%s did not finish: %w", lookup, cctx.Err())
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) && len(exit.Stderr) > 0 {
		msg, _, _ := strings.Cut(strings.TrimSpace(string(exit.Stderr)), "\n")
		return "", fmt.Errorf("%s failed: %w: %s", lookup, err, msg)
	}
	return "", fmt.Errorf("%s failed: %w", lookup, err)
}
