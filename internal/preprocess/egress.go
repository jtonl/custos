package preprocess

import (
	"context"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/jtonl/custos/internal/config"
	"github.com/jtonl/custos/internal/shell"
)

// EgressTarget represents a single outgoing git commit or gh publish command in a Bash invocation.
type EgressTarget struct {
	Kind              string `json:"kind"` // "commit" or "gh_body"
	TargetRepoOwner   string `json:"target_repo_owner,omitempty"`
	TargetRepoFull    string `json:"target_repo_full,omitempty"`
	TargetIsOwnRepo   bool   `json:"target_is_own_repo,omitempty"`
	Payload           string `json:"payload,omitempty"`
	StagedDiffPayload string `json:"staged_diff_payload,omitempty"`
}

// Egress holds repository-ownership and outgoing-payload context for egress_guard.
type Egress struct {
	FileInGitRepo     bool           `json:"file_in_git_repo,omitempty"`
	FileRepoError     string         `json:"file_repo_error,omitempty"` // why the file's repository is unknown
	FileRepoOwner     string         `json:"file_repo_owner,omitempty"`
	FileRepoFull      string         `json:"file_repo_full,omitempty"`
	FileIsOwnRepo     bool           `json:"file_is_own_repo,omitempty"`
	Kind              string         `json:"kind,omitempty"` // first target kind (compat)
	TargetRepoOwner   string         `json:"target_repo_owner,omitempty"`
	TargetRepoFull    string         `json:"target_repo_full,omitempty"`
	TargetIsOwnRepo   bool           `json:"target_is_own_repo,omitempty"`
	Payload           string         `json:"payload,omitempty"`
	StagedDiffPayload string         `json:"staged_diff_payload,omitempty"`
	Targets           []EgressTarget `json:"targets,omitempty"`
}

func buildEgress(ctx context.Context, ev Event, resolvedFile string, sh *shell.Analysis, cfg config.EgressGuardConfig) Egress {
	if !cfg.Enabled {
		return Egress{}
	}
	var e Egress

	// Layer 1: file write tools.
	if resolvedFile != "" && (ev.ToolName == "Edit" || ev.ToolName == "Write" || ev.ToolName == "MultiEdit" || ev.ToolName == "NotebookEdit") {
		root, err := findGitRepo(filepath.Dir(resolvedFile), false)
		if err == nil && root == "" {
			return e // not in a repository
		}
		if err == nil {
			root, err = gitRepoRoot(ctx, root)
		}
		if err != nil {
			e.FileRepoError = err.Error()
			return e
		}
		e.FileInGitRepo = true
		owner, repoFull := gitOriginRepo(ctx, root)
		e.FileRepoOwner = owner
		e.FileRepoFull = repoFull
		e.FileIsOwnRepo = isOwnPrivateRepo(owner, repoFull, cfg)
		return e
	}

	// Layer 2 & 3: inspect ALL git commit and gh PR/issue/release commands in the shell line.
	if ev.ToolName != "Bash" || sh == nil {
		return e
	}
	for _, cmd := range sh.Commands {
		if cmd.IsGit && cmd.GitOp == "commit" {
			dir := cmd.GitDir
			if dir == "" {
				dir = cmd.CWD
			}
			owner, repoFull := gitOriginRepo(ctx, dir)
			isOwn := isOwnPrivateRepo(owner, repoFull, cfg)
			t := EgressTarget{
				Kind:            "commit",
				TargetRepoOwner: owner,
				TargetRepoFull:  repoFull,
				TargetIsOwnRepo: isOwn,
				Payload:         extractFlagValues(cmd.Args, "-m", "--message"),
			}
			if !isOwn {
				t.StagedDiffPayload = gitStagedDiff(ctx, dir)
			}
			e.Targets = append(e.Targets, t)
			continue
		}
		if cmd.BaseName == "gh" && isGHPublishCmd(cmd.Args) {
			owner, repoFull := extractGHRepo(cmd.Args)
			if owner == "" {
				owner, repoFull = gitOriginRepo(ctx, cmd.CWD)
			}
			isOwn := isOwnPrivateRepo(owner, repoFull, cfg)
			t := EgressTarget{
				Kind:            "gh_body",
				TargetRepoOwner: owner,
				TargetRepoFull:  repoFull,
				TargetIsOwnRepo: isOwn,
				Payload:         extractFlagValues(cmd.Args, "-b", "--body", "-t", "--title", "-m", "--notes"),
			}
			e.Targets = append(e.Targets, t)
		}
	}

	// Populate legacy top-level fields from the first target for backwards compatibility.
	if len(e.Targets) > 0 {
		first := e.Targets[0]
		e.Kind = first.Kind
		e.TargetRepoOwner = first.TargetRepoOwner
		e.TargetRepoFull = first.TargetRepoFull
		e.TargetIsOwnRepo = first.TargetIsOwnRepo
		e.Payload = first.Payload
		e.StagedDiffPayload = first.StagedDiffPayload
	}
	return e
}

func isOwnPrivateRepo(owner, repoFull string, cfg config.EgressGuardConfig) bool {
	if isPublicRepo(repoFull, cfg.PublicRepos) {
		return false
	}
	return isOwnOwner(owner, cfg.OwnOwners)
}

func isPublicRepo(repoFull string, publicRepos []string) bool {
	if repoFull == "" || len(publicRepos) == 0 {
		return false
	}
	low := strings.ToLower(strings.TrimSpace(repoFull))
	for _, r := range publicRepos {
		if strings.ToLower(strings.TrimSpace(r)) == low {
			return true
		}
	}
	return false
}

func isOwnOwner(owner string, ownOwners []string) bool {
	if owner == "" {
		return false
	}
	low := strings.ToLower(owner)
	for _, o := range ownOwners {
		if strings.ToLower(o) == low {
			return true
		}
	}
	return false
}

func isGHPublishCmd(args []string) bool {
	if len(args) < 2 {
		return false
	}
	noun, verb := args[0], args[1]
	if noun != "pr" && noun != "issue" && noun != "release" {
		return false
	}
	return slices.Contains([]string{"create", "comment", "edit", "review"}, verb)
}

func extractGHRepo(args []string) (string, string) {
	val := extractFlagValues(args, "-R", "--repo")
	if val == "" {
		return "", ""
	}
	// Take first repo flag value, strip optional host prefix (github.com/owner/repo -> owner/repo).
	first := strings.TrimSuffix(strings.Fields(val)[0], ".git")
	parts := strings.Split(strings.Trim(first, "/"), "/")
	if len(parts) >= 2 {
		owner := parts[len(parts)-2]
		repo := parts[len(parts)-1]
		return owner, owner + "/" + repo
	}
	return "", ""
}

func extractFlagValues(args []string, flags ...string) string {
	flagSet := make(map[string]bool, len(flags))
	for _, f := range flags {
		flagSet[f] = true
	}
	var vals []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if flagSet[a] && i+1 < len(args) {
			vals = append(vals, args[i+1])
			i++
			continue
		}
		for _, f := range flags {
			if strings.HasPrefix(a, f+"=") {
				vals = append(vals, a[len(f)+1:])
				break
			}
		}
	}
	return strings.Join(vals, "\n")
}

func gitOriginRepo(ctx context.Context, dir string) (string, string) {
	if dir == "" {
		return "", ""
	}
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, "git", "-C", dir, "remote", "get-url", "origin").Output()
	if err != nil {
		return "", ""
	}
	return ParseRemoteRepo(strings.TrimSpace(string(out)))
}

// ParseRemoteOwner extracts the repository owner/organization from an SSH or HTTPS git remote URL.
func ParseRemoteOwner(remoteURL string) string {
	owner, _ := ParseRemoteRepo(remoteURL)
	return owner
}

// ParseRemoteRepo extracts the owner and "owner/repo" identifier from an SSH or HTTPS git remote URL.
func ParseRemoteRepo(remoteURL string) (string, string) {
	u := strings.TrimSpace(remoteURL)
	u = strings.TrimSuffix(u, ".git")
	if u == "" {
		return "", ""
	}
	var pathPart string
	// SCP-style SSH: git@github.com:owner/repo
	if !strings.Contains(u, "://") {
		if _, p, ok := strings.Cut(u, ":"); ok {
			pathPart = p
		} else {
			return "", ""
		}
	} else {
		// URL-style: https://github.com/owner/repo or ssh://git@github.com/owner/repo
		if _, rest, ok := strings.Cut(u, "://"); ok {
			if _, p, ok := strings.Cut(rest, "/"); ok {
				pathPart = p
			} else {
				return "", ""
			}
		}
	}
	parts := strings.Split(strings.Trim(pathPart, "/"), "/")
	if len(parts) >= 2 {
		owner := parts[len(parts)-2]
		repo := parts[len(parts)-1]
		return owner, owner + "/" + repo
	}
	return "", ""
}

func gitStagedDiff(ctx context.Context, dir string) string {
	if dir == "" {
		return ""
	}
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, "git", "-C", dir, "diff", "--cached", "--no-color")
	cmd.WaitDelay = gitWaitDelay
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	// Cap staged diff at 512 KiB to keep hook evaluation bounded.
	const maxBytes = 512 * 1024
	if len(out) > maxBytes {
		out = out[:maxBytes]
	}
	return string(out)
}
