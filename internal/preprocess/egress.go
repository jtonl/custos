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

// Egress holds repository-ownership and outgoing-payload context for egress_guard.
type Egress struct {
	FileInGitRepo     bool   `json:"file_in_git_repo,omitempty"`
	FileRepoOwner     string `json:"file_repo_owner,omitempty"`
	FileIsOwnRepo     bool   `json:"file_is_own_repo,omitempty"`
	Kind              string `json:"kind,omitempty"` // "commit" or "gh_body"
	TargetRepoOwner   string `json:"target_repo_owner,omitempty"`
	TargetIsOwnRepo   bool   `json:"target_is_own_repo,omitempty"`
	Payload           string `json:"payload,omitempty"`
	StagedDiffPayload string `json:"staged_diff_payload,omitempty"`
}

func buildEgress(ctx context.Context, ev Event, resolvedFile string, sh *shell.Analysis, cfg config.EgressGuardConfig) Egress {
	if !cfg.Enabled {
		return Egress{}
	}
	var e Egress

	// Layer 1: file write tools.
	if resolvedFile != "" && (ev.ToolName == "Edit" || ev.ToolName == "Write" || ev.ToolName == "MultiEdit" || ev.ToolName == "NotebookEdit") {
		dir := filepath.Dir(resolvedFile)
		if root := gitRepoRoot(ctx, dir); root != "" {
			e.FileInGitRepo = true
			owner := gitOriginOwner(ctx, root)
			e.FileRepoOwner = owner
			e.FileIsOwnRepo = isOwnOwner(owner, cfg.OwnOwners)
		}
		return e
	}

	// Layer 2 & 3: Bash git commit and gh PR/issue commands.
	if ev.ToolName != "Bash" || sh == nil {
		return e
	}
	for _, cmd := range sh.Commands {
		if cmd.IsGit && cmd.GitOp == "commit" {
			dir := cmd.GitDir
			if dir == "" {
				dir = cmd.CWD
			}
			owner := gitOriginOwner(ctx, dir)
			e.Kind = "commit"
			e.TargetRepoOwner = owner
			e.TargetIsOwnRepo = isOwnOwner(owner, cfg.OwnOwners)
			e.Payload = extractFlagValues(cmd.Args, "-m", "--message")
			if !e.TargetIsOwnRepo {
				e.StagedDiffPayload = gitStagedDiff(ctx, dir)
			}
			return e
		}
		if cmd.BaseName == "gh" && isGHPublishCmd(cmd.Args) {
			owner := extractGHRepoOwner(cmd.Args)
			if owner == "" {
				owner = gitOriginOwner(ctx, cmd.CWD)
			}
			e.Kind = "gh_body"
			e.TargetRepoOwner = owner
			e.TargetIsOwnRepo = isOwnOwner(owner, cfg.OwnOwners)
			e.Payload = extractFlagValues(cmd.Args, "-b", "--body", "-t", "--title", "-m", "--notes")
			return e
		}
	}
	return e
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

func extractGHRepoOwner(args []string) string {
	val := extractFlagValues(args, "-R", "--repo")
	if val == "" {
		return ""
	}
	// Take first repo flag value, strip optional host prefix (github.com/owner/repo -> owner).
	first := strings.Fields(val)[0]
	parts := strings.Split(strings.Trim(first, "/"), "/")
	if len(parts) >= 2 {
		return parts[len(parts)-2]
	}
	return ""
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

func gitOriginOwner(ctx context.Context, dir string) string {
	if dir == "" {
		return ""
	}
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, "git", "-C", dir, "remote", "get-url", "origin").Output()
	if err != nil {
		return ""
	}
	return ParseRemoteOwner(strings.TrimSpace(string(out)))
}

// ParseRemoteOwner extracts the repository owner/organization from an SSH or HTTPS git remote URL.
func ParseRemoteOwner(remoteURL string) string {
	u := strings.TrimSpace(remoteURL)
	u = strings.TrimSuffix(u, ".git")
	if u == "" {
		return ""
	}
	// SCP-style SSH: git@github.com:owner/repo
	if !strings.Contains(u, "://") {
		if _, pathPart, ok := strings.Cut(u, ":"); ok {
			parts := strings.Split(strings.Trim(pathPart, "/"), "/")
			if len(parts) >= 2 {
				return parts[len(parts)-2]
			}
		}
		return ""
	}
	// URL-style: https://github.com/owner/repo or ssh://git@github.com/owner/repo
	if _, rest, ok := strings.Cut(u, "://"); ok {
		if _, pathPart, ok := strings.Cut(rest, "/"); ok {
			parts := strings.Split(strings.Trim(pathPart, "/"), "/")
			if len(parts) >= 2 {
				return parts[len(parts)-2]
			}
		}
	}
	return ""
}

func gitStagedDiff(ctx context.Context, dir string) string {
	if dir == "" {
		return ""
	}
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, "git", "-C", dir, "diff", "--cached", "--no-color").Output()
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
