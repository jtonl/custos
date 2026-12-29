package preprocess

import (
	"context"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jtonl/custos/internal/shell"
)

// ContentHit names a secret format found in what a call writes or sends, and where. The matched
// value is never stored, so it reaches neither the policy input nor the audit log.
type ContentHit struct {
	Detector string `json:"detector"`
	Where    string `json:"where"`
}

// secretDetectors match formats that identify a secret on sight. Formats that need a guess, such
// as high-entropy strings, are left out so that a hit is rarely wrong. A detector runs only when
// one of its marks is present, which keeps large ordinary content cheap.
var secretDetectors = []struct {
	name  string
	marks []string
	re    *regexp.Regexp
}{
	{"private_key", []string{"PRIVATE KEY"}, regexp.MustCompile(`-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----`)},
	{"aws_access_key_id", []string{"AKIA", "ASIA"}, regexp.MustCompile(`\b(?:AKIA|ASIA)[A-Z0-9]{16}\b`)},
	{"github_token", []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"}, regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b`)},
	{"slack_token", []string{"xoxa-", "xoxb-", "xoxp-", "xoxr-", "xoxs-"}, regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{20,}\b`)},
	{"anthropic_api_key", []string{"sk-ant-"}, regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_-]{24,}`)},
	{"openai_api_key", []string{"sk-"}, regexp.MustCompile(`\bsk-(?:proj-)?[A-Za-z0-9]{20}[A-Za-z0-9_-]{20,}`)},
	{"stripe_live_key", []string{"sk_live_", "rk_live_"}, regexp.MustCompile(`\b[sr]k_live_[A-Za-z0-9]{20,}\b`)},
	{"google_api_key", []string{"AIza"}, regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)},
}

const maxContentBytes = 512 * 1024

// scanSecrets returns the names of the secret formats present in text.
func scanSecrets(text string) []string {
	if len(text) > maxContentBytes {
		text = text[:maxContentBytes]
	}
	var out []string
	for _, d := range secretDetectors {
		if !slices.ContainsFunc(d.marks, func(mark string) bool { return strings.Contains(text, mark) }) {
			continue
		}
		for _, m := range d.re.FindAllString(text, 8) {
			// Vendors document these placeholders; they are not secrets.
			if strings.Contains(m, "EXAMPLE") {
				continue
			}
			out = append(out, d.name)
			break
		}
	}
	return out
}

// contentHits scans what a call would write to a file, pass on a command line, or commit.
func contentHits(ctx context.Context, ev Event, sh *shell.Analysis) []ContentHit {
	var hits []ContentHit
	scan := func(text, where string) {
		for _, name := range scanSecrets(text) {
			h := ContentHit{Detector: name, Where: where}
			if !slices.Contains(hits, h) {
				hits = append(hits, h)
			}
		}
	}
	str := func(m map[string]any, key string) string {
		s, _ := m[key].(string)
		return s
	}

	switch ev.ToolName {
	case "Write", "Edit", "MultiEdit", "NotebookEdit":
		for _, key := range []string{"content", "new_string", "new_source"} {
			scan(str(ev.ToolInput, key), "file content")
		}
		if edits, ok := ev.ToolInput["edits"].([]any); ok {
			for _, item := range edits {
				if m, ok := item.(map[string]any); ok {
					scan(str(m, "new_string"), "file content")
				}
			}
		}
	case "Bash":
		scan(str(ev.ToolInput, "command"), "command line")
		if sh == nil {
			break
		}
		for _, cmd := range sh.Commands {
			// A commit in a directory computed at run time has no repository to read a diff from.
			if !cmd.IsGit || cmd.GitOp != "commit" || cmd.GitDirComputed {
				continue
			}
			dir := cmd.GitDir
			if dir == "" {
				dir = cmd.CWD
			}
			scan(addedLines(gitStagedDiff(ctx, dir)), "staged changes")
			if slices.ContainsFunc(cmd.GitFlags, func(f string) bool {
				return f == "--all" || (strings.HasPrefix(f, "-") && !strings.HasPrefix(f, "--") && strings.Contains(f, "a"))
			}) {
				scan(addedLines(gitWorkingDiff(ctx, dir)), "changes committed with -a")
			}
		}
	}
	return hits
}

// addedLines keeps the lines a diff adds, so that removing a secret is never refused.
func addedLines(diff string) string {
	var b strings.Builder
	for _, line := range strings.Split(diff, "\n") {
		if strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++") {
			b.WriteString(line)
			b.WriteByte('\n')
		}
	}
	return b.String()
}

func gitWorkingDiff(ctx context.Context, dir string) string {
	if dir == "" {
		return ""
	}
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, "git", "-C", dir, "diff", "--no-color")
	cmd.WaitDelay = gitWaitDelay
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	if len(out) > maxContentBytes {
		out = out[:maxContentBytes]
	}
	return string(out)
}
