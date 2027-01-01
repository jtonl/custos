package engine_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jtonl/custos/internal/config"
)

const (
	coAuthorLine  = "Co-Authored-By: Claude <noreply@anthropic.com>"
	generatedLine = "🤖 Generated with [Claude Code](https://claude.com/claude-code)"
)

// TestGitGuardAttribution runs each command once with an attribution line in place of LINE and once
// with an ordinary line there. Only the first may be denied.
func TestGitGuardAttribution(t *testing.T) {
	eng := newEngine(t)
	dir := realTempDir(t)
	mkdirs(t, filepath.Join(dir, "sub"))
	off := config.Default()
	off.GitGuard.BlockNoVerify = false // it takes an n in -m'text' for the option -n
	cfg := off
	cfg.GitGuard.BlockAttribution = true

	heredoc := "<<'EOF'\nFix the parser\n\nLINE\nEOF\n"
	for _, tc := range []struct{ command, where string }{
		{"git commit -m 'LINE'", "git commit, message"},
		{"git commit -m'LINE'", "git commit, message"},
		{"git commit -am 'LINE'", "git commit, message"},
		{"git commit --message='LINE'", "git commit, message"},
		{"git commit --message 'LINE'", "git commit, message"},
		{"git commit -m 'Fix the parser' -m 'LINE'", "git commit, message"},
		{"git commit -m 'Fix the parser\n\nLINE'", "git commit, message"},
		{"git commit -m \"Fix the parser\n\n  LINE\"", "git commit, message"},
		{"git commit -m $'Fix the parser\\n\\nLINE'", "git commit, message"},
		{"git commit --amend -m 'LINE'", "git commit, message"},
		{"git commit -m \"$(cat " + heredoc + ")\"", "git commit, message"},
		{"git add -A && git commit -m \"$(cat " + heredoc + ")\" && git push", "git commit, message"},
		{"git commit -F - " + heredoc, "git commit, message"},
		{"git commit -F- <<< 'LINE'", "git commit, message"},
		{"git commit --file=- " + heredoc, "git commit, message"},
		{"cat " + strings.Replace(heredoc, "\n", " | git commit -F -\n", 1), "git commit, message"},
		{"git commit -F msg.txt", "git commit, msg.txt"},
		{"git commit --file msg.txt", "git commit, msg.txt"},
		{"cd sub && git commit -F nested.txt", "git commit, nested.txt"},
		{"git -C sub commit -F nested.txt", "git commit, nested.txt"},
		{"cat > new.txt " + heredoc + "git commit -F new.txt", "git commit, new.txt"},
		{"cat > new.txt " + strings.Replace(heredoc, "\n", " && git commit --file=new.txt\n", 1), "git commit, new.txt"},
		{"git commit -m 'Fix the parser' --trailer 'LINE'", "git commit, trailer"},
		{"git merge topic -m 'LINE'", "git merge, message"},
		{"git merge --message='LINE' topic", "git merge, message"},
		{"git merge -F msg.txt topic", "git merge, msg.txt"},
		{"bash -c \"git commit -m 'LINE'\"", "git commit, message"},
		{"bash <<'OUTER'\ngit commit -m 'LINE'\nOUTER\n", "git commit, message"},
		{"gh pr create --title T --body 'LINE'", "gh pr create, body"},
		{"gh pr create --title T --body='LINE'", "gh pr create, body"},
		{"gh pr create -t T -b 'LINE'", "gh pr create, body"},
		{"gh pr create -t T --body \"$(cat " + heredoc + ")\"", "gh pr create, body"},
		{"gh pr create -t T --body-file - " + heredoc, "gh pr create, body"},
		{"gh pr create -t T -F msg.txt", "gh pr create, msg.txt"},
		{"cd sub && gh pr create -t T --body-file nested.txt", "gh pr create, nested.txt"},
		{"cat > new.txt " + heredoc + "gh pr create -t T --body-file new.txt", "gh pr create, new.txt"},
		{"gh pr edit 7 --body 'LINE'", "gh pr edit, body"},
		{"gh pr edit 7 --body-file=msg.txt", "gh pr edit, msg.txt"},
		{"gh pr merge 7 --squash --body 'LINE'", "gh pr merge, body"},
		{"gh pr merge 7 --squash -F msg.txt", "gh pr merge, msg.txt"},
		{"gh pr merge 7 --squash -t 'LINE'", "gh pr merge, subject"},
		{"gh pr merge 7 --squash --subject='LINE'", "gh pr merge, subject"},
	} {
		for line, kind := range map[string]string{
			coAuthorLine:                           "Co-Authored-By",
			generatedLine:                          "Generated with/by",
			"Deny Co-Authored-By lines in commits": "",
			"Drop the Generated with Claude lines": "",
		} {
			if strings.Contains(tc.command, "--trailer") && kind != "Co-Authored-By" {
				line, kind = "Reviewed-By: Jane <noreply@example.com>", ""
			}
			for name, text := range map[string]string{"msg.txt": line + "\n", "sub/nested.txt": "Fix\n\n" + line} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			command := strings.ReplaceAll(tc.command, "LINE", line)
			v := evaluate(t, eng, cfg, bashEvent(dir, command))
			if kind == "" {
				if v.Action != "allow" {
					t.Errorf("%s: got %s", command, describe(v))
				}
				continue
			}
			want := "Attribution lines are not permitted in commit messages and pull request texts (" + tc.where + ": " + kind +
				" line); remove the line and run the command again"
			if v.Action != "deny" || len(v.Decisions) != 1 || v.Decisions[0].RuleID != "CUSTOS-GIT-004" || v.Decisions[0].Reason != want {
				t.Errorf("%s:\n got %s\nwant %s", command, describe(v), want)
			}
			if v := evaluate(t, eng, off, bashEvent(dir, command)); v.Action != "allow" {
				t.Errorf("%s with the rule off: got %s", command, describe(v))
			}
		}
	}
}

func TestGitGuardAttributionAllows(t *testing.T) {
	eng := newEngine(t)
	dir := realTempDir(t)
	if err := os.WriteFile(filepath.Join(dir, "msg.txt"), []byte("Fix\n\n"+coAuthorLine+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.GitGuard.BlockAttribution = true

	for _, command := range []string{
		"git commit --amend --no-edit",
		"git commit",
		"git log --grep='" + coAuthorLine + "'",
		"git log -1 --format=%B | grep -i '^" + coAuthorLine + "'",
		"grep -rn '" + coAuthorLine + "' msg.txt",
		"echo '" + coAuthorLine + "'",
		"echo '" + coAuthorLine + "' && git commit -m 'Fix'",
		"cat msg.txt; git commit -m 'Fix'",
		"cat > notes.md <<'EOF'\n" + coAuthorLine + "\n" + generatedLine + "\nEOF\n",
		"cat > notes.md <<'EOF' && git add notes.md && git commit -m 'Add notes'\n" + coAuthorLine + "\nEOF\n",
		"gh pr view 7 --json body",
		"gh pr comment 7 --body '" + coAuthorLine + "'",
		"gh pr create -t 'Fix' -b 'Refuse the line Co-Authored-By: Claude'",
		// Not known before the command runs.
		"git commit -m \"$MESSAGE\"",
		"git commit -m \"$(./message.sh)\"",
		"git commit -F not-there.txt",
		"./message.sh > msg.txt && git commit -F msg.txt",
		// The line is taken out first.
		"sed -i '/^Co-Authored-By/d' msg.txt && git commit -F msg.txt",
		"echo 'Fix' > msg.txt && git commit -F msg.txt",
	} {
		if v := evaluate(t, eng, cfg, bashEvent(dir, command)); v.Action != "allow" {
			t.Errorf("%s: got %s", command, describe(v))
		}
	}

	for _, tool := range []string{"Write", "Edit"} {
		ev := fileEvent(tool, dir, "notes.md")
		ev.ToolInput["content"] = coAuthorLine
		if v := evaluate(t, eng, cfg, ev); v.Action != "allow" {
			t.Errorf("%s: got %s", tool, describe(v))
		}
	}
}
