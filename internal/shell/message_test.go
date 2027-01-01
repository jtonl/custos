package shell

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// texts returns what Messages finds as "command/where=text", with files served from a map.
func texts(command, cwd string, files map[string]string) []string {
	out := []string{}
	for _, m := range Messages(command, cwd, func(path string) (string, bool) {
		text, ok := files[path]
		return text, ok
	}) {
		out = append(out, m.Command+"/"+m.Where+"="+m.Text)
	}
	return out
}

func TestMessages(t *testing.T) {
	cwd, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", "/tmpdir")
	if err := os.Mkdir(filepath.Join(cwd, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		filepath.Join(cwd, "msg.txt"):        "top\n",
		filepath.Join(cwd, "sub", "msg.txt"): "nested\n",
		"/tmpdir/msg.txt":                    "temporary\n",
	}
	heredoc := " <<'EOF'\nA\n\nB $x\nEOF\n"
	const body = "A\n\nB $x"

	for _, tc := range []struct {
		command string
		want    []string
	}{
		// Options that hold the text.
		{`git commit -m x`, []string{"git commit/message=x"}},
		{`git commit -mx`, []string{"git commit/message=x"}},
		{`git commit -am x`, []string{"git commit/message=x"}},
		{`git commit --message=x --message y`, []string{"git commit/message=x", "git commit/message=y"}},
		{`git commit -S -m x`, []string{"git commit/message=x"}},
		{`git commit -S0ABC -uno -m x`, []string{"git commit/message=x"}},
		{`git commit --author "A <a@b>" -m x -- -m y`, []string{"git commit/message=x"}},
		{`git commit --trailer "K: v" --trailer=K=v`, []string{"git commit/trailer=K: v", "git commit/trailer=K: v"}},
		{`git merge -m x topic`, []string{"git merge/message=x"}},
		{`git merge -s ours --message=x topic`, []string{"git merge/message=x"}},
		{`gh pr create -t T -b x`, []string{"gh pr create/body=x"}},
		{`gh pr new -b x`, []string{"gh pr create/body=x"}},
		{`gh pr create --title T --body=x`, []string{"gh pr create/body=x"}},
		{`gh -R o/r pr create -b=x`, []string{"gh pr create/body=x"}},
		{`gh pr edit 7 --body x`, []string{"gh pr edit/body=x"}},
		{`gh pr merge 7 -m -r -t S -b x`, []string{"gh pr merge/subject=S", "gh pr merge/body=x"}},
		{`gh pr merge 7 --subject=S --body x`, []string{"gh pr merge/subject=S", "gh pr merge/body=x"}},

		// Quotes, substitutions and variables.
		{`git commit -m $'a\nb' -m "a\nb"`, []string{"git commit/message=a\nb", `git commit/message=a\nb`}},
		{"git commit -m \"$(cat" + heredoc + ")\"", []string{"git commit/message=" + body}},
		{"git commit -m \"`cat" + heredoc + "`\"", []string{"git commit/message=" + body}},
		{"git commit -m \"Title\n\n$(cat" + heredoc + ")\"", []string{"git commit/message=Title\n\n" + body}},
		{`git commit -m "$(cat msg.txt)" -m "$(<msg.txt)"`, []string{"git commit/message=top", "git commit/message=top"}},
		{`git commit -m "$(printf '%s\n' a b)" -m "$(echo a; echo b)"`, []string{"git commit/message=a\nb", "git commit/message=a\nb"}},
		{`git commit -m "$(echo -e 'a\nb')" -m "$(echo 'a\nb')"`, []string{"git commit/message=a\nb", `git commit/message=a\nb`}},
		{"M=\"$(cat" + heredoc + ")\"\ngit commit -m \"$M\"", []string{"git commit/message=" + body}},
		{`M=a; M+=b; export N="$M"c; git commit -m "$N"`, []string{"git commit/message=abc"}},
		{`printf -v M 'a\nb'; git commit -m "$M"`, []string{"git commit/message=a\nb"}},

		// Standard input.
		{"git commit -F -" + heredoc, []string{"git commit/message=" + body + "\n"}},
		{"git commit -F- <<-EOF\n\tA\n\tB\n\tEOF\n", []string{"git commit/message=A\nB\n"}},
		{`git commit --file=- <<< x`, []string{"git commit/message=x\n"}},
		{"gh pr create --body-file -" + heredoc, []string{"gh pr create/body=" + body + "\n"}},
		{"cat <<'EOF' | git commit -F -\nA\nEOF\n", []string{"git commit/message=A\n"}},
		{`git commit -F - < msg.txt`, []string{"git commit/message=top\n"}},
		{`git commit -F <(echo x)`, []string{"git commit/a file written by the same command=x\n"}},

		// Files.
		{`git commit -F msg.txt`, []string{"git commit/msg.txt=top\n"}},
		{`git commit -qF msg.txt`, []string{"git commit/msg.txt=top\n"}},
		{`cd sub && git commit -F msg.txt`, []string{"git commit/msg.txt=nested\n"}},
		{`git -C sub commit -F msg.txt`, []string{"git commit/msg.txt=nested\n"}},
		{`git -c a.b=c -Csub commit -F msg.txt`, []string{"git commit/msg.txt=nested\n"}},
		{`env -C sub git commit -F msg.txt`, []string{"git commit/msg.txt=nested\n"}},
		{`(cd sub); git commit -F msg.txt`, []string{"git commit/msg.txt=top\n"}},
		{`gh pr create -F "$TMPDIR/msg.txt"`, []string{"gh pr create//tmpdir/msg.txt=temporary\n"}},
		{"cat > new.txt" + heredoc + "git commit -F new.txt", []string{"git commit/new.txt=" + body + "\n"}},
		{"cat <<'EOF' > new.txt && git commit -F new.txt\nA\nEOF\n", []string{"git commit/new.txt=A\n"}},
		{"cat > msg.txt" + heredoc + "git commit -F msg.txt", []string{"git commit/msg.txt=" + body + "\n"}},
		{"cat >> msg.txt" + heredoc + "git commit -F msg.txt", []string{"git commit/msg.txt=top\n" + body + "\n"}},
		{"tee new.txt" + heredoc + "git commit -F new.txt", []string{"git commit/new.txt=" + body + "\n"}},
		{"cat > sub/new.txt" + heredoc + "cd sub; git commit -F new.txt", []string{"git commit/new.txt=" + body + "\n"}},
		{"F=$(mktemp); cat > \"$F\"" + heredoc + "cd sub; gh pr create -F \"$F\"", []string{"gh pr create/a file written by the same command=" + body + "\n"}},
		{"{ echo a; echo b; } > new.txt; git commit -F new.txt", []string{"git commit/new.txt=a\nb\n"}},

		// Nested shells, wrappers and compound commands.
		{`bash -c "git commit -m x"`, []string{"git commit/message=x"}},
		{"bash <<'EOF'\ngit commit -m x\nEOF\n", []string{"git commit/message=x"}},
		{`cd sub; sh -c 'git commit -F msg.txt'`, []string{"git commit/msg.txt=nested\n"}},
		{`timeout 5 env A=b git commit -m x`, []string{"git commit/message=x"}},
		{`out=$(git commit -m x 2>&1); echo "$out"`, []string{"git commit/message=x"}},
		{`if git commit -m x; then gh pr create -b y; else gh pr create -b z; fi`, []string{"git commit/message=x", "gh pr create/body=y", "gh pr create/body=z"}},
		{`for i in 1; do git commit -m x; done; f() { git commit -m y; }`, []string{"git commit/message=x", "git commit/message=y"}},
		{`[[ -n "$(git commit -m x)" ]]`, []string{"git commit/message=x"}},

		// Commands that take no such text.
		{`git commit --amend --no-edit`, []string{}},
		{`git log --grep=x -m -F`, []string{}},
		{`git tag -m x`, []string{}},
		{`gh pr view 7 -b x`, []string{}},
		{`gh issue create -b x`, []string{}},
		{`echo git commit -m x`, []string{}},
		{`grep -m 1 x msg.txt`, []string{}},
		{"cat > notes.md" + heredoc, []string{}},
		{`git commit -m 'unclosed`, []string{}},
	} {
		if got := texts(tc.command, cwd, files); !slices.Equal(got, tc.want) {
			t.Errorf("%s:\n got %q\nwant %q", tc.command, got, tc.want)
		}
	}
}

// What is known only when the command runs must not show up as text, and must not hide the rest.
func TestMessagesUnknownText(t *testing.T) {
	cwd := t.TempDir()
	const secret = "MARK"
	files := map[string]string{filepath.Join(cwd, "msg.txt"): secret}
	if dir, err := filepath.EvalSymlinks(cwd); err == nil {
		files[filepath.Join(dir, "msg.txt")] = secret
	}
	for _, command := range []string{
		`git commit -m "$MARK"`,
		`git commit -m "${MARK:-MARK}"`,
		`git commit -m "$(git log -1 --format=MARK)"`,
		`git commit -F missing.txt`,
		`git commit -F "$F"`,
		`git commit -F -`,
		`cd "$D" && git commit -F msg.txt`,
		`git -C "$D" commit -F msg.txt`,
		`if true; then cd /; fi; git commit -F msg.txt`,
		// The file is not what it was.
		`sed -i /MARK/d msg.txt && git commit -F msg.txt`,
		`sed -i /MARK/d *.txt && git commit -F msg.txt`,
		"python3 - <<'EOF'\nopen('msg.txt', 'w').write('x')\nEOF\ngit commit -F msg.txt",
		`make message > msg.txt; git commit -F msg.txt`,
		`echo x > msg.txt; git commit -F msg.txt`,
		`echo x > msg.txt; git commit -m "$(cat msg.txt)"`,
		`grep -v MARK msg.txt > new.txt; git commit -F new.txt`,
		`F=$(mktemp); echo MARK > "$F"; sed -i /MARK/d "$F"; git commit -F "$F"`,
		// The variable may not be what it was.
		`M=MARK; M=x; git commit -m "$M"`,
		`[ -n "$A" ] && M=MARK; git commit -m "$M"`,
		`test -n "$A" || M=MARK; git commit -m "$M"`,
		`if [ -n "$A" ]; then M=MARK; fi; git commit -m "$M"`,
		`M=MARK; unset M; git commit -m "$M"`,
		`M=MARK; read -r M; git commit -m "$M"`,
		`M=MARK; for M in a b; do git commit -m "$M"; done`,
		`(M=MARK); git commit -m "$M"`,
		`M=MARK git commit -m "$M"`,
		`M=MARK; bash -c 'git commit -m "$M"'`,
		`echo MARK | xargs git commit -F -`,
		`echo MARK >&2 | git commit -F -`,
	} {
		for _, text := range texts(command, cwd, files) {
			if strings.Contains(text, secret) {
				t.Errorf("%s: got %q", command, text)
			}
		}
		if len(texts(command, cwd, files)) == 0 {
			t.Errorf("%s: the message was not found at all", command)
		}
	}

	got := texts("git commit -m \"Fix $A\n\nMARK: $B\"", cwd, nil)
	if len(got) != 1 || !strings.Contains(got[0], "\nMARK: ") {
		t.Errorf("text around unknown parts: got %q", got)
	}
}

// A short command line must not cost much more than it is long.
func TestMessagesAreBounded(t *testing.T) {
	double := "a=" + strings.Repeat("x", 1000) + strings.Repeat("; a=$a$a", 60)
	var vars strings.Builder
	for i := range 5000 {
		fmt.Fprintf(&vars, "v%d=1; ", i)
	}
	for name, command := range map[string]string{
		"doubled variable": double + `; git commit -m "$a"`,
		"repeated variable": "a=" + strings.Repeat("x", 100_000) + "; git commit -m \"" +
			strings.Repeat("$a", 20_000) + "\"",
		"repeated file":      strings.Repeat("git commit -F big.txt; ", 5000),
		"repeated long path": "a=" + strings.Repeat("a/", 2000) + "; cat " + strings.Repeat("$a ", 5000),
		"printf":             "printf '%9999999s' " + strings.Repeat("a ", 5000),
		"many branches":      vars.String() + strings.Repeat("false || :; ", 5000),
		"many statements":    double + strings.Repeat("; echo $a", 5000),
		"many mentions":      "x " + strings.Repeat("abcdefgh ", 10_000) + strings.Repeat("; cat f", 5000),
	} {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			total := 0
			for _, m := range Messages(command, t.TempDir(), func(string) (string, bool) { return strings.Repeat("y", 512*1024), true }) {
				total += len(m.Text)
			}
			if d := time.Since(start); total > 2*maxMessageWork || d > 5*time.Second {
				t.Errorf("%d bytes of text in %v", total, d)
			}
		})
	}
}
