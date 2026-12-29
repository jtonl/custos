package shell

import (
	"fmt"
	"strings"
	"testing"
)

func TestCommandWrites(t *testing.T) {
	t.Setenv("HOME", "/home/u")
	for _, tc := range []struct{ src, want string }{
		{"echo x > out", "out"},
		{"echo x >> /o/f 2>&1", "/o/f"},
		{"echo x &> f", "f"},
		{"ls > /dev/null 2>/dev/stderr", ""},
		{"cat < in", ""},
		{"{ ls; } > f", "f"},
		{"while read l; do :; done > f", "f"},
		{`echo x > "$HOME/f"`, "/home/u/f"},
		{"echo x > ~/f", "/home/u/f"},
		{`echo x > "$f"`, ""},
		{"rm a -f b", "a b"},
		{"rm -rf a", "a/"},
		{"tee -a f /dev/stderr", "f"},
		{"touch -d now f", "f"},
		{"mkdir -m 700 -p d", "d"},
		{"chmod 600 f", "f"},
		{"chmod -x f", "f"},
		{"chmod -R u+w d", "d"},
		{"chown --reference=a f", "f"},
		{"sed s/a/b/ f", ""},
		{"sed -i s/a/b/ f", "f"},
		{"sed -Ei.bak -e s/a/b/ f", "f"},
		{"sed -e s/i/x/ f", ""},
		{"dd if=a of=b", "b"},
		{"cp a b", "b/[a]"},
		{"cp -t d x/a b", "d/[a b]"},
		{"mv a b", "a/ b/[a]"},
		{"ln -s /x/y", "./[y]"},
		{"install -m 644 a b", "b[a]"},
		{"install -d a b", "a b"},
		{"rsync -a src/ host:dst", ""},
		{"rsync -a src/ dst", "dst/[src]"},
		{"timeout 3 rm f", "f"},
		{"sh -c 'rm f'", "f"},
	} {
		var got []string
		for _, c := range AnalyzeWorker(tc.src, "/w").Commands {
			for _, w := range c.Writes {
				s := w.Target
				if w.Tree {
					s += "/"
				}
				if len(w.Names) > 0 {
					s += fmt.Sprint(w.Names)
				}
				got = append(got, s)
			}
		}
		if strings.Join(got, " ") != tc.want {
			t.Errorf("%q: got %q, want %q", tc.src, strings.Join(got, " "), tc.want)
		}
	}
}
