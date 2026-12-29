package shell

import (
	"slices"
	"strings"
	"testing"
)

func find(a Analysis, base string) *Command {
	for i := range a.Commands {
		if a.Commands[i].BaseName == base {
			return &a.Commands[i]
		}
	}
	return nil
}

func TestAnalyzeWorkerFindsRealCommand(t *testing.T) {
	for _, src := range []string{
		"tool run x",
		"timeout 10 tool run x",
		"timeout -k 5 --signal KILL 10s tool run x",
		"nice -n 5 tool run x",
		"nice -10 tool run x",
		"nohup tool run x &",
		"env -u FOO A=1 tool run x",
		"command tool run x",
		"exec -a other tool run x",
		"sudo -u root env A=1 nice timeout 3 tool run x",
		"time tool run x",
		"xargs -n 1 tool run x",
		"sh -c 'tool run x'",
		`bash -lc "tool run x"`,
		"bash -euo pipefail -c 'tool run x'",
		"bash -oe pipefail -c 'tool run x'",
		"timeout 5 bash -c \"sh -c 'tool run x'\"",
		"/usr/local/bin/tool run x",
		`\tool run x`,
		`to"ol" run x`,
		`$'\x74ool' run x`,
		"{tool,run,x}",
		"echo $(tool run x)",
		"cat <(tool run x)",
		"export A=$(tool run x)",
		"if true; then :; else tool run x; fi",
		"f() { tool run x; }; f",
		"[[ -n $(tool run x) ]]",
		"cat <<EOF\n$(tool run x)\nEOF",
	} {
		a := AnalyzeWorker(src, "/w")
		if !a.Parsed {
			t.Errorf("%q: parse failed: %s", src, a.ParseError)
			continue
		}
		cmd := find(a, "tool")
		if cmd == nil || !slices.Equal(cmd.Args, []string{"run", "x"}) {
			t.Errorf("%q: tool run x not found in %+v", src, a.Commands)
		}
	}
}

func TestAnalyzeWorkerDynamic(t *testing.T) {
	for _, src := range []string{
		`eval "$x"`, "eval ls", `sh -c "$x"`, `bash -lc "ls $x"`,
		"echo ls | sh", "bash -s < f", "xargs sh -c", "xargs -I{} sh -c {}", "xargs -I % % x",
		"env -S 'ls -l'", `git "$x" origin`, "timeout 5 eval ls",
	} {
		a := AnalyzeWorker(src, "/w")
		if !slices.ContainsFunc(a.Commands, func(c Command) bool { return c.Dynamic != "" }) {
			t.Errorf("%q: expected a dynamic command, got %+v", src, a.Commands)
		}
	}
	for _, src := range []string{
		"bash run.sh", "bash --version", "command -v sh", `echo "$x"`, `git show "$x"`, "sh -c 'ls'", "[ -f x ]",
		"xargs -I{} sh -c 'echo {}'",
		`$x --flag`, `"$(printf ls) -l"`, `$S/run.sh`, `"$BIN" --version`, `S=/x; $S/tool arg`,
	} {
		for _, c := range AnalyzeWorker(src, "/w").Commands {
			if c.Dynamic != "" {
				t.Errorf("%q: unexpectedly dynamic: %s", src, c.Dynamic)
			}
		}
	}
	deep := "ls"
	for range maxScriptDepth + 1 {
		deep = "sh -c '" + strings.ReplaceAll(deep, "'", `'\''`) + "'"
	}
	a := AnalyzeWorker(deep, "/w")
	if last := a.Commands[len(a.Commands)-1]; last.Dynamic == "" {
		t.Errorf("deep nesting not reported: %+v", last)
	}
}

func TestAnalyzeWorkerEnvironmentChanges(t *testing.T) {
	names := func(a Analysis) (set, unset []string) {
		for _, c := range a.Commands {
			for _, as := range c.Assigns {
				set = append(set, as.Name+"="+as.Value)
			}
			unset = append(unset, c.Unsets...)
		}
		return set, unset
	}
	for _, tc := range []struct{ src, set, unset string }{
		{"V=0 ls", "V=0", ""},
		{"V=0", "V=0", ""},
		{"export V=0; ls", "V=0", ""},
		{`export "V=0"`, "V=0", ""},
		{"declare -x V=0", "V=0", ""},
		{"env V=0 ls", "V=0", ""},
		{"sh -c 'V=0 ls'", "V=0", ""},
		{"unset V", "", "V"},
		{"unset -v V", "", "V"},
		{"export -n V", "", "V"},
		{"env -u V ls", "", "V"},
		{"env -uV ls", "", "V"},
		{"env --unset=V ls", "", "V"},
	} {
		set, unset := names(AnalyzeWorker(tc.src, "/w"))
		if strings.Join(set, ",") != tc.set || strings.Join(unset, ",") != tc.unset {
			t.Errorf("%q: got set=%v unset=%v", tc.src, set, unset)
		}
	}
	for _, src := range []string{"env -i ls", "env - ls"} {
		if c := AnalyzeWorker(src, "/w").Commands[0]; !c.ClearsEnv || c.BaseName != "ls" {
			t.Errorf("%q: got %+v", src, c)
		}
	}
}

func TestAnalyzeWorkerNestedParseFailure(t *testing.T) {
	for _, src := range []string{"ls 'unterminated", `sh -c "if then"`} {
		if a := AnalyzeWorker(src, "/w"); a.Parsed || a.ParseError == "" {
			t.Errorf("%q: expected parse failure, got %+v", src, a)
		}
	}
}

// The rules that read Analyze must not start seeing through wrappers.
func TestAnalyzeIsUnchangedByWorkerParsing(t *testing.T) {
	a := Analyze("V=0 timeout 10 sh -c 'tool run'", "/w")
	if len(a.Commands) != 1 || a.Commands[0].BaseName != "timeout" || a.Commands[0].Assigns != nil {
		t.Fatalf("Analyze output changed: %+v", a.Commands)
	}
}

func TestAnalyzeWorkerExpandsAssignedValues(t *testing.T) {
	t.Setenv("HOME", "/h")
	t.Setenv("TMPDIR", "")
	for _, tc := range []struct {
		src, value, expanded string
		computed             bool
	}{
		{`V=$HOME/a`, "$HOME/a", "/h/a", false},
		{`V="${PWD}/a b"`, "${PWD}/a b", "/w/a b", false},
		{`V=~/a`, "~/a", "/h/a", false},
		{`export "V=$HOME/a"`, "/h/a", "/h/a", false},
		{`export "V=$HOME/$x"`, "$HOME/$x", "/h/${x}", false},
		{`V=$HOME/$x`, "$HOME/$x", "/h/${x}", false},
		{`V=$TMPDIR/a`, "$TMPDIR/a", "$TMPDIR/a", true},
		{`V=$IFS`, "$IFS", "$IFS", true},
		{`V=$1`, "$1", "$1", true},
		{`V=${x:-a}`, "${x:-a}", "${x:-a}", true},
		{`V=$(ls)`, "$(ls)", "$(ls)", true},
		{`V=<(ls)`, "<(ls)", "<(ls)", true},
	} {
		var got []Assign
		for _, c := range AnalyzeWorker(tc.src, "/w").Commands {
			got = append(got, c.Assigns...)
		}
		want := Assign{Name: "V", Value: tc.value, Expanded: tc.expanded, Computed: tc.computed}
		if len(got) != 1 || got[0] != want {
			t.Errorf("%q: got %+v, want %+v", tc.src, got, want)
		}
	}
}
