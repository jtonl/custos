package shell

import (
	"os"
	"path/filepath"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"
)

// maxScriptDepth bounds recursion into nested `sh -c` strings.
const maxScriptDepth = 8

// AnalyzeWorker parses a command for worker_guard. Unlike Analyze it removes every transparent
// wrapper, follows literal `sh -c` strings, marks commands it cannot determine as Dynamic, and
// records assignments, export and unset. It is a separate pass so that the rules which read
// Analyze see the same input whether or not worker mode is on.
func AnalyzeWorker(command, initialCWD string) Analysis {
	res := Analysis{
		Raw:             command,
		Parsed:          true,
		Commands:        []Command{},
		AllPaths:        []string{},
		AffectedParents: []string{},
	}
	if initialCWD == "" {
		initialCWD, _ = os.Getwd()
	}
	w := workerWalk{res: &res}
	w.script(command, initialCWD)
	return res
}

type workerWalk struct {
	res   *Analysis
	depth int
}

// word is one argv element. lit is false when its value depends on runtime expansion.
type word struct {
	s   string
	lit bool
}

func (w *workerWalk) script(src, cwd string) {
	file, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(src), "command")
	if err != nil {
		w.res.Parsed = false
		w.res.ParseError = err.Error()
		return
	}
	w.stmts(file.Stmts, cwd)
}

// stmts walks statements in order and returns the working directory after the last one.
func (w *workerWalk) stmts(list []*syntax.Stmt, cwd string) string {
	for _, st := range list {
		cwd = w.stmt(st, cwd)
	}
	return cwd
}

func (w *workerWalk) stmt(st *syntax.Stmt, cwd string) string {
	if st == nil {
		return cwd
	}
	for _, r := range st.Redirs {
		w.substitutions(r, cwd)
	}
	next := cwd
	switch x := st.Cmd.(type) {
	case *syntax.CallExpr:
		return w.call(x, st.Redirs, cwd)
	case *syntax.DeclClause:
		w.decl(x, st.Redirs, cwd)
		return cwd
	case *syntax.BinaryCmd:
		if x.Op == syntax.AndStmt || x.Op == syntax.OrStmt {
			next = w.stmt(x.Y, w.stmt(x.X, cwd))
		} else {
			w.stmt(x.X, cwd)
			w.stmt(x.Y, cwd)
		}
	case *syntax.Subshell:
		w.stmts(x.Stmts, cwd)
	case *syntax.Block:
		next = w.stmts(x.Stmts, cwd)
	case *syntax.IfClause:
		next = w.stmts(x.Cond, cwd)
		w.stmts(x.Then, next)
		if x.Else != nil {
			w.stmt(&syntax.Stmt{Cmd: x.Else}, next)
		}
	case *syntax.WhileClause:
		next = w.stmts(x.Cond, cwd)
		w.stmts(x.Do, next)
	case *syntax.ForClause:
		if x.Loop != nil {
			w.substitutions(x.Loop, cwd)
		}
		w.stmts(x.Do, cwd)
	case *syntax.CaseClause:
		w.substitutions(x.Word, cwd)
		for _, item := range x.Items {
			w.stmts(item.Stmts, cwd)
		}
	case *syntax.FuncDecl:
		w.stmt(x.Body, cwd)
	case *syntax.TimeClause:
		next = w.stmt(x.Stmt, cwd)
	case *syntax.CoprocClause:
		w.stmt(x.Stmt, cwd)
	case nil:
	default:
		w.substitutions(x, cwd)
	}
	if len(st.Redirs) > 0 {
		w.emit(w.newCommand(nil, st.Redirs, cwd))
	}
	return next
}

// substitutions visits the statements nested anywhere inside node, such as $(...) and <(...).
func (w *workerWalk) substitutions(node syntax.Node, cwd string) {
	syntax.Walk(node, func(n syntax.Node) bool {
		if st, ok := n.(*syntax.Stmt); ok {
			w.stmt(st, cwd)
			return false
		}
		return true
	})
}

func (w *workerWalk) emit(cmd Command) {
	w.res.Commands = append(w.res.Commands, cmd)
}

func (w *workerWalk) call(x *syntax.CallExpr, redirs []*syntax.Redirect, cwd string) string {
	var prefix Command
	for _, as := range x.Assigns {
		w.substitutions(as, cwd)
		if as.Name != nil {
			prefix.Assigns = append(prefix.Assigns, newAssign(as.Name.Value, as.Value, cwd))
		}
	}
	var argv []word
	for _, a := range x.Args {
		w.substitutions(a, cwd)
		argv = append(argv, expandWord(a, cwd)...)
	}

	prefix.CWD = cwd
	argv, repl := unwrapWorker(argv, &prefix)
	cmd := w.newCommand(argv, redirs, prefix.CWD)
	cmd.Assigns = prefix.Assigns
	cmd.Unsets = append(prefix.Unsets, cmd.Unsets...)
	cmd.ClearsEnv = prefix.ClearsEnv
	cmd.Wrappers = prefix.Wrappers
	cmd.ViaXargs = prefix.ViaXargs
	cmd.Dynamic = prefix.Dynamic

	if len(argv) == 0 {
		w.emit(cmd)
		return cwd
	}

	name, args := argv[0], argv[1:]
	script, runScript := "", false
	switch {
	case cmd.Dynamic != "":
	case strings.ContainsAny(name.s, "*?") || (repl != "" && name.s == repl):
		cmd.Dynamic = "command name is computed at runtime"
	case cmd.BaseName == "eval":
		cmd.Dynamic = "eval"
	case shells[cmd.BaseName]:
		script, runScript, cmd.Dynamic = shellScript(args, cmd.ViaXargs, repl)
		if runScript && w.depth >= maxScriptDepth {
			runScript, cmd.Dynamic = false, "shell scripts nested too deeply"
		}
	case cmd.IsGit && strings.ContainsAny(cmd.GitOp, "$`"):
		cmd.Dynamic = "git subcommand is computed at runtime"
	}
	w.emit(cmd)

	if runScript {
		w.depth++
		w.script(script, cmd.CWD)
		w.depth--
	}
	if cmd.BaseName == "cd" || cmd.BaseName == "pushd" {
		return applyCD(cwd, cmd.Args)
	}
	return cwd
}

// decl records export, declare, readonly, local and typeset.
func (w *workerWalk) decl(x *syntax.DeclClause, redirs []*syntax.Redirect, cwd string) {
	cmd := w.newCommand([]word{{s: x.Variant.Value, lit: true}}, redirs, cwd)
	removes := false
	for _, as := range slices.Concat(x.Assigns, x.Args) {
		w.substitutions(as, cwd)
		if as.Name != nil {
			if removes && as.Naked {
				cmd.Unsets = append(cmd.Unsets, as.Name.Value)
				continue
			}
			cmd.Assigns = append(cmd.Assigns, newAssign(as.Name.Value, as.Value, cwd))
			continue
		}
		if as.Value == nil {
			continue
		}
		for _, f := range expandWord(as.Value, cwd) {
			cmd.Args = append(cmd.Args, f.s)
			if f.s == "-n" || f.s == "+x" {
				removes = true
			} else if name, val, ok := strings.Cut(f.s, "="); ok {
				a := Assign{Name: strings.TrimSuffix(name, "+"), Value: val, Expanded: val}
				if !f.lit {
					// expandWord left the word whole, so the assignment is all of as.Value.
					var full string
					full, a.Computed = expandAssign(as.Value, cwd)
					_, a.Expanded, _ = strings.Cut(full, "=")
				}
				cmd.Assigns = append(cmd.Assigns, a)
			}
		}
	}
	w.emit(cmd)
}

func (w *workerWalk) newCommand(argv []word, redirs []*syntax.Redirect, cwd string) Command {
	cmd := Command{
		Args:           []string{},
		NonProseArgs:   []string{},
		Redirects:      extractRedirects(redirs, cwd),
		CWD:            cwd,
		PathCandidates: []string{},
	}
	cmd.Writes, cmd.Mutates = redirectWrites(redirs, cwd)
	if len(argv) == 0 {
		return cmd
	}
	cmd.RawName = argv[0].s
	cmd.BaseName = filepath.Base(cmd.RawName)
	for _, a := range argv[1:] {
		cmd.Args = append(cmd.Args, a.s)
	}
	cmd.NonProseArgs = stripProseArgs(cmd.BaseName, cmd.Args)
	writes, mutates := commandWrites(cmd.BaseName, argv[1:])
	cmd.Writes = slices.DeleteFunc(append(cmd.Writes, writes...), func(wr Write) bool {
		return deviceSink.MatchString(wr.Target)
	})
	cmd.Mutates = cmd.Mutates || mutates
	cmd.IsDestructive = destructiveCommands[cmd.BaseName]
	switch cmd.BaseName {
	case "git":
		cmd.IsGit = true
		cmd.GitOp, cmd.GitDir, cmd.GitFlags, cmd.GitArgs = parseGitArgs(cmd.Args, cwd)
		cmd.GitConfigKeys, cmd.GitDirOverride, cmd.GitRest = gitGlobals(cmd.Args)
	case "unset":
		for _, a := range cmd.Args {
			if !strings.HasPrefix(a, "-") {
				cmd.Unsets = append(cmd.Unsets, a)
			}
		}
	}
	return cmd
}

// gitGlobals reads the options before the git subcommand and returns the arguments after it.
func gitGlobals(args []string) (configKeys []string, dirOverride bool, rest []string) {
	addKey := func(kv string) {
		key, _, _ := strings.Cut(kv, "=")
		configKeys = append(configKeys, strings.ToLower(key))
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") {
			return configKeys, dirOverride, args[i+1:]
		}
		name, val, attached := strings.Cut(a, "=")
		switch name {
		case "-c", "--config-env", "--git-dir", "--work-tree", "-C", "--namespace":
			if !attached {
				i++
				if i < len(args) {
					val = args[i]
				}
			}
			switch name {
			case "-c", "--config-env":
				addKey(val)
			case "--git-dir", "--work-tree":
				dirOverride = true
			}
		}
	}
	return configKeys, dirOverride, nil
}

// expandWord applies the expansions whose result is known without running anything: quote removal,
// braces, tilde, and plain $HOME, $TMPDIR and $PWD. Any other expansion yields one non-literal word.
func expandWord(wd *syntax.Word, cwd string) []word {
	env := staticEnv(cwd)
	if !staticParts(wd.Parts, env) {
		return []word{{s: wordString(wd)}}
	}
	fields, err := expand.Fields(&expand.Config{Env: expand.FuncEnviron(env)}, wd)
	if err != nil {
		return []word{{s: wordString(wd)}}
	}
	out := make([]word, 0, len(fields))
	for _, f := range fields {
		out = append(out, word{s: f, lit: true})
	}
	return out
}

// staticEnv returns the variables whose value is known before the command runs.
func staticEnv(cwd string) func(string) string {
	return func(name string) string {
		switch name {
		case "PWD":
			return cwd
		case "HOME", "TMPDIR":
			return os.Getenv(name)
		}
		return ""
	}
}

func newAssign(name string, value *syntax.Word, cwd string) Assign {
	a := Assign{Name: name, Value: wordString(value)}
	a.Expanded, a.Computed = expandAssign(value, cwd)
	return a
}

// expandAssign applies to an assigned value the expansions expandWord applies to an argument, except
// that a plain reference to any other variable is kept as ${NAME}. computed is true when the value
// holds anything else.
func expandAssign(wd *syntax.Word, cwd string) (value string, computed bool) {
	if wd == nil {
		return "", false
	}
	static := staticEnv(cwd)
	env := func(name string) string {
		switch name {
		case "HOME", "TMPDIR", "PWD":
			return static(name)
		case "IFS": // read by the expander itself
			return ""
		}
		if !syntax.ValidName(name) {
			return ""
		}
		return "${" + name + "}"
	}
	if !staticParts(wd.Parts, env) {
		return wordString(wd), true
	}
	value, err := expand.AssignValue(&expand.Config{Env: expand.FuncEnviron(env)}, wd)
	if err != nil {
		return wordString(wd), true
	}
	return value, false
}

func staticParts(parts []syntax.WordPart, env func(string) string) bool {
	for _, part := range parts {
		switch p := part.(type) {
		case *syntax.Lit, *syntax.SglQuoted:
		case *syntax.DblQuoted:
			if !staticParts(p.Parts, env) {
				return false
			}
		case *syntax.ParamExp:
			if p.Param == nil || env(p.Param.Value) == "" {
				return false
			}
			// Only $NAME and ${NAME}; operators such as ${NAME:-x} are not resolved.
			if src := printNode(p); src != "$"+p.Param.Value && src != "${"+p.Param.Value+"}" {
				return false
			}
		default:
			return false
		}
	}
	return true
}

type option struct {
	name string // without dashes
	val  word
}

// parseOptions splits argv into options and operands. shortVals lists short options that take a
// value and longVals the long ones. With permute false, parsing stops at the first operand.
func parseOptions(argv []word, shortVals string, longVals []string, permute bool) (opts []option, operands []word) {
	for i := 0; i < len(argv); i++ {
		a := argv[i]
		switch {
		case a.s == "--":
			return opts, append(operands, argv[i+1:]...)
		case strings.HasPrefix(a.s, "--"):
			name, val, attached := strings.Cut(a.s[2:], "=")
			o := option{name: name, val: word{s: val, lit: a.lit}}
			if !attached && slices.Contains(longVals, name) && i+1 < len(argv) {
				i++
				o.val = argv[i]
			}
			opts = append(opts, o)
		case len(a.s) > 1 && a.s[0] == '-':
			cluster := a.s[1:]
			for j := range len(cluster) {
				o := option{name: cluster[j : j+1]}
				if strings.IndexByte(shortVals, cluster[j]) < 0 {
					opts = append(opts, o)
					continue
				}
				o.val = word{s: cluster[j+1:], lit: a.lit}
				if o.val.s == "" && i+1 < len(argv) {
					i++
					o.val = argv[i]
				}
				opts = append(opts, o)
				break
			}
		case permute:
			operands = append(operands, a)
		default:
			return opts, argv[i:]
		}
	}
	return opts, operands
}

// Option is a parsed command-line option. Name has no leading dashes.
type Option struct {
	Name  string
	Value string
}

// Options splits args into options and operands, which may be mixed. shortVals and longVals list
// the options that take a value.
func Options(args []string, shortVals string, longVals []string) (opts []Option, operands []string) {
	argv := make([]word, 0, len(args))
	for _, a := range args {
		argv = append(argv, word{s: a, lit: true})
	}
	parsed, rest := parseOptions(argv, shortVals, longVals, true)
	for _, o := range parsed {
		opts = append(opts, Option{Name: o.name, Value: o.val.s})
	}
	for _, r := range rest {
		operands = append(operands, r.s)
	}
	return opts, operands
}

// wrapperOptions lists, for each transparent wrapper, its options that take a value.
var wrapperOptions = map[string]struct {
	short string
	long  []string
}{
	"builtin": {},
	"command": {},
	"doas":    {short: "uC"},
	"env":     {short: "uCS", long: []string{"unset", "chdir", "split-string"}},
	"exec":    {short: "a"},
	"nice":    {short: "n", long: []string{"adjustment"}},
	"nohup":   {},
	"setsid":  {},
	"stdbuf":  {short: "ioe", long: []string{"input", "output", "error"}},
	"sudo":    {short: "ugCpTUDRrth", long: []string{"user", "group", "chdir", "host", "prompt"}},
	"time":    {short: "fo", long: []string{"format", "output"}},
	"timeout": {short: "ks", long: []string{"kill-after", "signal"}},
	"xargs": {short: "IdEnPLsa", long: []string{
		"max-args", "max-procs", "max-chars", "delimiter", "arg-file", "process-slot-var",
	}},
}

// unwrapWorker removes transparent wrappers from the front of argv and records their effects on
// cmd. It also returns the xargs replacement string when one is set.
func unwrapWorker(argv []word, cmd *Command) (rest []word, repl string) {
	for len(argv) > 0 && argv[0].lit {
		name := filepath.Base(argv[0].s)
		spec, ok := wrapperOptions[name]
		if !ok {
			break
		}
		opts, operands := parseOptions(argv[1:], spec.short, spec.long, false)
		has := func(names ...string) bool {
			return slices.ContainsFunc(opts, func(o option) bool { return slices.Contains(names, o.name) })
		}
		switch name {
		case "command":
			if has("v", "V") {
				return argv, repl // a lookup, not an execution
			}
		case "env", "sudo", "doas":
			if name == "env" {
				if len(operands) > 0 && operands[0].s == "-" {
					cmd.ClearsEnv = true
					operands = operands[1:]
				}
				for _, o := range opts {
					switch o.name {
					case "u", "unset":
						cmd.Unsets = append(cmd.Unsets, o.val.s)
					case "i", "ignore-environment":
						cmd.ClearsEnv = true
					case "C", "chdir":
						cmd.CWD = resolveCandidate(cmd.CWD, o.val.s)
					case "S", "split-string":
						cmd.Dynamic = "env -S"
					}
				}
			}
			for len(operands) > 0 {
				key, val, isAssign := strings.Cut(operands[0].s, "=")
				if !isAssign {
					break
				}
				cmd.Assigns = append(cmd.Assigns, Assign{Name: key, Value: val, Expanded: val, Computed: !operands[0].lit})
				operands = operands[1:]
			}
		case "timeout":
			if len(operands) > 0 {
				operands = operands[1:] // duration
			}
		case "xargs":
			cmd.ViaXargs = true
			for _, o := range opts {
				if o.name == "I" || o.name == "replace" || o.name == "i" {
					repl = o.val.s
					if repl == "" {
						repl = "{}"
					}
				}
			}
		}
		if len(operands) == 0 {
			break
		}
		cmd.Wrappers = append(cmd.Wrappers, name)
		argv = operands
	}
	return argv, repl
}

// scriptOnStdin is the reason shellScript gives for a shell that reads its script from standard input.
const scriptOnStdin = "shell reads its script from stdin"

var shells = map[string]bool{"sh": true, "bash": true, "dash": true, "zsh": true, "ksh": true, "ash": true}

// shellScript inspects the arguments of a shell. It returns the literal `-c` script to follow, or
// the reason the script is unknown. Running a script file is neither.
func shellScript(args []word, viaXargs bool, repl string) (script string, run bool, dynamic string) {
	isC, info := false, false
	i := 0
	for ; i < len(args); i++ {
		s := args[i].s
		if s == "--" || s == "-" {
			i++
			break
		}
		if len(s) < 2 || (s[0] != '-' && s[0] != '+') {
			break
		}
		if strings.HasPrefix(s, "--") {
			switch s {
			case "--rcfile", "--init-file":
				i++
			case "--version", "--help":
				info = true
			}
			continue
		}
		if s[0] == '-' && strings.Contains(s, "c") {
			isC = true
		}
		i += strings.Count(s, "o") + strings.Count(s, "O") // each takes an option name
	}
	operands := args[min(i, len(args)):]
	switch {
	case info:
		return "", false, ""
	case len(operands) == 0 && isC && !viaXargs:
		return "", false, "" // a usage error in the shell itself
	case len(operands) == 0:
		return "", false, scriptOnStdin
	case !isC:
		return "", false, ""
	case !operands[0].lit || (repl != "" && operands[0].s == repl):
		return "", false, "shell -c script is computed at runtime"
	}
	return operands[0].s, true, ""
}
