package shell

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"
)

// Message is a text that a command line hands to git or gh: a commit message, or the text of a pull
// request.
type Message struct {
	Command string // such as "git commit"
	Where   string // "message", "trailer", "body", "subject", or the name of the file that holds it
	// Text is what is known of the text before the command runs. Each part that is not known is
	// replaced by a short made-up name such as x7x.
	Text string
}

// messageCommands lists the commands whose text Messages returns. The options in text hold it, and
// the options -F, --file and --body-file name a file that holds the part called inFile. short and
// long list every option that takes a value.
var messageCommands = map[string]struct {
	text   map[string]string
	inFile string
	short  string
	long   []string
}{
	"git commit": {
		text:   map[string]string{"m": "message", "message": "message", "trailer": "trailer"},
		inFile: "message",
		short:  "mFCct",
		long: []string{
			"message", "file", "trailer", "author", "date", "template", "reuse-message", "reedit-message",
			"fixup", "squash", "cleanup", "pathspec-from-file",
		},
	},
	"git merge": {
		text:   map[string]string{"m": "message", "message": "message"},
		inFile: "message",
		short:  "mFsX",
		long:   []string{"message", "file", "strategy", "strategy-option", "into-name", "cleanup"},
	},
	"gh pr create": {
		text:   map[string]string{"b": "body", "body": "body"},
		inFile: "body",
		short:  "abBFHlmprRtT",
		long: []string{
			"assignee", "attach", "base", "body", "body-file", "head", "label", "milestone", "project",
			"recover", "repo", "reviewer", "template", "title",
		},
	},
	"gh pr edit": {
		text:   map[string]string{"b": "body", "body": "body"},
		inFile: "body",
		short:  "bBFmRt",
		long: []string{
			"add-assignee", "add-label", "add-project", "add-reviewer", "attach", "base", "body", "body-file",
			"milestone", "remove-assignee", "remove-label", "remove-project", "remove-reviewer", "repo", "title",
		},
	},
	"gh pr merge": {
		text:   map[string]string{"b": "body", "body": "body", "t": "subject", "subject": "subject"},
		inFile: "body",
		short:  "AbFRt",
		long:   []string{"author-email", "body", "body-file", "match-head-commit", "repo", "subject"},
	},
}

// keepsFiles lists the commands that leave the content of a file they name as it is, apart from
// what their redirections write. For git it lists the subcommands.
var keepsFiles = map[string]bool{
	":": true, "[": true, "cat": true, "cd": true, "chmod": true, "cmp": true, "diff": true, "echo": true,
	"egrep": true, "false": true, "fgrep": true, "file": true, "gh": true, "grep": true, "head": true,
	"ls": true, "mkdir": true, "mktemp": true, "printf": true, "pwd": true, "rg": true, "stat": true,
	"tail": true, "tee": true, "test": true, "touch": true, "true": true, "wc": true,
	"git add": true, "git commit": true, "git diff": true, "git log": true, "git merge": true,
	"git push": true, "git show": true, "git status": true,
}

// maxMessageWork bounds the bytes that Messages copies and searches. Without a bound a short command
// that repeats a long value could hold up the evaluation. What follows at the bound is not read.
const maxMessageWork = 4 << 20

// maxPathBytes is the longest path that Linux accepts (PATH_MAX, less on macOS).
const maxPathBytes = 4096

// Messages returns the commit messages and pull request texts in a command line, including those in
// nested shells and substitutions. Nothing is run. A text is followed through quotes, variables that
// the command line sets, here-documents, pipes, and files: readFile returns the content of an existing
// file, and files that the command line writes are read from the command line.
func Messages(command, cwd string, readFile func(path string) (string, bool)) []Message {
	if cwd == "" {
		cwd, _ = os.Getwd()
	}
	w := &messageWalk{readFile: readFile, files: map[string]writtenFile{}, names: map[string]word{}}
	w.script(command, word{s: cwd, lit: true}, w.unknown())
	return w.messages
}

// messageWalk follows a command line in the order it runs. Its words are texts of any origin; one
// that is not lit has a made-up name in place of each unknown part, so that the rest can be judged
// and a file with an unknown name can be recognized when it is named again.
type messageWalk struct {
	readFile func(path string) (string, bool)
	messages []Message
	files    map[string]writtenFile // what the command line wrote so far, by path
	mentions []string               // arguments and input of the commands so far that may change files
	names    map[string]word        // the made-up values of variables that the command line does not set
	made     int                    // how many names were made up
	work     int
	depth    int
}

// writtenFile is the content of a file, and how many mentions came before it was written.
type writtenFile struct {
	text  word
	after int
}

// shellState is what a subshell gets a copy of.
type shellState struct {
	dir  word
	vars map[string]word
}

func (w *messageWalk) copyState(st *shellState) *shellState {
	w.work += 64 * (len(st.vars) + 1)
	return &shellState{dir: st.dir, vars: maps.Clone(st.vars)}
}

// unknown returns a new made-up name. It starts and ends with a letter, so a pattern does not take it for
// blank space, punctuation or the edge of a word.
func (w *messageWalk) unknown() word {
	w.made++
	return word{s: "x" + strconv.Itoa(w.made) + "x"}
}

func (w *messageWalk) join(a, b word) word {
	if w.work > maxMessageWork {
		return w.unknown()
	}
	if b.s == "" {
		return word{s: a.s, lit: a.lit && b.lit}
	}
	w.work += len(a.s) + len(b.s)
	return word{s: a.s + b.s, lit: a.lit && b.lit}
}

func (w *messageWalk) script(src string, dir, stdin word) word {
	w.work += len(src)
	file, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(src), "command")
	if err != nil {
		return w.unknown()
	}
	return w.stmts(file.Stmts, &shellState{dir: dir, vars: map[string]word{}}, stdin)
}

// stmts follows statements in order and returns what they print.
func (w *messageWalk) stmts(list []*syntax.Stmt, st *shellState, stdin word) word {
	out := word{lit: true}
	for _, s := range list {
		out = w.join(out, w.stmt(s, st, stdin))
	}
	return out
}

func (w *messageWalk) stmt(s *syntax.Stmt, st *shellState, stdin word) word {
	if s == nil || w.work > maxMessageWork {
		return w.unknown()
	}
	if s.Background || s.Coprocess {
		st = w.copyState(st)
	}
	stdin, outputs := w.redirects(s.Redirs, st, stdin)
	out := word{lit: true}
	switch x := s.Cmd.(type) {
	case nil:
		if len(s.Redirs) == 1 && s.Redirs[0].Op == syntax.RdrIn {
			out = stdin // $(<file)
		}
	case *syntax.CallExpr:
		out = w.call(x, st, stdin)
	case *syntax.DeclClause:
		for _, as := range slices.Concat(x.Assigns, x.Args) {
			if v := w.assigned(as, st); as.Name != nil && !as.Naked {
				st.vars[as.Name.Value] = v
			}
		}
	case *syntax.BinaryCmd:
		switch {
		case x.Op != syntax.AndStmt && x.Op != syntax.OrStmt:
			out = w.stmt(x.Y, w.copyState(st), w.stmt(x.X, w.copyState(st), stdin))
		case x.Op == syntax.OrStmt || isTest(x.X):
			out = w.stmt(x.X, st, stdin)
			w.maybe(st, func(st *shellState) {
				if w.stmt(x.Y, st, stdin).s != "" {
					out = w.join(out, w.unknown())
				}
			})
		default:
			out = w.stmt(x.X, st, stdin)
			out = w.join(out, w.stmt(x.Y, st, stdin))
		}
	case *syntax.Subshell:
		out = w.stmts(x.Stmts, w.copyState(st), stdin)
	case *syntax.Block:
		out = w.stmts(x.Stmts, st, stdin)
	case *syntax.TimeClause:
		if x.Stmt != nil {
			out = w.stmt(x.Stmt, st, stdin)
		}
	default:
		w.maybe(st, func(st *shellState) { w.compound(x, st) })
		out = w.unknown()
	}
	return w.write(outputs, out)
}

// isTest reports whether a statement only tests something, so that what follows it in an && list may
// well not run. Other commands are taken to succeed.
func isTest(s *syntax.Stmt) bool {
	switch x := s.Cmd.(type) {
	case *syntax.TestClause, *syntax.ArithmCmd:
		return true
	case *syntax.CallExpr:
		return len(x.Args) > 0 && (x.Args[0].Lit() == "[" || x.Args[0].Lit() == "test")
	case *syntax.BinaryCmd:
		return isTest(x.X) && isTest(x.Y)
	}
	return false
}

// maybe follows a part that may not run, or may run more than once. What it changes is unknown
// afterwards.
func (w *messageWalk) maybe(st *shellState, follow func(*shellState)) {
	inner, files := w.copyState(st), maps.Clone(w.files)
	w.work += 64 * len(files)
	follow(inner)
	if inner.dir != st.dir {
		st.dir = w.unknown()
	}
	for name, v := range inner.vars {
		if st.vars[name] != v {
			st.vars[name] = w.unknown()
		}
	}
	for path, f := range w.files {
		if files[path] != f {
			w.files[path] = writtenFile{text: w.unknown(), after: len(w.mentions)}
		}
	}
}

func (w *messageWalk) compound(c syntax.Command, st *shellState) {
	body := func(list []*syntax.Stmt) {
		w.maybe(st, func(st *shellState) { w.stmts(list, st, w.unknown()) })
	}
	switch x := c.(type) {
	case *syntax.IfClause:
		w.stmts(x.Cond, st, w.unknown())
		body(x.Then)
		if x.Else != nil {
			body([]*syntax.Stmt{{Cmd: x.Else}})
		}
	case *syntax.WhileClause:
		w.stmts(x.Cond, st, w.unknown())
		body(x.Do)
	case *syntax.ForClause:
		if iter, ok := x.Loop.(*syntax.WordIter); ok && iter.Name != nil {
			st.vars[iter.Name.Value] = w.unknown()
		}
		w.substitutions(x.Loop, st)
		body(x.Do)
	case *syntax.CaseClause:
		w.substitutions(x.Word, st)
		for _, item := range x.Items {
			body(item.Stmts)
		}
	case *syntax.FuncDecl:
		body([]*syntax.Stmt{x.Body})
	default:
		w.substitutions(x, st)
	}
}

// substitutions follows the statements nested anywhere inside node.
func (w *messageWalk) substitutions(node syntax.Node, st *shellState) {
	syntax.Walk(node, func(n syntax.Node) bool {
		if s, ok := n.(*syntax.Stmt); ok {
			w.stmt(s, w.copyState(st), w.unknown())
			return false
		}
		return true
	})
}

// word expands one word. An unquoted expansion is not split: one word stays one argument.
func (w *messageWalk) word(wd *syntax.Word, st *shellState) word {
	if wd == nil {
		return word{lit: true}
	}
	return w.expand(wd.Parts, st, expand.Literal)
}

func (w *messageWalk) expand(parts []syntax.WordPart, st *shellState, unquote func(*expand.Config, *syntax.Word) (string, error)) word {
	var b strings.Builder
	lit := true
	for _, part := range parts {
		if w.work > maxMessageWork {
			return w.unknown()
		}
		var v word
		switch p := part.(type) {
		case *syntax.Lit, *syntax.SglQuoted:
			s, err := unquote(nil, &syntax.Word{Parts: []syntax.WordPart{p}})
			v = word{s: s, lit: err == nil}
		case *syntax.DblQuoted:
			v = w.expand(p.Parts, st, unquoteDouble)
		case *syntax.ParamExp:
			if name := plainParam(p); name != "" {
				v = w.variable(name, st)
			} else {
				w.substitutions(p, st)
				v = w.unknown()
			}
		case *syntax.CmdSubst:
			v = w.stmts(p.Stmts, w.copyState(st), w.unknown())
			v.s = strings.TrimRight(v.s, "\n")
		case *syntax.ProcSubst:
			text := w.stmts(p.Stmts, w.copyState(st), w.unknown())
			v = w.unknown()
			w.files[v.s] = writtenFile{text: text, after: len(w.mentions)}
		default:
			w.substitutions(p, st)
			v = w.unknown()
		}
		b.WriteString(v.s)
		w.work += len(v.s)
		lit = lit && v.lit
	}
	return word{s: b.String(), lit: lit}
}

func unquoteDouble(cfg *expand.Config, wd *syntax.Word) (string, error) {
	return expand.Literal(cfg, &syntax.Word{Parts: []syntax.WordPart{&syntax.DblQuoted{Parts: wd.Parts}}})
}

// plainParam returns the name in $NAME or ${NAME}, and "" for an expansion with an operator.
func plainParam(p *syntax.ParamExp) string {
	if p.Param == nil {
		return ""
	}
	name := p.Param.Value
	if src := printNode(p); src != "$"+name && src != "${"+name+"}" {
		return ""
	}
	return name
}

func (w *messageWalk) variable(name string, st *shellState) word {
	if v, ok := st.vars[name]; ok {
		return v
	}
	if name == "PWD" {
		return st.dir
	}
	if s := staticEnv("")(name); s != "" {
		return word{s: s, lit: true}
	}
	v, ok := w.names[name]
	if !ok {
		v = w.unknown()
		w.names[name] = v
	}
	return v
}

// assigned returns the value of a variable after an assignment.
func (w *messageWalk) assigned(as *syntax.Assign, st *shellState) word {
	if as.Array != nil || as.Index != nil {
		w.substitutions(as, st)
		return w.unknown()
	}
	v := w.word(as.Value, st)
	if as.Append && as.Name != nil {
		v = w.join(w.variable(as.Name.Value, st), v)
	}
	return v
}

// output is a file that a statement's standard output or error goes to.
type output struct {
	path   word
	append bool
	stderr bool
}

// redirects returns a statement's standard input and the files that it writes.
func (w *messageWalk) redirects(redirs []*syntax.Redirect, st *shellState, stdin word) (word, []output) {
	var outputs []output
	for _, r := range redirs {
		if r.Op == syntax.Hdoc || r.Op == syntax.DashHdoc {
			stdin = w.heredoc(r, st)
			continue
		}
		target := w.word(r.Word, st)
		path := w.pathIn(st.dir, target)
		switch r.Op {
		case syntax.WordHdoc:
			stdin = w.join(target, word{s: "\n", lit: true})
		case syntax.RdrIn:
			stdin = w.file(path)
		case syntax.DplIn, syntax.RdrInOut:
			stdin = w.unknown()
		case syntax.RdrOut, syntax.RdrClob, syntax.RdrAll, syntax.AppOut, syntax.AppAll, syntax.DplOut:
			o := output{path: path, append: r.Op == syntax.AppOut || r.Op == syntax.AppAll}
			o.stderr = r.N != nil && r.N.Value != "1"
			if r.Op == syntax.DplOut && strings.Trim(target.s, "0123456789-") == "" {
				if o.stderr {
					continue // such as 2>&1, which leaves standard output where it is
				}
				o.path = w.unknown()
			}
			outputs = append(outputs, o)
		}
	}
	return stdin, outputs
}

func (w *messageWalk) heredoc(r *syntax.Redirect, st *shellState) word {
	if r.Hdoc == nil {
		return word{lit: true}
	}
	var body word
	if r.Word.Lit() == "" || strings.Contains(r.Word.Lit(), `\`) {
		body = word{s: wordString(r.Hdoc), lit: true} // a quoted delimiter
	} else {
		body = w.expand(r.Hdoc.Parts, st, expand.Document)
	}
	if r.Op == syntax.DashHdoc {
		lines := strings.Split(body.s, "\n")
		for i := range lines {
			lines[i] = strings.TrimLeft(lines[i], "\t")
		}
		body.s = strings.Join(lines, "\n")
	}
	return body
}

// write stores what a statement printed in the files it goes to, and returns what is left for the
// statement's own output.
func (w *messageWalk) write(outputs []output, out word) word {
	rest := out
	for _, o := range outputs {
		text := out
		if o.stderr {
			text = w.unknown()
		} else {
			rest = word{lit: true}
		}
		w.writeFile(o.path, text, o.append)
	}
	return rest
}

func (w *messageWalk) writeFile(path, text word, add bool) {
	if add {
		text = w.join(w.file(path), text)
	}
	w.files[path.s] = writtenFile{text: text, after: len(w.mentions)}
}

// pathIn returns the path that name stands for in dir. It is lit when that is known.
func (w *messageWalk) pathIn(dir, name word) word {
	if len(name.s) > maxPathBytes || w.work > maxMessageWork {
		return w.unknown()
	}
	w.work += 64 * len(name.s) // each part of a path is looked up
	anchored := filepath.IsAbs(name.s) || name.s == "~" || strings.HasPrefix(name.s, "~/")
	switch {
	case name.s == "":
		return dir
	case name.lit && (dir.lit || anchored):
		return word{s: resolveCandidate(dir.s, name.s), lit: true}
	case name.lit:
		return word{s: filepath.Join(dir.s, name.s)}
	}
	return word{s: filepath.Clean(name.s)} // may turn out to be absolute
}

// file returns the content that a file has at this point of the command line. It is unknown once a
// command that may have changed the file has named it.
func (w *messageWalk) file(path word) word {
	if w.work > maxMessageWork {
		return w.unknown()
	}
	f, written := w.files[path.s]
	base := filepath.Base(path.s)
	for _, m := range w.mentions[f.after:] {
		w.work += len(m)
		if ok, _ := filepath.Match(filepath.Base(m), base); ok || strings.Contains(m, base) {
			return w.unknown()
		}
	}
	if written {
		return f.text
	}
	if path.lit {
		if text, ok := w.readFile(path.s); ok {
			w.work += len(text)
			return word{s: text, lit: true}
		}
	}
	return w.unknown()
}

// call follows one simple command and returns what it prints.
func (w *messageWalk) call(x *syntax.CallExpr, st *shellState, stdin word) word {
	argv := make([]word, 0, len(x.Args))
	for _, a := range x.Args {
		argv = append(argv, w.word(a, st))
	}
	for _, as := range x.Assigns {
		// An assignment in front of a command does not change the command's own arguments.
		if v := w.assigned(as, st); len(argv) == 0 && as.Name != nil {
			st.vars[as.Name.Value] = v
		}
	}
	if len(argv) == 0 {
		return word{lit: true}
	}

	cmd := Command{CWD: st.dir.s}
	argv, _ = unwrapWorker(argv, &cmd)
	dir := st.dir
	if cmd.CWD != dir.s {
		dir = word{s: cmd.CWD, lit: dir.lit} // env -C
	}
	if cmd.ViaXargs {
		stdin = w.unknown()
	}
	name, args := filepath.Base(argv[0].s), argv[1:]

	if shells[name] {
		script, run, dynamic := shellScript(args, cmd.ViaXargs, "")
		if dynamic == scriptOnStdin && stdin.lit {
			script, run = stdin.s, true
		}
		if run && w.depth < maxScriptDepth {
			w.depth++
			out := w.script(script, dir, w.unknown())
			w.depth--
			return out
		}
	}

	label := name
	if name == "git" {
		var opts []option
		opts, args = parseOptions(args, "Cc", []string{"git-dir", "work-tree", "namespace", "config-env"}, false)
		for _, o := range opts {
			if o.name == "C" {
				dir = w.pathIn(dir, o.val)
			}
		}
		if len(args) > 0 {
			label, args = "git "+args[0].s, args[1:]
		}
		// -S and -u take a value only when it is attached.
		args = slices.DeleteFunc(slices.Clone(args), func(a word) bool {
			return strings.HasPrefix(a.s, "-S") || strings.HasPrefix(a.s, "-u")
		})
	}
	if !keepsFiles[label] {
		for _, a := range args {
			w.mentions = append(w.mentions, a.s)
		}
		w.mentions = append(w.mentions, stdin.s)
	}

	switch {
	case name == "git":
		w.message(label, args, dir, stdin)
	case name == "gh":
		_, words := parseOptions(args, "R", []string{"repo"}, true)
		if len(words) > 1 && words[0].s == "pr" {
			verb := words[1].s
			if verb == "new" { // gh's other name for create
				verb = "create"
			}
			w.message("gh pr "+verb, args, dir, stdin)
		}
	default:
		return w.builtin(name, args, st, dir, stdin)
	}
	return w.unknown()
}

// builtin follows the commands that move a text or change the state of the shell.
func (w *messageWalk) builtin(name string, args []word, st *shellState, dir, stdin word) word {
	none := word{lit: true}
	switch name {
	case ":", "true", "false":
		return none
	case "cd", "pushd":
		st.dir = w.cd(st.dir, args)
		return none
	case "popd":
		st.dir = w.unknown()
	case "read", "mapfile", "readarray", "getopts", "unset":
		for _, a := range args {
			if _, ok := st.vars[a.s]; ok {
				st.vars[a.s] = w.unknown()
			}
		}
		return none
	case "cat":
		if len(args) == 0 {
			return stdin
		}
		out := none
		for _, a := range args {
			switch {
			case a.s == "-":
				out = w.join(out, stdin)
			case strings.HasPrefix(a.s, "-"):
				return w.unknown()
			default:
				out = w.join(out, w.file(w.pathIn(dir, a)))
			}
		}
		return out
	case "tee":
		opts, operands := parseOptions(args, "", nil, true)
		add := slices.ContainsFunc(opts, func(o option) bool { return o.name == "a" || o.name == "append" })
		for _, f := range operands {
			w.writeFile(w.pathIn(dir, f), stdin, add)
		}
		return stdin
	case "echo":
		return w.echo(args)
	case "printf":
		if len(args) > 1 && args[0].s == "-v" {
			st.vars[args[1].s] = w.printf(args[2:])
			return none
		}
		return w.printf(args)
	}
	return w.unknown()
}

func (w *messageWalk) cd(dir word, args []word) word {
	for _, a := range args {
		switch {
		case a.s == "-":
			return w.unknown()
		case !strings.HasPrefix(a.s, "-"):
			return w.pathIn(dir, a)
		}
	}
	if home, err := os.UserHomeDir(); err == nil {
		return word{s: home, lit: true}
	}
	return w.unknown()
}

func (w *messageWalk) echo(args []word) word {
	end, escapes := "\n", false
	for len(args) > 0 && len(args[0].s) > 1 && args[0].s[0] == '-' && strings.Trim(args[0].s[1:], "neE") == "" {
		for _, flag := range args[0].s[1:] {
			switch flag {
			case 'n':
				end = ""
			default:
				escapes = flag == 'e'
			}
		}
		args = args[1:]
	}
	out := word{lit: true}
	for i, a := range args {
		if i > 0 {
			out = w.join(out, word{s: " ", lit: true})
		}
		out = w.join(out, a)
	}
	if escapes {
		// Without arguments only the escapes are replaced.
		out.s, _, _ = expand.Format(nil, out.s, nil)
	}
	return w.join(out, word{s: end, lit: true})
}

func (w *messageWalk) printf(args []word) word {
	if len(args) > 0 && args[0].s == "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		return w.unknown()
	}
	format, values, lit := args[0].s, []string{}, args[0].lit
	for _, a := range args[1:] {
		values = append(values, a.s)
		lit = lit && a.lit
	}
	var b strings.Builder
	for {
		s, used, err := expand.Format(nil, format, values)
		if err != nil || w.work > maxMessageWork {
			return w.unknown()
		}
		b.WriteString(s)
		w.work += len(format) + len(s)
		// The format is used again until no argument is left.
		if values = values[used:]; used == 0 || len(values) == 0 {
			return word{s: b.String(), lit: lit}
		}
	}
}

// message records the texts that one git or gh command takes.
func (w *messageWalk) message(command string, args []word, dir, stdin word) {
	spec, ok := messageCommands[command]
	if !ok {
		return
	}
	add := func(where string, text word) {
		w.messages = append(w.messages, Message{Command: command, Where: where, Text: text.s})
	}
	opts, _ := parseOptions(args, spec.short, spec.long, true)
	for _, o := range opts {
		if strings.HasPrefix(command, "gh ") && len(o.name) == 1 {
			o.val.s = strings.TrimPrefix(o.val.s, "=") // gh also reads -b=text
		}
		switch o.name {
		case "F", "file", "body-file":
			switch {
			case o.val.s == "-" || o.val.s == "/dev/stdin":
				add(spec.inFile, stdin)
			case o.val.lit:
				add(o.val.s, w.file(w.pathIn(dir, o.val)))
			default:
				add("a file written by the same command", w.file(w.pathIn(dir, o.val)))
			}
		case "trailer":
			// git also takes token=value, and writes either form as "token: value".
			if i := strings.IndexAny(o.val.s, ":="); i >= 0 {
				o.val.s = o.val.s[:i] + ": " + strings.TrimSpace(o.val.s[i+1:])
			}
			add(spec.text[o.name], o.val)
		default:
			if where, ok := spec.text[o.name]; ok {
				add(where, o.val)
			}
		}
	}
}
