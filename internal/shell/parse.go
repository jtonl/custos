// Package shell parses Bash commands into a structured AST summary using mvdan.cc/sh/v3/syntax.
package shell

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// Analysis holds the structured security-relevant facts extracted from a Bash command string.
type Analysis struct {
	Raw             string    `json:"raw"`
	Parsed          bool      `json:"parsed"`
	ParseError      string    `json:"parse_error,omitempty"`
	Commands        []Command `json:"commands"`
	AllPaths        []string  `json:"all_paths"`
	AffectedParents []string  `json:"affected_parents"`
}

// Command describes one simple command found anywhere in the Bash AST.
type Command struct {
	RawName        string     `json:"raw_name"`
	BaseName       string     `json:"base_name"`
	Args           []string   `json:"args"`
	NonProseArgs   []string   `json:"non_prose_args"`
	Redirects      []Redirect `json:"redirects"`
	CWD            string     `json:"cwd"`
	IsSource       bool       `json:"is_source"`
	SourceTarget   string     `json:"source_target,omitempty"`
	IsSymlink      bool       `json:"is_symlink"`
	IsDestructive  bool       `json:"is_destructive"`
	IsGit          bool       `json:"is_git"`
	GitOp          string     `json:"git_op,omitempty"`
	GitDir         string     `json:"git_dir,omitempty"`          // directory git runs in, honoring -C
	GitDirComputed bool       `json:"git_dir_computed,omitempty"` // that directory is known only at run time; Analyze only
	GitRepo        *GitRepo   `json:"git_repo,omitempty"`         // the repository it acts on, unless the signals describe it; Analyze only
	GitFlags       []string   `json:"git_flags,omitempty"`
	GitArgs        []string   `json:"git_args,omitempty"`
	PathCandidates []string   `json:"path_candidates"`

	// TrustedHelper is set by preprocess when the command is a verified credential helper.
	TrustedHelper bool `json:"trusted_helper,omitempty"`

	// The fields below are populated only by AnalyzeWorker.
	Assigns        []Assign `json:"assigns,omitempty"`          // VAR=val prefixes, env VAR=val, export/declare
	Unsets         []string `json:"unsets,omitempty"`           // unset NAME, env -u NAME, export -n NAME
	ClearsEnv      bool     `json:"clears_env,omitempty"`       // env -i
	Wrappers       []string `json:"wrappers,omitempty"`         // transparent wrappers removed from the front
	Dynamic        string   `json:"dynamic,omitempty"`          // why the real command cannot be determined
	ViaXargs       bool     `json:"via_xargs,omitempty"`        // further arguments arrive on stdin
	GitConfigKeys  []string `json:"git_config_keys,omitempty"`  // keys set with git -c / --config-env
	GitDirOverride bool     `json:"git_dir_override,omitempty"` // git --git-dir / --work-tree
	GitRest        []string `json:"git_rest,omitempty"`         // raw arguments after the git subcommand
	Mutates        bool     `json:"mutates,omitempty"`          // recognized as modifying files
	Writes         []Write  `json:"writes,omitempty"`           // the locations it modifies, where known
}

// GitRepo is the repository a git command acts on. The parser records one that --git-dir or GIT_DIR
// selects; preprocessing adds the one around the working directory where the signals do not describe it.
type GitRepo struct {
	Dir      string `json:"dir,omitempty"`      // the --git-dir or GIT_DIR value, canonical; empty when Computed
	Computed bool   `json:"computed,omitempty"` // the location depends on runtime expansion

	// Filled in during preprocessing. Both are empty for a detached HEAD.
	Branch      string `json:"branch,omitempty"`
	BranchError string `json:"branch_error,omitempty"` // why the branch is unknown
}

// Assign is a variable assignment attached to a command or made by export/declare.
type Assign struct {
	Name  string `json:"name"`
	Value string `json:"value"`
	// Expanded is Value after the expansions that need nothing to run: quotes, tilde, $HOME, $TMPDIR
	// and $PWD. References to other variables stay in it as ${NAME}. Set by AnalyzeWorker only.
	Expanded string `json:"-"`
	// Computed is true when the value depends on more than variables, such as $(...) or ${NAME:-x}.
	Computed bool `json:"-"`
}

// Redirect describes a shell I/O redirection attached to a command.
type Redirect struct {
	Op     string `json:"op"`
	Target string `json:"target"`

	// Heredoc is the body of a here-document. It is never passed to the policies.
	Heredoc string `json:"-"`
}

// proseFlags lists flags whose argument value is human prose (commit messages, PR bodies, titles)
// rather than a filesystem path or shell flag.
var proseFlags = map[string]map[string]bool{
	"git": {
		"-m":        true,
		"--message": true,
	},
	"gh": {
		"-t":      true,
		"--title": true,
		"-b":      true,
		"--body":  true,
		"-m":      true,
		"--notes": true,
	},
}

var destructiveCommands = map[string]bool{
	"rm":    true,
	"rmdir": true,
	"mv":    true,
	"chmod": true,
	"chown": true,
	"chgrp": true,
	"shred": true,
	"dd":    true,
}

// Analyze parses a Bash command string into a structured Analysis.
// If parsing fails, Parsed is false and ParseError is populated; policies can decide how to handle it.
func Analyze(command, initialCWD string) Analysis {
	res := Analysis{
		Raw:             command,
		Commands:        []Command{},
		AllPaths:        []string{},
		AffectedParents: []string{},
	}
	if strings.TrimSpace(command) == "" {
		res.Parsed = true
		return res
	}

	parser := syntax.NewParser(syntax.Variant(syntax.LangBash))
	file, err := parser.Parse(strings.NewReader(command), "command")
	if err != nil {
		res.Parsed = false
		res.ParseError = err.Error()
		return res
	}
	res.Parsed = true

	curCWD := workDir{path: initialCWD}
	if curCWD.path == "" {
		curCWD.path, _ = os.Getwd()
	}

	pathSet := make(map[string]struct{})
	parentSet := make(map[string]struct{})
	addPath := func(p string) {
		if p == "" {
			return
		}
		if _, ok := pathSet[p]; !ok {
			pathSet[p] = struct{}{}
			res.AllPaths = append(res.AllPaths, p)
		}
	}
	addParent := func(p string) {
		if p == "" {
			return
		}
		if _, ok := parentSet[p]; !ok {
			parentSet[p] = struct{}{}
			res.AffectedParents = append(res.AffectedParents, p)
		}
	}

	var walkStmts func(stmts []*syntax.Stmt, cwd workDir) workDir
	var walkNode func(node syntax.Node, cwd workDir)

	// walkCond walks the condition of an if, while or until that starts in cwd. It returns the
	// directory its body runs in when the condition holds, and the one everything else it leads to
	// runs in: a cd in the condition may or may not have happened there.
	walkCond := func(cond []*syntax.Stmt, cwd workDir) (body, rest workDir) {
		end := walkStmts(cond, cwd)
		if end.cds == cwd.cds {
			return cwd, cwd
		}
		rest = workDir{path: cwd.path, computed: true, cds: end.cds, negatedCDs: end.negatedCDs}
		if end.negatedCDs != cwd.negatedCDs || !condImpliesCD(cond) {
			return rest, rest
		}
		return end, rest
	}

	walkNode = func(node syntax.Node, cwd workDir) {
		if node == nil {
			return
		}
		syntax.Walk(node, func(n syntax.Node) bool {
			if n == nil {
				return false
			}
			switch x := n.(type) {
			case *syntax.CallExpr:
				if len(x.Args) > 0 {
					cmd := extractCall(x, nil, cwd)
					res.Commands = append(res.Commands, cmd)
					for _, p := range cmd.PathCandidates {
						addPath(p)
					}
					if cmd.IsDestructive {
						for _, p := range cmd.PathCandidates {
							addParent(p)
						}
					}
				}
				// Continue walking inside args/assigns to catch nested $(...) and process substitutions.
				return true
			}
			return true
		})
	}

	walkStmts = func(stmts []*syntax.Stmt, cwd workDir) workDir {
		for _, stmt := range stmts {
			if stmt == nil {
				continue
			}
			cds := cwd.cds
			switch x := stmt.Cmd.(type) {
			case *syntax.CallExpr:
				if len(x.Args) > 0 {
					cmd := extractCall(x, stmt.Redirs, cwd)
					res.Commands = append(res.Commands, cmd)
					for _, p := range cmd.PathCandidates {
						addPath(p)
					}
					if cmd.IsDestructive {
						for _, p := range cmd.PathCandidates {
							addParent(p)
						}
					}
					if cmd.BaseName == "cd" {
						cwd = cwd.cd(x.Args[len(x.Args)-len(cmd.Args):])
					}
					// Walk arguments and assignments for nested command substitutions $(...) / backticks.
					for _, a := range x.Args {
						walkSubstitutions(a, cwd, walkNode)
					}
					for _, as := range x.Assigns {
						walkSubstitutions(as, cwd, walkNode)
					}
					for _, r := range stmt.Redirs {
						walkSubstitutions(r, cwd, walkNode)
					}
				} else if len(stmt.Redirs) > 0 {
					// Standalone redirection like `> /etc/foo`
					cmd := Command{
						CWD:            cwd.path,
						Args:           []string{},
						NonProseArgs:   []string{},
						Redirects:      extractRedirects(stmt.Redirs, cwd.path),
						PathCandidates: []string{},
					}
					for _, r := range cmd.Redirects {
						if r.Target != "" {
							cmd.PathCandidates = append(cmd.PathCandidates, r.Target)
							addPath(r.Target)
						}
					}
					res.Commands = append(res.Commands, cmd)
				}
			case *syntax.BinaryCmd:
				// Track sequential cd across `&&`, `||`, `;`; keep pipelines isolated.
				leftCWD := walkStmts([]*syntax.Stmt{x.X}, cwd)
				if x.Op == syntax.AndStmt || x.Op == syntax.OrStmt {
					cwd = walkStmts([]*syntax.Stmt{x.Y}, leftCWD)
				} else {
					_ = walkStmts([]*syntax.Stmt{x.Y}, cwd)
				}
			case *syntax.Subshell:
				_ = walkStmts(x.Stmts, cwd)
			case *syntax.Block:
				cwd = walkStmts(x.Stmts, cwd)
			case *syntax.IfClause:
				var body workDir
				body, cwd = walkCond(x.Cond, cwd)
				_ = walkStmts(x.Then, body)
				if x.Else != nil {
					// An else is an IfClause without a condition; an elif can cd in its own.
					cwd = walkStmts([]*syntax.Stmt{{Cmd: x.Else}}, cwd)
				}
			case *syntax.WhileClause:
				var body workDir
				body, cwd = walkCond(x.Cond, cwd)
				if x.Until {
					body = cwd
				}
				_ = walkStmts(x.Do, body)
			case *syntax.ForClause:
				_ = walkStmts(x.Do, cwd)
			case *syntax.CaseClause:
				for _, item := range x.Items {
					_ = walkStmts(item.Stmts, cwd)
				}
			case *syntax.FuncDecl:
				if x.Body != nil {
					_ = walkStmts([]*syntax.Stmt{x.Body}, cwd)
				}
			default:
				if stmt.Cmd != nil {
					walkNode(stmt.Cmd, cwd)
				}
			}
			if stmt.Negated {
				cwd.negatedCDs += cwd.cds - cds
			}
		}
		return cwd
	}

	_ = walkStmts(file.Stmts, curCWD)
	return res
}

// walkSubstitutions visits only nested CmdSubst / ProcSubst inside an AST node.
func walkSubstitutions(node syntax.Node, cwd workDir, walkNode func(syntax.Node, workDir)) {
	syntax.Walk(node, func(n syntax.Node) bool {
		switch s := n.(type) {
		case *syntax.CmdSubst:
			for _, st := range s.Stmts {
				walkNode(st, cwd)
			}
			return false
		case *syntax.ProcSubst:
			for _, st := range s.Stmts {
				walkNode(st, cwd)
			}
			return false
		}
		return true
	})
}

func extractCall(call *syntax.CallExpr, redirs []*syntax.Redirect, dir workDir) Command {
	cwd := dir.path
	words := make([]string, 0, len(call.Args))
	for _, w := range call.Args {
		words = append(words, wordString(w))
	}

	rawName := words[0]
	baseName := filepath.Base(rawName)
	args := words[1:]

	// Unwrap common command wrappers like sudo, env, command, builtin, exec, timeout.
	rawName, baseName, args = unwrapPrefix(rawName, baseName, args)

	nonProse := stripProseArgs(baseName, args)
	parsedRedirs := extractRedirects(redirs, cwd)

	cmd := Command{
		RawName:        rawName,
		BaseName:       baseName,
		Args:           args,
		NonProseArgs:   nonProse,
		Redirects:      parsedRedirs,
		CWD:            cwd,
		IsDestructive:  destructiveCommands[baseName],
		PathCandidates: []string{},
	}

	// Detect `source` / `.`
	if baseName == "source" || rawName == "." {
		cmd.IsSource = true
		if len(args) > 0 {
			cmd.SourceTarget = resolveCandidate(cwd, args[0])
		}
	}

	// Detect symlink creation (`ln -s`, `ln -sf`, `ln --symbolic`)
	if baseName == "ln" && hasSymlinkFlag(args) {
		cmd.IsSymlink = true
	}

	// Detect git operations cleanly from parsed argv
	if baseName == "git" {
		cmd.IsGit = true
		cmd.GitOp, _, cmd.GitFlags, cmd.GitArgs = parseGitArgs(args, cwd)
		gitDir := gitWorkDir(call.Args[len(call.Args)-len(args):], dir)
		cmd.GitDir, cmd.GitDirComputed = gitDir.path, gitDir.computed
		cmd.GitRepo = gitRepoOverride(call, len(args), gitDir, dir)
	}

	// Collect canonical path candidates (resolving against cwd and ~ to avoid duplicate raw/resolved hits).
	seen := make(map[string]struct{})
	addCand := func(raw string) {
		if raw == "" || strings.HasPrefix(raw, "-") {
			return
		}
		target := resolveCandidate(cwd, raw)
		if target == "" {
			target = raw
		}
		if _, ok := seen[target]; !ok {
			seen[target] = struct{}{}
			cmd.PathCandidates = append(cmd.PathCandidates, target)
		}
	}

	for _, a := range nonProse {
		// Handle --flag=path forms (e.g., --file=/etc/hosts, -f=/path)
		if strings.HasPrefix(a, "-") {
			if _, val, ok := strings.Cut(a, "="); ok && val != "" {
				addCand(val)
			}
			continue
		}
		addCand(a)
	}
	for _, r := range parsedRedirs {
		if r.Target != "" {
			addCand(r.Target)
		}
	}
	if cmd.SourceTarget != "" {
		addCand(cmd.SourceTarget)
	}

	return cmd
}

func unwrapPrefix(rawName, baseName string, args []string) (string, string, []string) {
	for len(args) > 0 {
		switch baseName {
		case "sudo", "command", "builtin", "exec", "nohup":
			i := 0
			for i < len(args) && strings.HasPrefix(args[i], "-") {
				// Skip option values for common sudo flags (-u user, -g group, -C num)
				if baseName == "sudo" && (args[i] == "-u" || args[i] == "-g" || args[i] == "-C" || args[i] == "-h") && i+1 < len(args) {
					i += 2
					continue
				}
				i++
			}
			if i >= len(args) {
				return rawName, baseName, args
			}
			rawName = args[i]
			baseName = filepath.Base(rawName)
			args = args[i+1:]
		case "env":
			i := 0
			for i < len(args) {
				if strings.HasPrefix(args[i], "-") {
					if (args[i] == "-u" || args[i] == "-C") && i+1 < len(args) {
						i += 2
						continue
					}
					i++
					continue
				}
				if strings.Contains(args[i], "=") && !strings.HasPrefix(args[i], "/") && !strings.HasPrefix(args[i], ".") {
					i++
					continue
				}
				break
			}
			if i >= len(args) {
				return rawName, baseName, args
			}
			rawName = args[i]
			baseName = filepath.Base(rawName)
			args = args[i+1:]
		default:
			return rawName, baseName, args
		}
	}
	return rawName, baseName, args
}

func stripProseArgs(baseName string, args []string) []string {
	flags, ok := proseFlags[baseName]
	if !ok {
		return slices.Clone(args)
	}
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		if flags[a] {
			out = append(out, a)
			// Skip the prose value argument
			i++
			continue
		}
		// Handle --message=... / --body=... / -m...
		matched := false
		for f := range flags {
			if strings.HasPrefix(a, f+"=") {
				out = append(out, f)
				matched = true
				break
			}
		}
		if !matched {
			out = append(out, a)
		}
	}
	return out
}

func extractRedirects(redirs []*syntax.Redirect, cwd string) []Redirect {
	out := make([]Redirect, 0, len(redirs))
	for _, r := range redirs {
		if r == nil {
			continue
		}
		target := ""
		if r.Word != nil {
			target = wordString(r.Word)
		}
		// Ignore heredoc delimiters (<<EOF) as filesystem paths.
		if r.Op == syntax.Hdoc || r.Op == syntax.DashHdoc || r.Op == syntax.WordHdoc {
			target = ""
		}
		if target != "" {
			target = resolveCandidate(cwd, target)
		}
		heredoc := ""
		if r.Hdoc != nil {
			heredoc = wordString(r.Hdoc)
		}
		out = append(out, Redirect{
			Op:      r.Op.String(),
			Target:  target,
			Heredoc: heredoc,
		})
	}
	return out
}

func hasSymlinkFlag(args []string) bool {
	for _, a := range args {
		if a == "--" {
			break
		}
		if a == "--symbolic" {
			return true
		}
		if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.ContainsRune(a[1:], 's') {
			return true
		}
	}
	return false
}

// parseGitArgs extracts the git subcommand, effective repo dir (honoring -C), subcommand flags, and positional args.
func parseGitArgs(args []string, cwd string) (op, dir string, flags, posArgs []string) {
	dir = cwd
	i := 0
	for i < len(args) {
		a := args[i]
		if a == "-C" && i+1 < len(args) {
			dir = resolveCandidate(dir, args[i+1])
			i += 2
			continue
		}
		if strings.HasPrefix(a, "-C") && len(a) > 2 {
			dir = resolveCandidate(dir, a[2:])
			i++
			continue
		}
		// Global git flags that take a separate value
		if (a == "-c" || a == "--git-dir" || a == "--work-tree" || a == "--namespace" || a == "--config-env") && i+1 < len(args) {
			i += 2
			continue
		}
		if strings.HasPrefix(a, "-") {
			i++
			continue
		}
		op = a
		i++
		break
	}
	if op == "" {
		return "", dir, nil, nil
	}

	// Parse subcommand flags and positional arguments, skipping prose values (-m / --message).
	afterDoubleDash := false
	for ; i < len(args); i++ {
		a := args[i]
		if !afterDoubleDash && a == "--" {
			afterDoubleDash = true
			continue
		}
		if !afterDoubleDash && strings.HasPrefix(a, "-") {
			flags = append(flags, a)
			if (a == "-m" || a == "--message" || a == "-F" || a == "--file" || a == "--author") && i+1 < len(args) {
				i++
			}
			continue
		}
		posArgs = append(posArgs, a)
	}
	return op, dir, flags, posArgs
}

// gitRepoOverride returns the repository that a git call selects with --git-dir or GIT_DIR, or nil.
// The last nArgs words of call are git's arguments, and dir is the directory git runs in.
func gitRepoOverride(call *syntax.CallExpr, nArgs int, dir, cwd workDir) *GitRepo {
	var repo *GitRepo
	set := func(w *syntax.Word, prefix string) {
		repo = &GitRepo{}
		if w == nil {
			return // empty value
		}
		v := cwd.value(w)
		v.s = strings.TrimPrefix(v.s, prefix)
		if v.s == "" {
			return
		}
		if to := dir.enter(v); to.computed {
			repo.Computed = true
		} else {
			repo.Dir = to.path
		}
	}

	for _, as := range call.Assigns {
		if as.Name != nil && as.Name.Value == "GIT_DIR" {
			set(as.Value, "")
			repo.Computed = repo.Computed || as.Append
		}
	}
	gitArgs := call.Args[len(call.Args)-nArgs:]
	for _, w := range call.Args[:len(call.Args)-nArgs-1] {
		s := cwd.value(w).s
		switch {
		case strings.HasPrefix(s, "GIT_DIR="): // env GIT_DIR=...
			set(w, "GIT_DIR=")
		case repo != nil && (strings.HasPrefix(s, "-") || filepath.Base(s) == "sudo"):
			// sudo, and options such as env -i and -u, can drop the variable again.
			repo = &GitRepo{Computed: true}
		}
	}

	// The option wins over the environment, and the last one wins.
	for i := 0; i < len(gitArgs); i++ {
		s := cwd.value(gitArgs[i]).s
		switch {
		case strings.HasPrefix(s, "--git-dir="):
			set(gitArgs[i], "--git-dir=")
		case s == "--git-dir" && i+1 < len(gitArgs):
			i++
			set(gitArgs[i], "")
		case s == "-C" || s == "-c" || s == "--work-tree" || s == "--namespace" || s == "--config-env":
			i++
		case !strings.HasPrefix(s, "-"):
			return repo
		}
	}
	return repo
}

// gitWorkDir returns the directory git runs in when it is started in cwd with args, honoring -C.
func gitWorkDir(args []*syntax.Word, cwd workDir) workDir {
	dir := cwd
	for i := 0; i < len(args); i++ {
		v := cwd.value(args[i])
		switch {
		case v.s == "-C" && i+1 < len(args):
			i++
			dir = dir.enter(cwd.value(args[i]))
		case strings.HasPrefix(v.s, "-C"):
			v.s = v.s[2:]
			dir = dir.enter(v)
		case v.s == "-c" || v.s == "--git-dir" || v.s == "--work-tree" || v.s == "--namespace" || v.s == "--config-env":
			i++
		case !strings.HasPrefix(v.s, "-"):
			return dir
		}
	}
	return dir
}

// condImpliesCD reports whether a condition can hold only if every cd in it ran and succeeded: each
// cd is a member of an && chain that is the condition's last statement. `cd x || true`, `test || cd x`
// and `cd x; true` can all hold without the cd.
func condImpliesCD(cond []*syntax.Stmt) bool {
	for i, st := range cond {
		if !stmtImpliesCD(st, i == len(cond)-1) {
			return false
		}
	}
	return true
}

func stmtImpliesCD(st *syntax.Stmt, chain bool) bool {
	if st == nil || !hasCD(st) {
		return true
	}
	if !chain || st.Negated || st.Background || st.Coprocess {
		return false
	}
	switch x := st.Cmd.(type) {
	case *syntax.CallExpr:
		return true
	case *syntax.BinaryCmd:
		return x.Op == syntax.AndStmt && stmtImpliesCD(x.X, true) && stmtImpliesCD(x.Y, true)
	}
	return false
}

// hasCD reports whether a cd command appears anywhere in node. It names the command the way
// extractCall does, so that `command -- cd x` and `builtin cd x` count.
func hasCD(node syntax.Node) bool {
	found := false
	syntax.Walk(node, func(n syntax.Node) bool {
		call, ok := n.(*syntax.CallExpr)
		if !ok || found || len(call.Args) == 0 {
			return !found
		}
		words := make([]string, 0, len(call.Args))
		for _, w := range call.Args {
			words = append(words, wordString(w))
		}
		_, base, _ := unwrapPrefix(words[0], filepath.Base(words[0]), words[1:])
		found = base == "cd"
		return !found
	})
	return found
}

// workDir is a working directory. When computed is set it depends on runtime expansion or on whether
// a cd succeeds, and path is only a rendering of it.
type workDir struct {
	path     string
	computed bool

	cds        int // how many cd commands led here
	negatedCDs int // how many of them ran in a statement negated with !
}

// value expands w in a shell that runs in d. A word that does not expand to exactly one known field
// is not literal.
func (d workDir) value(w *syntax.Word) word {
	pwd := d.path
	if d.computed {
		pwd = "" // $PWD is unknown
	}
	if f := expandWord(w, pwd); len(f) == 1 {
		return f[0]
	}
	return word{s: wordString(w)}
}

// enter returns the directory that v names relative to d. An empty v names d itself.
func (d workDir) enter(v word) workDir {
	if v.s == "" {
		return d
	}
	anchored := filepath.IsAbs(v.s) || v.s == "~" || strings.HasPrefix(v.s, "~/")
	return workDir{
		path:     resolveCandidate(d.path, v.s),
		computed: !v.lit || (d.computed && !anchored),
	}
}

// cd returns the working directory after cd runs in d with args.
func (d workDir) cd(args []*syntax.Word) workDir {
	to := d.cdTarget(args)
	to.cds, to.negatedCDs = d.cds+1, d.negatedCDs
	return to
}

func (d workDir) cdTarget(args []*syntax.Word) workDir {
	options := true
	for _, w := range args {
		v := d.value(w)
		switch {
		case v.s == "-":
			return workDir{path: d.path, computed: true}
		case options && v.lit && strings.HasPrefix(v.s, "-"):
			options = v.s != "--"
		default:
			return d.enter(v)
		}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return d
	}
	return d.enter(word{s: home, lit: true})
}

func applyCD(cwd string, args []string) string {
	target := ""
	for _, a := range args {
		if a == "--" || a == "-L" || a == "-P" {
			continue
		}
		target = a
		break
	}
	if target == "" {
		if home, err := os.UserHomeDir(); err == nil {
			return resolveCandidate(cwd, home)
		}
		return cwd
	}
	if target == "-" {
		return cwd
	}
	return resolveCandidate(cwd, target)
}

func resolveCandidate(cwd, raw string) string {
	if raw == "" {
		return ""
	}
	p := raw
	if p == "~" || strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			if p == "~" {
				p = home
			} else {
				p = filepath.Join(home, p[2:])
			}
		}
	}
	if !filepath.IsAbs(p) && cwd != "" {
		p = filepath.Join(cwd, p)
	}
	p = filepath.Clean(p)
	if resolved, err := evalSymlinksBestEffort(p); err == nil && resolved != "" {
		return resolved
	}
	return p
}

// evalSymlinksBestEffort resolves symlinks for existing paths or the deepest existing ancestor.
func evalSymlinksBestEffort(path string) (string, error) {
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		return resolved, nil
	}
	var tail []string
	cur := path
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return path, nil
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			slices.Reverse(tail)
			return filepath.Join(append([]string{resolved}, tail...)...), nil
		}
	}
}

// wordString renders a syntax.Word to its unquoted string value where literal,
// falling back to the syntax printer for dynamic expansions.
func wordString(w *syntax.Word) string {
	if w == nil {
		return ""
	}
	var b strings.Builder
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			b.WriteString(p.Value)
		case *syntax.SglQuoted:
			b.WriteString(p.Value)
		case *syntax.DblQuoted:
			for _, dp := range p.Parts {
				if lit, ok := dp.(*syntax.Lit); ok {
					b.WriteString(lit.Value)
				} else {
					b.WriteString(printNode(dp))
				}
			}
		default:
			b.WriteString(printNode(p))
		}
	}
	return b.String()
}

func printNode(n syntax.Node) string {
	var buf bytes.Buffer
	_ = syntax.NewPrinter().Print(&buf, n)
	return buf.String()
}
