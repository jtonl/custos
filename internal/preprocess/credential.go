package preprocess

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/jtonl/custos/internal/config"
	"github.com/jtonl/custos/internal/shell"
)

// Credential holds the facts credential_guard needs beyond the plain arguments of a tool call.
type Credential struct {
	// Paths are files a call reaches without naming them as a plain argument. The policy tests
	// each against the credential patterns.
	Paths []CredentialPath `json:"paths,omitempty"`
	// RecursiveHits are credential files inside a directory that a command reads as a whole.
	RecursiveHits []RecursiveHit `json:"recursive_hits,omitempty"`
	// SecretSources are commands that print secrets which are not files.
	SecretSources []SecretSource `json:"secret_sources,omitempty"`
	// Content lists secret formats found in what the call writes or sends. Values are never kept.
	Content []ContentHit `json:"content,omitempty"`
	// Unresolved lists what could not be analysed, for the audit log.
	Unresolved []Unresolved `json:"unresolved,omitempty"`
}

// CredentialPath is one resolved path and how the call reaches it.
type CredentialPath struct {
	Path    string `json:"path"`
	Via     string `json:"via"`
	Command string `json:"command,omitempty"`
}

// RecursiveHit is a credential file found under a directory operand.
type RecursiveHit struct {
	Command string `json:"command"`
	Dir     string `json:"dir"`
	File    string `json:"file"`
}

// SecretSource is a command that prints a secret. Kind is "command", "env_dump" or "env_print".
type SecretSource struct {
	Kind    string `json:"kind"`
	Command string `json:"command"`
	Detail  string `json:"detail,omitempty"`
}

// Unresolved is a command, or part of one, that the analysis could not follow.
type Unresolved struct {
	Command string `json:"command"`
	Reason  string `json:"reason"`
}

const (
	maxCredentialPaths = 256
	maxGlobMatches     = 128
	maxRecursiveHits   = 3
	maxCredentialDepth = 4

	// maxVarBytes bounds a tracked variable's value and what substitution adds to one argument.
	// Values are followed to find file names, and Linux refuses a path of more than 4096 bytes
	// (PATH_MAX, less on macOS), so a longer value cannot name a file. Without a bound, `a=$a$a`
	// repeated in a short command doubles the value each time.
	maxVarBytes = 4096
	// maxSubstitutedBytes bounds what substitution adds over the whole command line, so that many
	// references to one long value stay cheap too: resolving 16 paths of the largest size takes a
	// fraction of a second, and hundreds of references of ordinary length still fit.
	maxSubstitutedBytes = 16 * maxVarBytes
)

var (
	varRef       = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)`)
	envRef       = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)([^}]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)`)
	codeLiteral  = regexp.MustCompile(`'([^'\n]{1,512})'|"([^"\n]{1,512})"`)
	envAccess    = regexp.MustCompile(`environ|getenv|process\.env|Deno\.env|ENV\[|\$ENV\{|%ENV|ENV\.fetch`)
	envDumpCode  = regexp.MustCompile(`print\(\s*(?:dict\(\s*)?os\.environ\s*\)|console\.log\(\s*process\.env\s*\)|\bp(?:uts|p)?\s+ENV\s*$`)
	upperName    = regexp.MustCompile(`[A-Z][A-Z0-9_]{2,}`)
	interpreters = regexp.MustCompile(`^(python[0-9.]*|node|nodejs|perl|ruby|php|deno|bun|lua|Rscript)$`)
	shellNames   = map[string]bool{"sh": true, "bash": true, "dash": true, "zsh": true, "ksh": true, "ash": true}
	codeFlags    = map[string]bool{"-c": true, "-e": true, "-E": true, "-p": true, "-r": true, "--eval": true, "--print": true}
	// knownTools are the tools whose arguments the other rules already read.
	knownTools = map[string]bool{
		"Bash": true, "Read": true, "Edit": true, "Write": true, "MultiEdit": true,
		"NotebookEdit": true, "Grep": true, "Glob": true, "WebFetch": true,
	}
)

// buildCredential gathers the credential facts for one event and marks verified helper commands
// in the shell analysis.
func buildCredential(ctx context.Context, ev Event, cwd string, sh *shell.Analysis, cfg config.CredentialGuardConfig) Credential {
	var out Credential
	if !cfg.Enabled || ev.HookEventName != "PreToolUse" {
		return out
	}
	p := &credPass{
		ctx:      ctx,
		cfg:      cfg,
		out:      &out,
		known:    map[string]struct{}{},
		seen:     map[string]struct{}{},
		vars:     map[string]string{},
		assigned: map[string]struct{}{},
		helpers:  newHelperCheck(cfg.AllowHelperCommands),
	}

	if cfg.ContentDetection {
		out.Content = contentHits(ctx, ev, sh)
		if sh != nil {
			for _, cmd := range sh.Commands {
				if cmd.IsGit && cmd.GitOp == "commit" && cmd.GitDirComputed {
					out.Unresolved = append(out.Unresolved, Unresolved{Command: "git", Reason: "staged changes were not scanned: the commit's directory is computed at run time"})
					break
				}
			}
		}
	}

	if ev.ToolName != "Bash" {
		if cfg.ScanToolInputs && !knownTools[ev.ToolName] {
			p.toolInputs(ev.ToolInput, cwd, 0)
		}
		return out
	}
	raw, _ := ev.ToolInput["command"].(string)
	if sh == nil || !sh.Parsed || strings.TrimSpace(raw) == "" {
		return out
	}

	p.helpers.tampered = helperTampering(raw, cfg.AllowHelperCommands)
	for i := range sh.Commands {
		c := &sh.Commands[i]
		c.TrustedHelper = p.helpers.trusted(c.RawName, c.Args, c.CWD)
		if !c.TrustedHelper {
			for _, pc := range c.PathCandidates {
				p.known[pc] = struct{}{}
			}
		}
	}

	wa := shell.AnalyzeWorker(raw, cwd)
	if !wa.Parsed {
		return out
	}
	p.commands(wa.Commands, 0)
	return out
}

type credPass struct {
	ctx      context.Context
	cfg      config.CredentialGuardConfig
	out      *Credential
	known    map[string]struct{} // paths the plain-argument rule already tests
	seen     map[string]struct{}
	vars     map[string]string   // variables assigned a known value earlier in the command line
	assigned map[string]struct{} // every variable the command line assigns
	helpers  *helperCheck
	matcher  *credMatcher
	walked   int

	substituted   int  // bytes substitute has added so far
	substituteCut bool // maxSubstitutedBytes was reached and reported
}

func (p *credPass) commands(cmds []shell.Command, depth int) {
	for _, cmd := range cmds {
		for _, as := range cmd.Assigns {
			p.assigned[as.Name] = struct{}{}
			// Only an assignment standing alone, or made by export and the like, reaches later commands.
			if cmd.RawName == "" || isDeclaration(cmd.BaseName) {
				value := p.substitute(as.Expanded)
				if as.Computed || len(value) > maxVarBytes || strings.ContainsAny(value, "$`") {
					delete(p.vars, as.Name)
				} else {
					p.vars[as.Name] = value
				}
			}
		}
		if cmd.Dynamic != "" && !(shellNames[cmd.BaseName] && hasHeredoc(cmd)) {
			p.out.Unresolved = append(p.out.Unresolved, Unresolved{Command: commandLabel(cmd), Reason: cmd.Dynamic})
		}
		if cmd.RawName == "" {
			continue
		}
		if p.helpers.trusted(cmd.RawName, cmd.Args, cmd.CWD) {
			continue
		}

		args := make([]string, len(cmd.NonProseArgs))
		for i, a := range cmd.NonProseArgs {
			args[i] = p.substitute(a)
		}

		if p.cfg.ResolveShell {
			for _, a := range args {
				for _, form := range pathForms(a, cmd.IsGit) {
					p.addForm(form, cmd)
				}
			}
			p.inlineCode(cmd, args, depth)
		}
		if p.cfg.RecursiveRead {
			p.recursive(cmd, args)
		}
		p.secretSources(cmd, args)
	}
}

func isDeclaration(base string) bool {
	switch base {
	case "export", "declare", "typeset", "readonly", "local":
		return true
	}
	return false
}

func hasHeredoc(cmd shell.Command) bool {
	return slices.ContainsFunc(cmd.Redirects, func(r shell.Redirect) bool { return r.Heredoc != "" })
}

func commandLabel(cmd shell.Command) string {
	if cmd.BaseName != "" {
		return cmd.BaseName
	}
	return "(shell)"
}

// substitute replaces references to variables that were assigned a known value. A reference whose
// value would exceed maxVarBytes for this argument, or maxSubstitutedBytes for the command line,
// is left as it is, like a reference to an unknown variable.
func (p *credPass) substitute(arg string) string {
	if len(p.vars) == 0 || !strings.Contains(arg, "$") {
		return arg
	}
	added := 0
	return varRef.ReplaceAllStringFunc(arg, func(m string) string {
		v, ok := p.vars[strings.Trim(m, "${}")]
		if !ok || added+len(v) > maxVarBytes {
			return m
		}
		if p.substituted+len(v) > maxSubstitutedBytes {
			if !p.substituteCut {
				p.substituteCut = true
				p.out.Unresolved = append(p.out.Unresolved, Unresolved{Command: "(shell)", Reason: "variable substitution stopped at the size limit"})
			}
			return m
		}
		added += len(v)
		p.substituted += len(v)
		return v
	})
}

// pathForms returns the file names an argument can carry besides its own text: the value of
// `--flag=value`, `-fvalue` and `key=value`, curl's `@file` and `<file`, and git's `rev:path`.
func pathForms(arg string, isGit bool) []string {
	var out []string
	add := func(s string) {
		if s = strings.TrimLeft(s, "@<"); s != "" {
			out = append(out, s)
		}
	}
	switch {
	case strings.HasPrefix(arg, "--"):
		if _, v, ok := strings.Cut(arg, "="); ok {
			add(v)
		}
		return out
	case strings.HasPrefix(arg, "-"):
		if len(arg) > 2 {
			add(strings.TrimPrefix(arg[2:], "="))
		}
		return out
	}
	add(arg)
	if k, v, ok := strings.Cut(arg, "="); ok && k != "" {
		add(v)
	}
	if isGit {
		if i := strings.LastIndex(arg, ":"); i >= 0 {
			add(arg[i+1:])
		}
	}
	return out
}

func (p *credPass) addForm(form string, cmd shell.Command) {
	if strings.ContainsAny(form, "$`") {
		return // still depends on runtime expansion
	}
	if !strings.ContainsAny(form, "*?[") {
		p.addPath(form, "argument", cmd.BaseName, cmd.CWD)
		return
	}
	for _, m := range expandGlob(cmd.CWD, form) {
		p.addPath(m, "glob "+form, cmd.BaseName, cmd.CWD)
	}
}

// expandGlob lists the files a shell would substitute for pattern. Like a shell, a wildcard does
// not match a leading dot.
func expandGlob(cwd, pattern string) []string {
	abs := pattern
	if abs == "~" || strings.HasPrefix(abs, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			abs = filepath.Join(home, strings.TrimPrefix(abs, "~"))
		}
	}
	if !filepath.IsAbs(abs) {
		abs = filepath.Join(cwd, abs)
	}
	matches, err := filepath.Glob(abs)
	if err != nil {
		return nil
	}
	dotPattern := strings.HasPrefix(filepath.Base(abs), ".")
	var out []string
	for _, m := range matches {
		if strings.HasPrefix(filepath.Base(m), ".") && !dotPattern {
			continue
		}
		out = append(out, m)
		if len(out) >= maxGlobMatches {
			break
		}
	}
	return out
}

func (p *credPass) addPath(raw, via, command, cwd string) {
	if raw == "" || len(p.out.Paths) >= maxCredentialPaths {
		return
	}
	resolved := ResolvePath(cwd, raw)
	if _, ok := p.known[resolved]; ok {
		return
	}
	if _, ok := p.seen[resolved]; ok {
		return
	}
	p.seen[resolved] = struct{}{}
	p.out.Paths = append(p.out.Paths, CredentialPath{Path: resolved, Via: via, Command: command})
}

// inlineCode reads the string literals of code given to an interpreter with -c or -e or in a
// here-document, and follows a here-document given to a shell.
func (p *credPass) inlineCode(cmd shell.Command, args []string, depth int) {
	var heredocs []string
	for _, r := range cmd.Redirects {
		if r.Heredoc != "" {
			heredocs = append(heredocs, r.Heredoc)
		}
	}
	switch {
	case shellNames[cmd.BaseName]:
		for _, body := range heredocs {
			if depth >= maxCredentialDepth {
				p.out.Unresolved = append(p.out.Unresolved, Unresolved{Command: cmd.BaseName, Reason: "here-documents nested too deeply"})
				return
			}
			if wa := shell.AnalyzeWorker(body, cmd.CWD); wa.Parsed {
				p.commands(wa.Commands, depth+1)
			}
		}
	case interpreters.MatchString(cmd.BaseName):
		code := heredocs
		for i, a := range args {
			if codeFlags[a] && i+1 < len(args) {
				code = append(code, args[i+1])
			}
		}
		for _, src := range code {
			p.codeEnvironment(cmd, src)
			for _, m := range codeLiteral.FindAllStringSubmatch(src, 64) {
				lit := m[1] + m[2]
				if strings.ContainsAny(lit, " \t") {
					continue
				}
				p.addPath(lit, "inline code", cmd.BaseName, cmd.CWD)
			}
		}
	}
}

// codeEnvironment records inline code that reads a secret variable, or all of them, from the
// environment. Code is not parsed, so reading a secret and printing it cannot be told apart.
func (p *credPass) codeEnvironment(cmd shell.Command, src string) {
	if !p.cfg.BlockEnvDump || !envAccess.MatchString(src) {
		return
	}
	if envDumpCode.MatchString(src) {
		p.out.SecretSources = append(p.out.SecretSources, SecretSource{Kind: "env_dump", Command: cmd.BaseName, Detail: cmd.BaseName + " inline code"})
		return
	}
	for _, name := range upperName.FindAllString(src, 64) {
		if p.secretName(name) {
			p.out.SecretSources = append(p.out.SecretSources, SecretSource{Kind: "env_print", Command: cmd.BaseName, Detail: name})
			return
		}
	}
}

// secretSources records commands that print secrets held outside files.
func (p *credPass) secretSources(cmd shell.Command, args []string) {
	add := func(kind, detail string) {
		p.out.SecretSources = append(p.out.SecretSources, SecretSource{Kind: kind, Command: cmd.BaseName, Detail: detail})
	}
	for _, pat := range p.cfg.SecretCommands {
		if matchesCommandPattern(cmd, args, pat) {
			add("command", pat)
			break
		}
	}
	if !p.cfg.BlockEnvDump {
		return
	}
	operands := slices.DeleteFunc(slices.Clone(args), func(a string) bool { return strings.HasPrefix(a, "-") })
	switch cmd.BaseName {
	case "env":
		// With a command to run, env was removed as a wrapper and this is that command instead.
		if !slices.Contains(args, "--help") && !slices.Contains(args, "--version") {
			add("env_dump", "env")
		}
	case "printenv":
		if len(operands) == 0 {
			add("env_dump", "printenv")
		}
		for _, name := range operands {
			if p.secretName(name) {
				add("env_print", name)
			}
		}
	case "set":
		if len(args) == 0 {
			add("env_dump", "set")
		}
	case "export", "declare", "typeset", "readonly":
		prints := cmd.BaseName == "export" || slices.Contains(args, "-p") || slices.Contains(args, "-x")
		valued := slices.ContainsFunc(cmd.Assigns, func(a shell.Assign) bool { return a.Value != "" })
		if !prints || valued || len(cmd.Unsets) > 0 || len(operands) > 0 {
			break
		}
		if len(cmd.Assigns) == 0 {
			add("env_dump", cmd.BaseName)
		} else if slices.Contains(args, "-p") {
			for _, as := range cmd.Assigns {
				if p.secretName(as.Name) {
					add("env_print", as.Name)
				}
			}
		}
	case "echo", "printf", "print":
		for _, a := range cmd.Args {
			for _, m := range envRef.FindAllStringSubmatch(a, -1) {
				name, op := m[1]+m[3], m[2]
				if strings.HasPrefix(op, ":+") || strings.HasPrefix(op, "+") {
					continue // prints a fixed word when the variable is set, not its value
				}
				if _, local := p.assigned[name]; !local && p.secretName(name) {
					add("env_print", name)
				}
			}
		}
	}
}

func (p *credPass) secretName(name string) bool {
	for _, pat := range p.cfg.SecretEnvPatterns {
		if ok, _ := filepath.Match(pat, name); ok {
			return true
		}
	}
	return false
}

// matchesCommandPattern reports whether cmd is the command a pattern names: a base name, then
// words that must appear together and in order among the non-flag arguments, then flags that must
// all be present.
func matchesCommandPattern(cmd shell.Command, args []string, pattern string) bool {
	words := strings.Fields(pattern)
	if len(words) == 0 || filepath.Base(words[0]) != cmd.BaseName {
		return false
	}
	var want, flags []string
	for _, w := range words[1:] {
		if strings.HasPrefix(w, "-") {
			flags = append(flags, w)
		} else {
			want = append(want, w)
		}
	}
	for _, f := range flags {
		if !slices.Contains(args, f) {
			return false
		}
	}
	if len(want) == 0 {
		return true
	}
	var have []string
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			have = append(have, a)
		}
	}
	for i := 0; i+len(want) <= len(have); i++ {
		if slices.Equal(have[i:i+len(want)], want) {
			return true
		}
	}
	return false
}

// toolInputs tests the path-like string arguments of a tool custos has no adapter for.
func (p *credPass) toolInputs(v any, cwd string, depth int) {
	if depth > 6 {
		return
	}
	switch x := v.(type) {
	case map[string]any:
		for _, item := range x {
			p.toolInputs(item, cwd, depth+1)
		}
	case []any:
		for _, item := range x {
			p.toolInputs(item, cwd, depth+1)
		}
	case string:
		if x == "" || len(x) > 1024 || strings.ContainsAny(x, " \t\n") {
			return
		}
		if strings.Contains(x, "://") && !strings.HasPrefix(x, "file://") {
			return
		}
		p.addPath(x, "tool input", "", cwd)
	}
}

// helperCheck decides whether a command is one of the configured credential helpers.
type helperCheck struct {
	entries  []string
	tampered bool
	resolved map[string]string
	self     string
}

func newHelperCheck(entries []string) *helperCheck {
	h := &helperCheck{entries: entries, resolved: map[string]string{}}
	if exe, err := os.Executable(); err == nil {
		h.self = evalOrSelf(exe)
	}
	return h
}

func evalOrSelf(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	return p
}

// lookup resolves a command name to the executable file it runs, or "".
func (h *helperCheck) lookup(name, cwd string) string {
	key := cwd + "\x00" + name
	if r, ok := h.resolved[key]; ok {
		return r
	}
	r := ""
	if strings.Contains(name, "/") {
		r = ResolvePath(cwd, name)
	} else if found, err := exec.LookPath(name); err == nil {
		if abs, err := filepath.Abs(found); err == nil {
			r = evalOrSelf(abs)
		}
	}
	h.resolved[key] = r
	return r
}

// trusted reports whether the command runs a configured helper. A name is not enough: the command
// must resolve to the same file as the helper, the command line must not redefine the name or the
// search path, and custos itself is a helper only for `fingerprint`.
func (h *helperCheck) trusted(rawName string, args []string, cwd string) bool {
	if rawName == "" || h.tampered || strings.ContainsAny(rawName, "$`*?[") {
		return false
	}
	target := h.lookup(rawName, cwd)
	if target == "" {
		return false
	}
	for _, entry := range h.entries {
		isCustos := filepath.Base(entry) == "custos"
		if target != h.lookup(entry, cwd) && !(isCustos && target == h.self) {
			continue
		}
		return !isCustos || (len(args) > 0 && args[0] == "fingerprint")
	}
	return false
}

// helperTampering reports whether the command line changes what a helper name runs: it assigns
// PATH, or defines a function or alias with a helper's name.
func helperTampering(raw string, entries []string) bool {
	if regexp.MustCompile(`(^|[^A-Za-z0-9_])PATH\+?=`).MatchString(raw) {
		return true
	}
	for _, entry := range entries {
		name := regexp.QuoteMeta(filepath.Base(entry))
		if regexp.MustCompile(`(^|[^A-Za-z0-9_./-])` + name + `\s*\(\s*\)|function\s+` + name + `([^A-Za-z0-9_]|$)|alias\s+(-\S+\s+)*` + name + `=`).MatchString(raw) {
			return true
		}
	}
	return false
}
