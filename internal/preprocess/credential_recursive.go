package preprocess

import (
	"context"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/gobwas/glob"

	"github.com/jtonl/custos/internal/config"
	"github.com/jtonl/custos/internal/shell"
)

// credMatcher tests a path against the credential patterns. It must agree with
// paths.matches_credential_path in the policy helpers; a test compares the two.
type credMatcher struct {
	files    []*glob.Pattern
	dirGlobs map[string]*glob.Pattern
	dirs     []string
	allow    []string
}

func newCredMatcher(cfg config.CredentialGuardConfig) *credMatcher {
	m := &credMatcher{dirGlobs: map[string]*glob.Pattern{}}
	for _, pat := range cfg.FilePatterns {
		if g, err := glob.Compile(strings.ToLower(pat), '/'); err == nil {
			m.files = append(m.files, g)
		}
	}
	for _, pat := range cfg.DirectoryPatterns {
		pat = strings.ToLower(pat)
		m.dirs = append(m.dirs, pat)
		if strings.Contains(pat, "*") {
			// The policy calls glob.match with no delimiters, which OPA reads as ".".
			if g, err := glob.Compile("**"+pat, '.'); err == nil {
				m.dirGlobs[pat] = g
			}
		}
	}
	for _, s := range cfg.AllowSuffixes {
		m.allow = append(m.allow, strings.ToLower(s))
	}
	return m
}

// MatchesCredentialPath reports whether path matches the credential patterns of cfg.
func MatchesCredentialPath(cfg config.CredentialGuardConfig, path string) bool {
	return newCredMatcher(cfg).match(path)
}

func (m *credMatcher) match(p string) bool {
	if p == "" {
		return false
	}
	norm := strings.ToLower(strings.ReplaceAll(p, `\`, "/"))
	for _, s := range m.allow {
		if strings.HasSuffix(norm, s) {
			return false
		}
	}
	base := path.Base(strings.TrimRight(norm, "/"))
	for _, g := range m.files {
		if g.Match(base) {
			return true
		}
	}
	for _, pat := range m.dirs {
		switch {
		case strings.Contains(pat, "*"):
			if g := m.dirGlobs[pat]; g != nil && g.Match(norm) {
				return true
			}
		case strings.HasSuffix(pat, "/"):
			if strings.Contains(norm, pat) || strings.HasSuffix(norm, strings.TrimRight(pat, "/")) {
				return true
			}
		default:
			if strings.HasSuffix(norm, pat) || strings.Contains(norm, pat+"/") {
				return true
			}
		}
	}
	return false
}

// recursiveSpec describes a command that reads whole directories.
type recursiveSpec struct {
	roots   []string
	include []string // base-name globs; when set, a file must match one
	exclude []string // base-name globs of files left out
	skipDir []string // base-name globs of directories left out
	// keep decides for a credential file whether the command would read it.
	keep func(root, file string) bool
}

// recursive records credential files inside the directories a command reads as a whole.
func (p *credPass) recursive(cmd shell.Command, args []string) {
	spec, ok := p.recursiveSpec(cmd, args)
	if !ok {
		return
	}
	if p.matcher == nil {
		p.matcher = newCredMatcher(p.cfg)
	}
	limit := p.cfg.RecursiveMaxEntries
	if limit <= 0 {
		limit = 10000
	}
	hits := 0
	for _, raw := range spec.roots {
		if strings.ContainsAny(raw, "$`*?[") {
			continue
		}
		root := ResolvePath(cmd.CWD, raw)
		if info, err := os.Stat(root); err != nil || !info.IsDir() {
			continue
		}
		_ = filepath.WalkDir(root, func(file string, d fs.DirEntry, err error) error {
			if err != nil {
				if d != nil && d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			p.walked++
			if p.walked > limit {
				p.out.Unresolved = append(p.out.Unresolved, Unresolved{Command: cmd.BaseName, Reason: "directory walk stopped at the entry limit"})
				return fs.SkipAll
			}
			name := d.Name()
			if d.IsDir() {
				if file != root && (name == ".git" || matchAny(spec.skipDir, name)) {
					return fs.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() || !p.matcher.match(file) {
				return nil
			}
			if matchAny(spec.exclude, name) || (len(spec.include) > 0 && !matchAny(spec.include, name)) {
				return nil
			}
			if spec.keep != nil && !spec.keep(root, file) {
				return nil
			}
			p.out.RecursiveHits = append(p.out.RecursiveHits, RecursiveHit{Command: cmd.BaseName, Dir: root, File: file})
			hits++
			if hits >= maxRecursiveHits {
				return fs.SkipAll
			}
			return nil
		})
		if hits >= maxRecursiveHits || p.walked > limit {
			return
		}
	}
}

func matchAny(globs []string, name string) bool {
	for _, g := range globs {
		if ok, _ := filepath.Match(g, name); ok {
			return true
		}
	}
	return false
}

func hasOpt(opts []shell.Option, names ...string) bool {
	return slices.ContainsFunc(opts, func(o shell.Option) bool { return slices.Contains(names, o.Name) })
}

func optValues(opts []shell.Option, names ...string) []string {
	var out []string
	for _, o := range opts {
		if slices.Contains(names, o.Name) && o.Value != "" {
			out = append(out, strings.TrimSuffix(o.Value, "/"))
		}
	}
	return out
}

func (p *credPass) recursiveSpec(cmd shell.Command, args []string) (recursiveSpec, bool) {
	var spec recursiveSpec
	none := recursiveSpec{}
	switch cmd.BaseName {
	case "grep", "egrep", "fgrep", "rgrep":
		opts, ops := shell.Options(args, "efmABCdD", []string{
			"regexp", "file", "max-count", "after-context", "before-context", "context",
			"include", "exclude", "exclude-dir", "exclude-from", "devices", "directories", "label",
		})
		rec := cmd.BaseName == "rgrep" || hasOpt(opts, "r", "R", "recursive", "dereference-recursive")
		rec = rec || slices.Contains(optValues(opts, "d", "directories"), "recurse")
		// Options that print file names or counts show no file content.
		if !rec || hasOpt(opts, "l", "L", "c", "q", "files-with-matches", "files-without-match", "count", "quiet", "silent") {
			return none, false
		}
		if !hasOpt(opts, "e", "f", "regexp", "file") && len(ops) > 0 {
			ops = ops[1:]
		}
		if len(ops) == 0 {
			ops = []string{"."}
		}
		spec.roots = ops
		spec.include = optValues(opts, "include")
		spec.exclude = optValues(opts, "exclude")
		spec.skipDir = optValues(opts, "exclude-dir")
		return spec, true

	case "rg":
		opts, ops := shell.Options(args, "efgtTmABCjMrdE", []string{
			"regexp", "file", "glob", "iglob", "type", "type-not", "max-count", "after-context",
			"before-context", "context", "threads", "max-columns", "replace", "max-depth", "encoding",
			"sort", "sortr", "colors", "path-separator", "pre", "pre-glob", "max-filesize", "engine",
			"context-separator", "ignore-file", "type-add", "type-clear",
		})
		if hasOpt(opts, "l", "c", "q", "files", "files-with-matches", "files-without-match", "count", "count-matches", "quiet", "type-list") {
			return none, false
		}
		unrestricted := 0
		for _, o := range opts {
			if o.Name == "u" || o.Name == "unrestricted" {
				unrestricted++
			}
		}
		noIgnore := unrestricted >= 1 || hasOpt(opts, "no-ignore", "no-ignore-vcs")
		hidden := unrestricted >= 2 || hasOpt(opts, "hidden", ".")
		if !hasOpt(opts, "e", "f", "regexp", "file") && len(ops) > 0 {
			ops = ops[1:]
		}
		if len(ops) == 0 {
			ops = []string{"."}
		}
		spec.roots = ops
		for _, g := range optValues(opts, "g", "glob", "iglob") {
			if strings.HasPrefix(g, "!") {
				spec.exclude = append(spec.exclude, path.Base(g[1:]))
			} else {
				spec.include = append(spec.include, path.Base(g))
			}
		}
		spec.keep = func(root, file string) bool {
			if !hidden && hiddenBelow(root, file) {
				return false
			}
			return noIgnore || !p.gitIgnored(file)
		}
		return spec, true

	case "git":
		if cmd.GitOp != "grep" {
			return none, false
		}
		if slices.ContainsFunc(cmd.GitFlags, func(f string) bool {
			return slices.Contains([]string{"-l", "-L", "-c", "-q", "--files-with-matches", "--name-only", "--files-without-match", "--count", "--quiet"}, f)
		}) {
			return none, false
		}
		dir := cmd.GitDir
		if dir == "" {
			dir = cmd.CWD
		}
		spec.roots = []string{dir}
		switch {
		case slices.Contains(cmd.GitFlags, "--no-index"):
		case slices.Contains(cmd.GitFlags, "--untracked"):
			spec.keep = func(_, file string) bool { return !p.gitIgnored(file) }
		default:
			spec.keep = func(_, file string) bool { return p.gitTracked(file) }
		}
		return spec, true

	case "tar", "bsdtar", "gtar":
		a := args
		create := false
		if len(a) > 0 && !strings.HasPrefix(a[0], "-") {
			bundle := a[0]
			a = a[1:]
			create = strings.ContainsAny(bundle, "cru")
			if strings.Contains(bundle, "f") && len(a) > 0 {
				a = a[1:]
			}
		}
		opts, ops := shell.Options(a, "fCbTXIHVLNgFKs", []string{
			"file", "directory", "exclude", "exclude-from", "files-from", "use-compress-program",
			"transform", "format", "owner", "group", "mode", "mtime", "newer", "strip-components",
		})
		if !create && !hasOpt(opts, "c", "r", "u", "create", "append", "update") {
			return none, false
		}
		base := ""
		if dirs := optValues(opts, "C", "directory"); len(dirs) > 0 {
			base = dirs[len(dirs)-1]
		}
		for _, o := range ops {
			if base != "" && !filepath.IsAbs(o) {
				o = filepath.Join(base, o)
			}
			spec.roots = append(spec.roots, o)
		}
		for _, x := range optValues(opts, "exclude") {
			spec.exclude = append(spec.exclude, path.Base(x))
			spec.skipDir = append(spec.skipDir, path.Base(x))
		}
		return spec, len(spec.roots) > 0

	case "zip":
		opts, ops := shell.Options(args, "bnt", nil)
		if !hasOpt(opts, "r", "R") || len(ops) < 2 {
			return none, false
		}
		spec.roots = ops[1:]
		return spec, true

	case "cp":
		opts, ops := shell.Options(args, "tS", []string{"target-directory", "suffix"})
		if !hasOpt(opts, "r", "R", "a", "recursive", "archive") {
			return none, false
		}
		if !hasOpt(opts, "t", "target-directory") {
			if len(ops) < 2 {
				return none, false
			}
			ops = ops[:len(ops)-1]
		}
		spec.roots = ops
		return spec, len(ops) > 0

	case "rsync", "scp":
		var opts []shell.Option
		var ops []string
		if cmd.BaseName == "scp" {
			opts, ops = shell.Options(args, "cFiJloPSD", nil)
			if !hasOpt(opts, "r") {
				return none, false
			}
		} else {
			opts, ops = shell.Options(args, "efTB", []string{
				"rsh", "exclude", "include", "filter", "files-from", "exclude-from", "include-from",
				"temp-dir", "partial-dir", "backup-dir", "suffix", "chmod", "chown", "compare-dest",
				"copy-dest", "link-dest", "log-file", "port", "password-file", "bwlimit", "max-size",
				"min-size", "timeout", "rsync-path", "out-format", "info", "debug",
			})
			for _, x := range optValues(opts, "exclude") {
				spec.exclude = append(spec.exclude, path.Base(x))
				spec.skipDir = append(spec.skipDir, path.Base(x))
			}
		}
		if len(ops) < 2 {
			return none, false
		}
		for _, o := range ops[:len(ops)-1] {
			if i := strings.Index(o, ":"); i > 0 && !strings.Contains(o[:i], "/") {
				continue // a remote source
			}
			spec.roots = append(spec.roots, o)
		}
		return spec, len(spec.roots) > 0
	}
	return none, false
}

// hiddenBelow reports whether any path component of file below root starts with a dot.
func hiddenBelow(root, file string) bool {
	rel, err := filepath.Rel(root, file)
	if err != nil {
		return false
	}
	for _, part := range strings.Split(filepath.ToSlash(rel), "/") {
		if strings.HasPrefix(part, ".") && part != "." && part != ".." {
			return true
		}
	}
	return false
}

func (p *credPass) git(dir string, args ...string) error {
	ctx, cancel := context.WithTimeout(p.ctx, 2*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "git", append([]string{"-C", dir}, args...)...).Run()
}

// gitIgnored reports whether git ignores file. Outside a repository nothing is ignored.
func (p *credPass) gitIgnored(file string) bool {
	return p.git(filepath.Dir(file), "check-ignore", "-q", "--", file) == nil
}

// gitTracked reports whether file is tracked by the repository it is in.
func (p *credPass) gitTracked(file string) bool {
	return p.git(filepath.Dir(file), "ls-files", "--error-unmatch", "--", file) == nil
}
