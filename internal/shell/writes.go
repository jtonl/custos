package shell

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// Write is a filesystem location a command is known to modify.
type Write struct {
	Target string `json:"target"` // as written, relative to the command's CWD
	// Tree means the operation can create, replace or remove everything below Target.
	Tree bool `json:"tree,omitempty"`
	// Names are the entries created inside Target when it is a directory (cp, mv, ln, install).
	Names []string `json:"names,omitempty"`
	// IntoDir means Target must be a directory (cp -t DIR).
	IntoDir bool `json:"into_dir,omitempty"`
}

// mutatorOptions lists the options that take a value for each recognized file-mutating command.
var mutatorOptions = map[string]struct {
	short string
	long  []string
}{
	"rm":       {},
	"rmdir":    {},
	"unlink":   {},
	"tee":      {},
	"mkdir":    {short: "m", long: []string{"mode"}},
	"touch":    {short: "drt", long: []string{"date", "reference", "time"}},
	"truncate": {short: "sr", long: []string{"size", "reference"}},
	"shred":    {short: "ns", long: []string{"iterations", "size", "random-source"}},
	"chmod":    {long: []string{"reference"}},
	"chown":    {long: []string{"reference", "from"}},
	"chgrp":    {long: []string{"reference"}},
	"cp":       {short: "tS", long: []string{"target-directory", "suffix"}},
	"mv":       {short: "tS", long: []string{"target-directory", "suffix"}},
	"ln":       {short: "tS", long: []string{"target-directory", "suffix"}},
	"install":  {short: "tSmog", long: []string{"target-directory", "suffix", "mode", "owner", "group"}},
	"rsync":    {short: "efBTM", long: []string{"rsh", "filter", "exclude", "include", "exclude-from", "include-from", "files-from", "temp-dir"}},
	"dd":       {},
	"sed":      {short: "efl", long: []string{"expression", "file", "line-length"}},
}

var (
	symbolicModeFlag = regexp.MustCompile(`^-[rwxXstugoa,=+-]+$`)
	deviceSink       = regexp.MustCompile(`^/dev/(null|stdout|stderr|tty|fd/[0-9]+)$`)
	remotePath       = regexp.MustCompile(`^[^/]*:`)
)

// commandWrites returns the locations a file-mutating command modifies and whether it modifies
// files at all. Targets computed at runtime are omitted, so mutates can be true with no targets.
func commandWrites(base string, args []word) (writes []Write, mutates bool) {
	spec, ok := mutatorOptions[base]
	if !ok {
		return nil, false
	}
	modeInFlag := false
	if base == "chmod" {
		args = slices.DeleteFunc(slices.Clone(args), func(a word) bool {
			isMode := symbolicModeFlag.MatchString(a.s)
			modeInFlag = modeInFlag || isMode
			return isMode
		})
	}
	opts, operands := parseOptions(args, spec.short, spec.long, true)
	value := func(names ...string) (word, bool) {
		for _, o := range opts {
			if slices.Contains(names, o.name) {
				return o.val, true
			}
		}
		return word{}, false
	}
	has := func(names ...string) bool { _, ok := value(names...); return ok }
	add := func(target word, wr Write) {
		if target.lit && target.s != "" {
			wr.Target = target.s
			writes = append(writes, wr)
		}
	}
	each := func(targets []word, tree bool) {
		for _, t := range targets {
			add(t, Write{Tree: tree})
		}
	}

	switch base {
	case "rm":
		each(operands, has("r", "R", "recursive"))
	case "chmod", "chown", "chgrp":
		if !modeInFlag && !has("reference") && len(operands) > 0 {
			operands = operands[1:] // mode or owner
		}
		each(operands, false)
	case "sed":
		if !has("i", "in-place") {
			return nil, false
		}
		if !has("e", "expression", "f", "file") && len(operands) > 0 {
			operands = operands[1:] // script
		}
		each(operands, false)
	case "dd":
		for _, o := range operands {
			if target, ok := strings.CutPrefix(o.s, "of="); ok {
				add(word{s: target, lit: o.lit}, Write{})
				mutates = true
			}
		}
		return writes, mutates
	case "cp", "mv", "ln", "install", "rsync":
		if base == "install" && has("d", "directory") {
			each(operands, false)
			break
		}
		dest, into := value("t", "target-directory")
		sources := operands
		switch {
		case into:
		case len(operands) > 1:
			dest, sources = operands[len(operands)-1], operands[:len(operands)-1]
		case len(operands) == 1 && base == "ln":
			dest, into = word{s: ".", lit: true}, true
		default:
			return nil, true
		}
		if base == "mv" {
			each(sources, true)
		}
		if base == "rsync" && remotePath.MatchString(dest.s) {
			return writes, true
		}
		var names []string
		for _, s := range sources {
			if n := filepath.Base(s.s); s.lit && n != "." && n != ".." && n != "/" {
				names = append(names, n)
			}
		}
		add(dest, Write{Tree: base != "install", Names: names, IntoDir: into})
	default:
		each(operands, false)
	}
	return writes, true
}

// redirectWrites returns the files opened for writing by redirections.
func redirectWrites(redirs []*syntax.Redirect, cwd string) (writes []Write, mutates bool) {
	for _, r := range redirs {
		switch r.Op.String() {
		case ">", ">>", "&>", "&>>", ">|", ">&", "<>":
		default:
			continue
		}
		for _, t := range expandWord(r.Word, cwd) {
			if r.Op.String() == ">&" && strings.Trim(t.s, "0123456789-") == "" {
				continue // duplicates or closes a descriptor
			}
			if deviceSink.MatchString(t.s) {
				continue
			}
			mutates = true
			if t.lit {
				writes = append(writes, Write{Target: t.s})
			}
		}
	}
	return writes, mutates
}
