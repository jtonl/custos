package preprocess

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/jtonl/custos/internal/shell"
)

// WorkerWrite is one location a tool call would modify, checked against the worker's scope.
type WorkerWrite struct {
	Command string `json:"command"`
	Path    string `json:"path"`
	// Inside is true when the path resolves under the worktree root or another writable root.
	Inside bool `json:"inside"`
	// Rels are the worktree-relative names of the path, before and after resolving symlinks.
	Rels []string `json:"rels,omitempty"`
	Tree bool     `json:"tree,omitempty"`
	// Unresolved means the tool input does not name its target.
	Unresolved bool `json:"unresolved,omitempty"`
}

type writeScope struct {
	root     string // canonical, empty when invalid
	rawRoot  string
	writable []string
}

func newWriteScope(root, rawRoot string, envExtra, cfgExtra []string) writeScope {
	s := writeScope{root: root, rawRoot: filepath.Clean(rawRoot)}
	if root != "" {
		s.writable = append(s.writable, root)
	}
	s.writable = append(s.writable, envExtra...)
	for _, dir := range append([]string{os.Getenv("TMPDIR")}, cfgExtra...) {
		if dir = expandHome(dir); filepath.IsAbs(dir) {
			s.writable = append(s.writable, followSymlinks(dir))
		}
	}
	return s
}

func (s writeScope) check(command, cwd, raw string, tree bool) WorkerWrite {
	if strings.Contains(raw, "${") {
		return WorkerWrite{Command: command, Path: raw, Unresolved: true}
	}
	p := expandHome(raw)
	if !filepath.IsAbs(p) {
		p = cwd + "/" + p
	}
	lexical := filepath.Clean(p)
	// The kernel applies ".." after following a symlink; tools often clean the path first.
	resolved := []string{followSymlinks(p), followSymlinks(lexical)}

	w := WorkerWrite{Command: command, Path: lexical, Tree: tree, Inside: true}
	for _, r := range resolved {
		if !slices.ContainsFunc(s.writable, func(dir string) bool { _, ok := relativeTo(dir, r); return ok }) {
			w.Inside = false
		}
	}
	relRoots := s.writable
	if s.root != "" {
		relRoots = append(slices.Clone(s.writable), s.rawRoot)
	}
	for _, c := range append(resolved, lexical) {
		for _, root := range relRoots {
			if rel, ok := relativeTo(root, c); ok && !slices.Contains(w.Rels, rel) {
				w.Rels = append(w.Rels, rel)
			}
		}
	}
	return w
}

func (s writeScope) shellWrites(a shell.Analysis) []WorkerWrite {
	var out []WorkerWrite
	for _, cmd := range a.Commands {
		name := cmd.BaseName
		if name == "" {
			name = "redirection"
		}
		for _, wr := range cmd.Writes {
			dir := expandHome(wr.Target)
			if !filepath.IsAbs(dir) {
				dir = cmd.CWD + "/" + dir
			}
			info, err := os.Stat(dir)
			isDir := wr.IntoDir || (err == nil && info.IsDir())
			// Copying or moving into an existing directory touches only the named entries.
			out = append(out, s.check(name, cmd.CWD, wr.Target, wr.Tree && !(isDir && len(wr.Names) > 0)))
			if isDir || strings.HasSuffix(wr.Target, "/") {
				for _, entry := range wr.Names {
					out = append(out, s.check(name, cmd.CWD, wr.Target+"/"+entry, wr.Tree))
				}
			}
		}
	}
	return out
}

func (s writeScope) fileToolWrites(ev Event, cwd string) []WorkerWrite {
	var raws []string
	add := func(m map[string]any, keys ...string) {
		for _, k := range keys {
			if v, ok := m[k].(string); ok && v != "" && !slices.Contains(raws, v) {
				raws = append(raws, v)
			}
		}
	}
	add(ev.ToolInput, "file_path", "path", "notebook_path")
	if edits, ok := ev.ToolInput["edits"].([]any); ok {
		for _, e := range edits {
			if m, ok := e.(map[string]any); ok {
				add(m, "file_path")
			}
		}
	}
	// Codex patches arrive as Edit or MultiEdit and can also move files.
	if ev.ToolName == "Edit" || ev.ToolName == "MultiEdit" {
		for _, k := range []string{"input", "patch", "content", "raw_exec"} {
			if text, ok := ev.ToolInput[k].(string); ok {
				raws = append(raws, patchPaths(text)...)
			}
		}
	}
	if len(raws) == 0 {
		return []WorkerWrite{{Command: ev.ToolName, Unresolved: true}}
	}
	var out []WorkerWrite
	for _, raw := range raws {
		out = append(out, s.check(ev.ToolName, cwd, strings.TrimPrefix(raw, "file://"), false))
	}
	return out
}

var patchHeader = regexp.MustCompile(`(?m)^\*\*\*\s+(?:(?:Update|Add|Delete)\s+File|Move\s+to):\s+(.+?)\s*$`)

// patchPaths lists every file named by an apply_patch body, including move destinations. The body
// may be a JavaScript string literal, where newlines appear as the two characters \n.
func patchPaths(text string) []string {
	var out []string
	for _, m := range patchHeader.FindAllStringSubmatch(strings.ReplaceAll(text, `\n`, "\n"), -1) {
		if !slices.Contains(out, m[1]) {
			out = append(out, m[1])
		}
	}
	return out
}

func expandHome(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return home + p[1:]
		}
	}
	return p
}

// relativeTo returns p relative to dir, and false when p is not dir or below it.
func relativeTo(dir, p string) (string, bool) {
	rel, err := filepath.Rel(dir, p)
	if err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
		return "", false
	}
	return rel, true
}

// followSymlinks resolves an absolute path the way the kernel does when creating a file, including
// links whose target does not exist yet. Missing components are kept as written.
func followSymlinks(p string) string {
	const maxLinks = 255
	pending := strings.Split(p, "/")
	cur := "/"
	links := 0
	for len(pending) > 0 {
		part := pending[0]
		pending = pending[1:]
		switch part {
		case "", ".":
			continue
		case "..":
			cur = filepath.Dir(cur)
			continue
		}
		next := filepath.Join(cur, part)
		target, err := os.Readlink(next)
		if err != nil || links >= maxLinks {
			cur = next
			continue
		}
		links++
		if filepath.IsAbs(target) {
			cur = "/"
		}
		pending = append(strings.Split(target, "/"), pending...)
	}
	return cur
}
