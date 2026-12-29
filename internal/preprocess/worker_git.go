package preprocess

import (
	"context"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/jtonl/custos/internal/shell"
)

// WorkerPush is one `git push` with its real destination resolved against the repository.
type WorkerPush struct {
	Remote      string   `json:"remote"`
	RemoteIsURL bool     `json:"remote_is_url"`
	RemoteURLs  []string `json:"remote_urls"` // every push URL of the remote; empty when it has none
	// Broad is the option that pushes more than the named refs, such as --all.
	Broad   string   `json:"broad,omitempty"`
	Targets []string `json:"targets"` // destination refs without refs/heads/
	// UsesHead and UsesConfig mean the destination depends on the checked-out branch, or on push.*
	// and branch.* settings, so an earlier command on the same line could change it.
	UsesHead   bool   `json:"uses_head"`
	UsesConfig bool   `json:"uses_config"`
	Unresolved string `json:"unresolved,omitempty"`
}

func resolvePush(ctx context.Context, cmd shell.Command) WorkerPush {
	p := WorkerPush{RemoteURLs: []string{}, Targets: []string{}}
	opts, operands := shell.Options(cmd.GitRest, "o", []string{"repo", "push-option", "receive-pack", "exec"})
	for _, o := range opts {
		// git accepts unambiguous prefixes of long options.
		for _, broad := range []string{"all", "branches", "mirror", "tags", "follow-tags"} {
			if len(o.Name) > 1 && strings.HasPrefix(broad, o.Name) {
				p.Broad = "--" + broad
			}
		}
		if o.Name == "repo" {
			p.Remote = o.Value
		}
	}
	if cmd.ViaXargs {
		p.Unresolved = "its arguments are read from stdin"
		return p
	}
	if cmd.GitDirOverride {
		p.Unresolved = "--git-dir or --work-tree selects another repository"
		return p
	}

	var refspecs []string
	if len(operands) > 0 {
		p.Remote, refspecs = operands[0], operands[1:]
	}
	if strings.Contains(p.Remote, ":") || (p.Remote != "" && strings.ContainsAny(p.Remote[:1], "/.~")) {
		p.RemoteIsURL = true
		return p
	}

	dir := cmd.GitDir
	if len(refspecs) == 0 {
		p.resolveBare(ctx, dir)
	}
	for _, spec := range refspecs {
		p.addRefspec(ctx, dir, strings.TrimPrefix(spec, "+"))
	}
	if p.Remote != "" {
		p.RemoteURLs = gitLines(ctx, dir, "remote", "get-url", "--push", "--all", p.Remote)
	}
	return p
}

// resolveBare finds where a push without refspecs goes.
func (p *WorkerPush) resolveBare(ctx context.Context, dir string) {
	p.UsesHead, p.UsesConfig = true, true
	branch := gitCurrentBranch(ctx, dir)
	if branch == "" {
		p.Unresolved = "there is no current branch"
		return
	}
	remote := "origin"
	if name := gitLines(ctx, dir, "for-each-ref", "--format=%(push:remotename)", "refs/heads/"+branch); len(name) > 0 {
		remote = name[0]
	}
	if p.Remote != "" && p.Remote != remote {
		p.Unresolved = "the remote is not the current branch's push remote; name the branch explicitly"
		return
	}
	p.Remote = remote

	specs := gitLines(ctx, dir, "config", "--get-all", "remote."+remote+".push")
	if len(specs) > 1 || (len(specs) == 1 && strings.Contains(specs[0], "*")) || slices.Contains(specs, ":") ||
		slices.Contains(gitLines(ctx, dir, "config", "--get", "push.default"), "matching") ||
		slices.Contains(gitLines(ctx, dir, "config", "--type=bool", "--get", "remote."+remote+".mirror"), "true") {
		p.Unresolved = "the repository's push configuration can update several branches"
		return
	}
	ref := gitLines(ctx, dir, "rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{push}")
	if len(ref) != 1 || !strings.HasPrefix(ref[0], remote+"/") {
		p.Unresolved = "@{push} does not resolve; name the remote and branch explicitly"
		return
	}
	p.Targets = append(p.Targets, strings.TrimPrefix(ref[0], remote+"/"))
}

func (p *WorkerPush) addRefspec(ctx context.Context, dir, spec string) {
	src, dst, explicit := strings.Cut(spec, ":")
	if !explicit {
		p.UsesConfig = true
		if src == "HEAD" || src == "@" {
			p.UsesHead = true
			src = gitCurrentBranch(ctx, dir)
		}
		dst = src
		// Without ":dst", git maps the source through these settings.
		if len(gitLines(ctx, dir, "config", "--get-all", "remote."+p.Remote+".push")) > 0 {
			p.Unresolved = "remote." + p.Remote + ".push remaps it; write the refspec as src:dst"
		}
		if mode := gitLines(ctx, dir, "config", "--get", "push.default"); len(mode) == 1 && (mode[0] == "upstream" || mode[0] == "tracking") {
			branch := strings.TrimPrefix(src, "refs/heads/")
			if merge := gitLines(ctx, dir, "config", "--get", "branch."+branch+".merge"); len(merge) == 1 {
				dst = merge[0]
			}
		}
	}
	if dst == "" {
		p.Unresolved = "the refspec names no destination branch"
		return
	}
	p.Targets = append(p.Targets, strings.TrimPrefix(dst, "refs/heads/"))
}

// gitLines runs a git lookup in dir and returns its non-empty output lines, or none on failure.
func gitLines(ctx context.Context, dir string, args ...string) []string {
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, "git", append([]string{"-C", dir}, args...)...).Output()
	if err != nil {
		return []string{}
	}
	lines := []string{}
	for _, l := range strings.Split(string(out), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			lines = append(lines, l)
		}
	}
	return lines
}

// WorkerTool is an invocation of a CLI whose subcommands are restricted.
type WorkerTool struct {
	Name string `json:"name"`
	// Subcommands holds each possible reading of the leading words. There is more than one when a
	// flag may or may not take the next word as its value.
	Subcommands [][]string `json:"subcommands"`
	Ambiguous   bool       `json:"ambiguous"` // too many readings to list
	ViaXargs    bool       `json:"via_xargs"`
	Approves    bool       `json:"approves"` // gh pr review --approve
	API         *GHAPICall `json:"api,omitempty"`
}

// GHAPICall summarizes the parts of `gh api` that decide its HTTP method.
type GHAPICall struct {
	Methods    []string `json:"methods"`
	SendsInput bool     `json:"sends_input"` // -f, -F or --input, which imply POST
	Endpoint   string   `json:"endpoint"`
}

func describeTool(cmd shell.Command) WorkerTool {
	t := WorkerTool{Name: cmd.BaseName, ViaXargs: cmd.ViaXargs}
	t.Subcommands, t.Ambiguous = subcommandReadings(cmd.Args)
	if cmd.BaseName != "gh" {
		return t
	}

	opts, _ := shell.Options(cmd.Args, "bFR", []string{"body", "body-file", "repo"})
	t.Approves = slices.ContainsFunc(opts, func(o shell.Option) bool { return o.Name == "a" || o.Name == "approve" })

	if i := slices.Index(cmd.Args, "api"); i >= 0 {
		opts, operands := shell.Options(cmd.Args[i+1:], "XfFHqtp", []string{
			"method", "field", "raw-field", "header", "input", "hostname", "jq", "template", "cache", "preview",
		})
		api := &GHAPICall{Methods: []string{}}
		for _, o := range opts {
			switch o.Name {
			case "X", "method":
				api.Methods = append(api.Methods, strings.ToUpper(strings.TrimPrefix(o.Value, "=")))
			case "f", "F", "field", "raw-field", "input":
				api.SendsInput = true
			}
		}
		if len(operands) > 0 {
			api.Endpoint = strings.Trim(operands[0], "/")
		}
		t.API = api
	}
	return t
}

// subcommandReadings returns the possible sequences of leading non-flag words in args.
func subcommandReadings(args []string) (readings [][]string, ambiguous bool) {
	const maxWords, maxSteps = 4, 2000
	seen := map[string]bool{}
	steps := 0
	var read func(i int, words []string)
	read = func(i int, words []string) {
		if steps++; steps > maxSteps {
			ambiguous = true
			return
		}
		for ; i < len(args) && len(words) < maxWords; i++ {
			a := args[i]
			if !strings.HasPrefix(a, "-") {
				words = append(slices.Clone(words), a)
				continue
			}
			if a != "--" && !strings.Contains(a, "=") && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				read(i+2, words) // the next word is this flag's value
			}
		}
		if key := strings.Join(words, "\x00"); len(words) > 0 && !seen[key] {
			seen[key] = true
			readings = append(readings, words)
		}
	}
	read(0, nil)
	if readings == nil {
		readings = [][]string{}
	}
	return readings, ambiguous
}
