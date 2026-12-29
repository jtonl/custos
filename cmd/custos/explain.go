package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/jtonl/custos/internal/config"
	"github.com/jtonl/custos/internal/engine"
	"github.com/jtonl/custos/internal/preprocess"
)

type explainMatch struct {
	Action string `json:"action"`
	engine.Decision
}

type explanation struct {
	Command string `json:"command"`
	// Verdict is the strictest matching action: halt, deny, block, ask, warn or allow.
	Verdict string `json:"verdict"`
	// HookAction is what `custos eval` answers: block is enforced as deny, and warn as allow.
	HookAction string         `json:"hook_action"`
	Matches    []explainMatch `json:"matches"`
}

func explain(command string, f engine.Findings) explanation {
	e := explanation{Command: command, Verdict: "allow", HookAction: f.Verdict().Action, Matches: []explainMatch{}}
	// Strictest first, so the first match decides the verdict.
	for _, group := range []struct {
		action    string
		decisions []engine.Decision
	}{
		{"halt", f.Halts},
		{"deny", f.Denials},
		{"block", f.Blocks},
		{"ask", f.Asks},
		{"warn", f.Warnings},
	} {
		for _, d := range group.decisions {
			e.Matches = append(e.Matches, explainMatch{Action: group.action, Decision: d})
		}
	}
	if len(e.Matches) > 0 {
		e.Verdict = e.Matches[0].Action
	}
	return e
}

func runExplain(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("explain", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "text", "output format: text or json")
	configPath := fs.String("config", os.Getenv("CUSTOS_CONFIG"), "path to JSON policy config")
	policyDir := fs.String("policy-dir", os.Getenv("CUSTOS_POLICY_DIR"), "optional directory of extra .rego policies")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 || (*format != "text" && *format != "json") {
		fmt.Fprintln(stderr, `usage: custos explain [--format text|json] [--config path] [--policy-dir path] "<shell command>"`)
		return 2
	}
	command := fs.Arg(0)

	fail := func(err error) int {
		fmt.Fprintf(stderr, "custos explain: %v\n", err)
		return 1
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		return fail(err)
	}
	ctx := context.Background()
	eng, err := engine.New(ctx, *policyDir)
	if err != nil {
		return fail(err)
	}
	findings, err := eng.Findings(ctx, preprocess.Build(ctx, preprocess.Event{
		HookEventName: "PreToolUse",
		ToolName:      "Bash",
		ToolInput:     map[string]any{"command": command},
	}, cfg))
	if err != nil {
		return fail(err)
	}

	e := explain(command, findings)
	if *format == "json" {
		b, err := json.MarshalIndent(e, "", "  ")
		if err != nil {
			return fail(err)
		}
		fmt.Fprintf(stdout, "%s\n", b)
		return 0
	}
	fmt.Fprintf(stdout, "command: %s\nverdict: %s\n", e.Command, e.Verdict)
	if e.HookAction != e.Verdict {
		fmt.Fprintf(stdout, "hook action: %s\n", e.HookAction)
	}
	for _, m := range e.Matches {
		fmt.Fprintf(stdout, "  %-5s [%s] %s\n", m.Action, m.RuleID, m.Reason)
	}
	return 0
}
