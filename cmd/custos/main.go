// Command custos is a fail-closed PreToolUse policy gate for AI coding agents.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/jtonl/custos/internal/adapter"
	"github.com/jtonl/custos/internal/audit"
	"github.com/jtonl/custos/internal/config"
	"github.com/jtonl/custos/internal/engine"
	"github.com/jtonl/custos/internal/fingerprint"
	"github.com/jtonl/custos/internal/hold"
	"github.com/jtonl/custos/internal/preprocess"
)

var version = "dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}

	switch args[0] {
	case "eval":
		return runEval(args[1:], stdin, stdout, stderr)
	case "explain":
		return runExplain(args[1:], stdout, stderr)
	case "check":
		return runCheck(args[1:], stdout, stderr)
	case "fingerprint":
		return runFingerprint(args[1:], stdout, stderr)
	case "hold":
		return runHold(args[1:], stdout, stderr)
	case "config":
		return runConfig(args[1:], stdout, stderr)
	case "version", "-v", "--version":
		fmt.Fprintf(stdout, "custos %s\n", version)
		return 0
	case "help", "-h", "--help":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "custos: unknown subcommand %q\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, `custos — fail-closed PreToolUse policy gate for AI coding agents

Usage:
  custos eval [--format claude|codex|antigravity|copilot|generic] [--config path] [--policy-dir path] [--audit-log path] [--audit-mode blocks|all]
  custos explain [--format text|json] [--config path] [--policy-dir path] "<shell command>"
  custos check [--config path] [--policy-dir path]
  custos fingerprint [--json] <file> [file...]
  custos hold place --source name --id id --action ask|deny --reason text --ttl duration [--config path]
                    [--tool name] [--command "cmd [subcommand...]"] [--path path] [--harness format] [--session id]
  custos hold release --id id [--source name] [--config path]
  custos hold list [--json] [--config path]
  custos config init
  custos version
`)
}

func runEval(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	start := time.Now()
	fs := flag.NewFlagSet("eval", flag.ContinueOnError)
	fs.SetOutput(stderr)
	formatFlag := fs.String("format", "claude", "hook protocol format: claude, codex, antigravity, copilot, or generic")
	configPath := fs.String("config", os.Getenv("CUSTOS_CONFIG"), "path to JSON policy config")
	policyDir := fs.String("policy-dir", os.Getenv("CUSTOS_POLICY_DIR"), "optional directory of extra .rego policies")
	auditLogPath := fs.String("audit-log", os.Getenv("CUSTOS_AUDIT_LOG"), "optional JSONL audit log path (enables audit logging)")
	auditMode := fs.String("audit-mode", os.Getenv("CUSTOS_AUDIT_MODE"), "audit log mode: blocks or all")

	auditCfgFromFlags := func(base config.AuditLogConfig) config.AuditLogConfig {
		if *auditLogPath != "" {
			base.Enabled = true
			base.Path = *auditLogPath
		}
		if *auditMode != "" {
			base.Mode = *auditMode
		}
		return base
	}

	logErr := func(acfg config.AuditLogConfig, format, eventName string, err error) {
		failOpen := os.Getenv("CUSTOS_FAIL_OPEN") == "1"
		entry := audit.BuildErrorEntry(format, eventName, failOpen, err, time.Since(start))
		if werr := audit.Write(acfg, entry); werr != nil {
			fmt.Fprintf(stderr, "custos: audit log warning: %v\n", werr)
		}
	}

	if err := fs.Parse(args); err != nil {
		logErr(auditCfgFromFlags(config.Default().AuditLog), *formatFlag, "PreToolUse", err)
		return failClosed(stderr, "PreToolUse", err)
	}

	format, err := adapter.ParseFormat(*formatFlag)
	if err != nil {
		logErr(auditCfgFromFlags(config.Default().AuditLog), *formatFlag, "PreToolUse", err)
		return failClosed(stderr, "PreToolUse", err)
	}

	raw, err := io.ReadAll(stdin)
	if err != nil {
		logErr(auditCfgFromFlags(config.Default().AuditLog), string(format), "PreToolUse", err)
		return failClosed(stderr, "PreToolUse", fmt.Errorf("read stdin: %w", err))
	}

	ev, err := adapter.ParseEvent(format, raw)
	if err != nil {
		logErr(auditCfgFromFlags(config.Default().AuditLog), string(format), "PreToolUse", err)
		return failClosed(stderr, "PreToolUse", err)
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		logErr(auditCfgFromFlags(config.Default().AuditLog), string(format), ev.HookEventName, err)
		return failClosed(stderr, ev.HookEventName, err)
	}
	cfg.AuditLog = auditCfgFromFlags(cfg.AuditLog)

	ctx := context.Background()
	eng, err := engine.New(ctx, *policyDir)
	if err != nil {
		logErr(cfg.AuditLog, string(format), ev.HookEventName, err)
		return failClosed(stderr, ev.HookEventName, err)
	}

	input := preprocess.Build(ctx, ev, cfg)
	verdict, err := eng.Evaluate(ctx, input)
	if err != nil {
		logErr(cfg.AuditLog, string(format), ev.HookEventName, err)
		return failClosed(stderr, ev.HookEventName, err)
	}

	// Holds fail open: a problem is recorded and never changes the verdict.
	holdProblems := append(input.Holds.Problems, markAsked(cfg.Holds, ev.SessionID, verdict)...)
	if len(holdProblems) > 0 {
		entry := audit.BuildErrorEntry(string(format), ev.HookEventName, true, summarizeProblems(holdProblems), time.Since(start))
		if werr := audit.Write(cfg.AuditLog, entry); werr != nil {
			fmt.Fprintf(stderr, "custos: audit log warning: %v\n", werr)
		}
	}

	entry := audit.BuildVerdictEntry(string(format), ev, input, verdict, time.Since(start))
	if werr := audit.Write(cfg.AuditLog, entry); werr != nil {
		fmt.Fprintf(stderr, "custos: audit log warning: %v\n", werr)
	}

	out, code, err := adapter.RenderVerdict(format, ev.HookEventName, verdict)
	if err != nil {
		return failClosed(stderr, ev.HookEventName, err)
	}
	if len(out) > 0 {
		_, _ = stdout.Write(out)
	}
	return code
}

// failClosed enforces the fail-closed contract on PreToolUse unless CUSTOS_FAIL_OPEN=1 is set.
func failClosed(stderr io.Writer, eventName string, err error) int {
	if os.Getenv("CUSTOS_FAIL_OPEN") == "1" {
		fmt.Fprintf(stderr, "custos: FAIL-OPEN (CUSTOS_FAIL_OPEN=1): %v\n", err)
		return 1
	}
	if eventName != "" && eventName != "PreToolUse" {
		fmt.Fprintf(stderr, "custos: non-blocking error on %s: %v\n", eventName, err)
		return 1
	}
	fmt.Fprintf(stderr, "custos: denied by fail-closed gate: %v\n", err)
	return 2
}

func runCheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", os.Getenv("CUSTOS_CONFIG"), "path to JSON policy config")
	policyDir := fs.String("policy-dir", os.Getenv("CUSTOS_POLICY_DIR"), "optional directory of extra .rego policies")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "custos check: %v\n", err)
		return 1
	}
	if _, err := hold.New(cfg.Holds); err != nil {
		fmt.Fprintf(stderr, "custos check: %v\n", err)
		return 1
	}
	if _, err := engine.New(context.Background(), *policyDir); err != nil {
		fmt.Fprintf(stderr, "custos check: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, "custos check: ok")
	return 0
}

func runFingerprint(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("fingerprint", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	files := fs.Args()
	if len(files) == 0 {
		fmt.Fprintln(stderr, "custos fingerprint: at least one file path is required")
		return 2
	}

	results := make(map[string][]fingerprint.Entry, len(files))
	for _, path := range files {
		entries, err := fingerprint.File(path)
		if err != nil {
			fmt.Fprintf(stderr, "custos fingerprint: %v\n", err)
			return 1
		}
		results[path] = entries
	}

	if *asJSON {
		b, _ := json.MarshalIndent(results, "", "  ")
		_, _ = stdout.Write(append(b, '\n'))
		return 0
	}

	for i, path := range files {
		if i > 0 {
			fmt.Fprintln(stdout)
		}
		fmt.Fprintf(stdout, "%s\n", path)
		for _, e := range results[path] {
			fmt.Fprintf(stdout, "  %-32s sha256:%s  (len=%d)\n", e.Key, e.SHA256, e.Length)
		}
	}
	return 0
}

func runConfig(args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 || args[0] != "init" {
		fmt.Fprintln(stderr, "usage: custos config init")
		return 2
	}
	b, err := config.MarshalDefault()
	if err != nil {
		fmt.Fprintf(stderr, "custos config init: %v\n", err)
		return 1
	}
	_, _ = stdout.Write(append(b, '\n'))
	return 0
}
