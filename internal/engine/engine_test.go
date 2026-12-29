package engine

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/jtonl/custos/internal/config"
	"github.com/jtonl/custos/internal/preprocess"
)

func TestBuiltinPolicies(t *testing.T) {
	ctx := context.Background()
	eng, err := New(ctx, "")
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	cfg := config.Default()
	fakeHelperOnPath(t)

	eval := func(t *testing.T, ev preprocess.Event, mutate func(*preprocess.Input)) Verdict {
		t.Helper()
		in := preprocess.Build(ctx, ev, cfg)
		if mutate != nil {
			mutate(&in)
		}
		v, err := eng.Evaluate(ctx, in)
		if err != nil {
			t.Fatalf("Evaluate: %v", err)
		}
		return v
	}

	t.Run("credential guard blocks generic secret files across tools", func(t *testing.T) {
		blocked := []preprocess.Event{
			{HookEventName: "PreToolUse", ToolName: "Read", CWD: "/app", ToolInput: map[string]any{"file_path": "/app/.env"}},
			{HookEventName: "PreToolUse", ToolName: "Read", CWD: "/app", ToolInput: map[string]any{"file_path": "/app/.env.production"}},
			{HookEventName: "PreToolUse", ToolName: "Read", CWD: "/app", ToolInput: map[string]any{"file_path": "/srv/app/credentials.json"}},
			{HookEventName: "PreToolUse", ToolName: "Read", CWD: "/app", ToolInput: map[string]any{"file_path": "/home/service/.config/app/env"}},
			{HookEventName: "PreToolUse", ToolName: "Read", CWD: "/app", ToolInput: map[string]any{"file_path": "/root/.aws/credentials"}},
			{HookEventName: "PreToolUse", ToolName: "Read", CWD: "/app", ToolInput: map[string]any{"file_path": "/certs/server.pem"}},
			{HookEventName: "PreToolUse", ToolName: "Read", CWD: "/app", ToolInput: map[string]any{"file_path": "/infra/prod.tfvars"}},
			{HookEventName: "PreToolUse", ToolName: "Bash", CWD: "/app", ToolInput: map[string]any{"command": "cat /home/service/.config/app/env"}},
			{HookEventName: "PreToolUse", ToolName: "Bash", CWD: "/app", ToolInput: map[string]any{"command": "source /home/service/.config/app/env"}},
			{HookEventName: "PreToolUse", ToolName: "Bash", CWD: "/app", ToolInput: map[string]any{"command": ". ./.env"}},
			{HookEventName: "PreToolUse", ToolName: "Bash", CWD: "/app", ToolInput: map[string]any{"command": "python3 -c 'print(open(\"credentials.json\").read())' && cat credentials.json"}},
		}
		for _, ev := range blocked {
			v := eval(t, ev, nil)
			if v.Action != "deny" && v.Action != "halt" {
				t.Errorf("expected deny/halt for %+v, got %+v", ev, v)
			}
		}
	})

	t.Run("credential guard allows templates, public keys, shell scripts, and custos fingerprint", func(t *testing.T) {
		allowed := []preprocess.Event{
			{HookEventName: "PreToolUse", ToolName: "Read", CWD: "/app", ToolInput: map[string]any{"file_path": "/app/.env.example"}},
			{HookEventName: "PreToolUse", ToolName: "Read", CWD: "/app", ToolInput: map[string]any{"file_path": "/app/demo.env.example"}},
			{HookEventName: "PreToolUse", ToolName: "Read", CWD: "/app", ToolInput: map[string]any{"file_path": "/home/user/.ssh/id_ed25519.pub"}},
			{HookEventName: "PreToolUse", ToolName: "Bash", CWD: "/app", ToolInput: map[string]any{"command": "source ./scripts/setup.sh"}},
			{HookEventName: "PreToolUse", ToolName: "Bash", CWD: "/app", ToolInput: map[string]any{"command": "custos fingerprint /app/credentials.json /home/service/.config/app/env"}},
		}
		for _, ev := range allowed {
			v := eval(t, ev, nil)
			if v.Action != "allow" {
				t.Errorf("expected allow for %+v, got %+v", ev, v)
			}
		}
	})

	t.Run("symlink pointing to credential file is blocked", func(t *testing.T) {
		dir := t.TempDir()
		secret := filepath.Join(dir, ".env")
		if err := os.WriteFile(secret, []byte("TOKEN=abc\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "innocent.txt")
		if err := os.Symlink(secret, link); err != nil {
			t.Fatal(err)
		}
		v := eval(t, preprocess.Event{
			HookEventName: "PreToolUse",
			ToolName:      "Read",
			CWD:           dir,
			ToolInput:     map[string]any{"file_path": link},
		}, nil)
		if v.Action != "deny" && v.Action != "halt" {
			t.Fatalf("expected symlink to .env to be blocked, got %+v", v)
		}
	})

	t.Run("protected paths block writes and allow reads", func(t *testing.T) {
		vWrite := eval(t, preprocess.Event{
			HookEventName: "PreToolUse",
			ToolName:      "Write",
			CWD:           "/tmp",
			ToolInput:     map[string]any{"file_path": "/etc/hosts"},
		}, nil)
		if vWrite.Action != "halt" {
			t.Fatalf("expected halt on Write /etc/hosts, got %+v", vWrite)
		}

		vRedir := eval(t, preprocess.Event{
			HookEventName: "PreToolUse",
			ToolName:      "Bash",
			CWD:           "/tmp",
			ToolInput:     map[string]any{"command": "echo 127.0.0.1 foo >> /etc/hosts"},
		}, nil)
		if vRedir.Action != "halt" {
			t.Fatalf("expected halt on redirect to /etc/hosts, got %+v", vRedir)
		}

		vRead := eval(t, preprocess.Event{
			HookEventName: "PreToolUse",
			ToolName:      "Read",
			CWD:           "/tmp",
			ToolInput:     map[string]any{"file_path": "/etc/hostname"},
		}, nil)
		if vRead.Action != "allow" {
			t.Fatalf("expected allow on Read /etc/hostname, got %+v", vRead)
		}
	})

	t.Run("policy lockdown blocks .custos and .policy without false-flagging iam-policy", func(t *testing.T) {
		vLock := eval(t, preprocess.Event{
			HookEventName: "PreToolUse",
			ToolName:      "Read",
			CWD:           "/repo",
			ToolInput:     map[string]any{"file_path": "/repo/.custos/config.json"},
		}, nil)
		if vLock.Action != "halt" {
			t.Fatalf("expected halt on .custos read, got %+v", vLock)
		}

		vBenign := eval(t, preprocess.Event{
			HookEventName: "PreToolUse",
			ToolName:      "Read",
			CWD:           "/repo",
			ToolInput:     map[string]any{"file_path": "/repo/iam-policy.json"},
		}, nil)
		if vBenign.Action != "allow" {
			t.Fatalf("expected allow on iam-policy.json, got %+v", vBenign)
		}
	})

	t.Run("git guard enforces branch protection, no-verify AST check, and transcript/secret commits", func(t *testing.T) {
		vMain := eval(t, preprocess.Event{
			HookEventName: "PreToolUse",
			ToolName:      "Bash",
			CWD:           "/repo",
			ToolInput:     map[string]any{"command": "git commit -m 'hello'"},
		}, func(in *preprocess.Input) {
			in.Signals.CurrentBranch = "main"
		})
		if vMain.Action != "halt" {
			t.Fatalf("expected halt on main commit, got %+v", vMain)
		}

		vFeat := eval(t, preprocess.Event{
			HookEventName: "PreToolUse",
			ToolName:      "Bash",
			CWD:           "/repo",
			ToolInput:     map[string]any{"command": `git commit -m "never use --no-verify or -n" && jq -nc '{}'`},
		}, func(in *preprocess.Input) {
			in.Signals.CurrentBranch = "feat/safe"
		})
		if vFeat.Action != "allow" {
			t.Fatalf("expected allow on feature branch with prose mentioning --no-verify, got %+v", vFeat)
		}

		vNoVerify := eval(t, preprocess.Event{
			HookEventName: "PreToolUse",
			ToolName:      "Bash",
			CWD:           "/repo",
			ToolInput:     map[string]any{"command": "git commit -nm 'skip hooks'"},
		}, func(in *preprocess.Input) {
			in.Signals.CurrentBranch = "feat/safe"
		})
		if vNoVerify.Action != "deny" {
			t.Fatalf("expected deny on git commit -n, got %+v", vNoVerify)
		}

		vTranscript := eval(t, preprocess.Event{
			HookEventName: "PreToolUse",
			ToolName:      "Bash",
			CWD:           "/repo",
			ToolInput:     map[string]any{"command": "git add transcript.jsonl"},
		}, func(in *preprocess.Input) {
			in.Signals.CurrentBranch = "feat/safe"
		})
		if vTranscript.Action != "deny" {
			t.Fatalf("expected deny on git add transcript.jsonl, got %+v", vTranscript)
		}
	})

	t.Run("custom policy directory is loaded and evaluated", func(t *testing.T) {
		dir := t.TempDir()
		custom := `package custos.policies.custom_demo
import rego.v1
deny contains d if {
	input.tool_name == "Bash"
	some cmd in input.shell.commands
	cmd.base_name == "forbidden-tool"
	d := {"rule_id": "CUSTOM-001", "severity": "HIGH", "reason": "custom rule fired"}
}
`
		if err := os.WriteFile(filepath.Join(dir, "custom.rego"), []byte(custom), 0o644); err != nil {
			t.Fatal(err)
		}
		customEng, err := New(ctx, dir)
		if err != nil {
			t.Fatalf("New with custom policy: %v", err)
		}
		in := preprocess.Build(ctx, preprocess.Event{
			HookEventName: "PreToolUse",
			ToolName:      "Bash",
			CWD:           "/tmp",
			ToolInput:     map[string]any{"command": "forbidden-tool --flag"},
		}, cfg)
		v, err := customEng.Evaluate(ctx, in)
		if err != nil {
			t.Fatal(err)
		}
		if v.Action != "deny" || len(v.Decisions) != 1 || v.Decisions[0].RuleID != "CUSTOM-001" {
			t.Fatalf("expected CUSTOM-001 deny, got %+v", v)
		}
	})

	t.Run("egress guard blocks private patterns in non-own repos and allows own repos", func(t *testing.T) {
		egCfg := config.Default()
		egCfg.EgressGuard = config.EgressGuardConfig{
			Enabled:         true,
			Message:         "Private reference blocked",
			OwnOwners:       []string{"acme"},
			PrivatePatterns: []string{"internal-notes/", "private-runbook-"},
		}
		evalEg := func(ev preprocess.Event, mutate func(*preprocess.Input)) Verdict {
			in := preprocess.Build(ctx, ev, egCfg)
			if mutate != nil {
				mutate(&in)
			}
			v, err := eng.Evaluate(ctx, in)
			if err != nil {
				t.Fatalf("Evaluate: %v", err)
			}
			return v
		}

		// Blocked: Write into foreign repo containing private pattern.
		vForeign := evalEg(preprocess.Event{
			HookEventName: "PreToolUse",
			ToolName:      "Write",
			CWD:           "/work/other",
			ToolInput:     map[string]any{"file_path": "/work/other/notes.md", "content": "See internal-notes/foo.md"},
		}, func(in *preprocess.Input) {
			in.Egress.FileInGitRepo = true
			in.Egress.FileRepoOwner = "otherorg"
			in.Egress.FileIsOwnRepo = false
		})
		if vForeign.Action != "deny" || vForeign.Decisions[0].RuleID != "CUSTOS-EGRESS-001" {
			t.Fatalf("expected CUSTOS-EGRESS-001 deny on foreign Write, got %+v", vForeign)
		}

		// Allowed: same Write in own repo.
		vOwn := evalEg(preprocess.Event{
			HookEventName: "PreToolUse",
			ToolName:      "Write",
			CWD:           "/work/acme",
			ToolInput:     map[string]any{"file_path": "/work/acme/notes.md", "content": "See internal-notes/foo.md"},
		}, func(in *preprocess.Input) {
			in.Egress.FileInGitRepo = true
			in.Egress.FileRepoOwner = "acme"
			in.Egress.FileIsOwnRepo = true
		})
		if vOwn.Action != "allow" {
			t.Fatalf("expected allow on own repo Write, got %+v", vOwn)
		}

		// Blocked: gh pr create targeting foreign repo with private pattern in body.
		vGH := evalEg(preprocess.Event{
			HookEventName: "PreToolUse",
			ToolName:      "Bash",
			CWD:           "/tmp",
			ToolInput:     map[string]any{"command": `gh pr create --repo otherorg/app --title "Fix" --body "Ref private-runbook-01.md"`},
		}, nil)
		if vGH.Action != "deny" || vGH.Decisions[0].RuleID != "CUSTOS-EGRESS-001" {
			t.Fatalf("expected CUSTOS-EGRESS-001 deny on foreign gh pr create, got %+v", vGH)
		}

		// Allowed: gh pr create targeting own repo.
		vGHOwn := evalEg(preprocess.Event{
			HookEventName: "PreToolUse",
			ToolName:      "Bash",
			CWD:           "/tmp",
			ToolInput:     map[string]any{"command": `gh pr create --repo acme/docs --title "Fix" --body "Ref private-runbook-01.md"`},
		}, nil)
		if vGHOwn.Action != "allow" {
			t.Fatalf("expected allow on own repo gh pr create, got %+v", vGHOwn)
		}
	})
}
