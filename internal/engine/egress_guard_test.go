package engine_test

import (
	"context"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/jtonl/custos/internal/config"
	"github.com/jtonl/custos/internal/engine"
	"github.com/jtonl/custos/internal/preprocess"
)

func initRepoWithOrigin(t *testing.T, dir, originURL string) {
	t.Helper()
	for _, args := range [][]string{
		{"init", "-b", "feat/test"},
		{"remote", "add", "origin", originURL},
	} {
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v (%s)", args, err, string(out))
		}
	}
}

func TestEgressGuardBlocksPublicRepoUnderOwnOwner(t *testing.T) {
	ctx := context.Background()
	eng, err := engine.New(ctx, "")
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}

	cfg := config.Default()
	cfg.EgressGuard.Enabled = true
	cfg.EgressGuard.OwnOwners = []string{"acme"}
	cfg.EgressGuard.PublicRepos = []string{"acme/public-cli"}
	cfg.EgressGuard.PrivatePatterns = []string{"acme/internal-docs"}

	// 1. File write into public repo under own owner must be denied.
	pubDir := t.TempDir()
	initRepoWithOrigin(t, pubDir, "git@github.com:acme/public-cli.git")
	in := preprocess.Build(ctx, preprocess.Event{
		HookEventName: "PreToolUse",
		ToolName:      "Write",
		CWD:           pubDir,
		ToolInput: map[string]any{
			"file_path": filepath.Join(pubDir, "README.md"),
			"content":   "See acme/internal-docs#42 for details",
		},
	}, cfg)
	v, err := eng.Evaluate(ctx, in)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if v.Action != "deny" || len(v.Decisions) == 0 || v.Decisions[0].RuleID != "CUSTOS-EGRESS-001" {
		t.Fatalf("expected CUSTOS-EGRESS-001 deny for public repo file write, got %+v", v)
	}

	// 2. File write into private repo under same own owner must be allowed.
	privDir := t.TempDir()
	initRepoWithOrigin(t, privDir, "git@github.com:acme/private-tool.git")
	inPriv := preprocess.Build(ctx, preprocess.Event{
		HookEventName: "PreToolUse",
		ToolName:      "Write",
		CWD:           privDir,
		ToolInput: map[string]any{
			"file_path": filepath.Join(privDir, "README.md"),
			"content":   "See acme/internal-docs#42 for details",
		},
	}, cfg)
	vPriv, err := eng.Evaluate(ctx, inPriv)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if vPriv.Action != "allow" {
		t.Fatalf("expected allow for private repo under own owner, got %+v", vPriv)
	}
}

func TestEgressGuardInspectsChainedCommitAndGHCreate(t *testing.T) {
	ctx := context.Background()
	eng, err := engine.New(ctx, "")
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}

	cfg := config.Default()
	cfg.EgressGuard.Enabled = true
	cfg.EgressGuard.OwnOwners = []string{"acme"}
	cfg.EgressGuard.PublicRepos = []string{"acme/public-cli"}
	cfg.EgressGuard.PrivatePatterns = []string{"acme/internal-docs"}

	pubDir := t.TempDir()
	initRepoWithOrigin(t, pubDir, "https://github.com/acme/public-cli.git")

	// Clean commit message chained with a gh pr create body containing a private reference.
	in := preprocess.Build(ctx, preprocess.Event{
		HookEventName: "PreToolUse",
		ToolName:      "Bash",
		CWD:           pubDir,
		ToolInput: map[string]any{
			"command": `git commit -m "Add feature" && gh pr create --repo acme/public-cli --title "Add feature" --body "Related: acme/internal-docs#99"`,
		},
	}, cfg)

	if len(in.Egress.Targets) != 2 {
		t.Fatalf("expected 2 egress targets, got %d (%+v)", len(in.Egress.Targets), in.Egress.Targets)
	}

	v, err := eng.Evaluate(ctx, in)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if v.Action != "deny" || len(v.Decisions) == 0 || v.Decisions[0].RuleID != "CUSTOS-EGRESS-001" {
		t.Fatalf("expected CUSTOS-EGRESS-001 deny on chained gh pr create, got %+v", v)
	}
}
