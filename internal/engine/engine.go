// Package engine embeds OPA and evaluates built-in plus optional custom Rego policies.
package engine

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"

	"github.com/jtonl/custos/internal/preprocess"
)

//go:embed policies/*.rego policies/helpers/*.rego policies/system/*.rego
var builtinPolicies embed.FS

// Decision represents a single policy finding returned by a Rego rule.
type Decision struct {
	RuleID   string `json:"rule_id"`
	Severity string `json:"severity"`
	Reason   string `json:"reason"`
	HoldID   string `json:"hold_id,omitempty"` // set by the holds policy
}

// Verdict is the synthesized outcome after applying precedence: halt > deny > block > ask > allow.
type Verdict struct {
	Action    string     `json:"action"` // "allow", "ask", "deny", "halt"
	Decisions []Decision `json:"decisions,omitempty"`
	Warnings  []Decision `json:"warnings,omitempty"`
}

// Engine holds a precompiled OPA query ready for repeated evaluation.
type Engine struct {
	query rego.PreparedEvalQuery
}

// New compiles the embedded built-in policies and any additional .rego files in policyDir.
func New(ctx context.Context, policyDir string) (*Engine, error) {
	opts := []func(*rego.Rego){
		rego.Query("data.custos.system.evaluate"),
		rego.SetRegoVersion(ast.RegoV1),
	}

	// Load embedded built-in policies.
	err := fs.WalkDir(builtinPolicies, "policies", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".rego") || strings.HasSuffix(path, "_test.rego") {
			return nil
		}
		data, err := builtinPolicies.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read embedded policy %s: %w", path, err)
		}
		opts = append(opts, rego.Module("builtin/"+path, string(data)))
		return nil
	})
	if err != nil {
		return nil, err
	}

	// Load optional external custom policies from policyDir.
	if policyDir != "" {
		info, err := os.Stat(policyDir)
		if err != nil {
			return nil, fmt.Errorf("stat policy dir %q: %w", policyDir, err)
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("policy path %q is not a directory", policyDir)
		}
		err = filepath.WalkDir(policyDir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".rego") || strings.HasSuffix(path, "_test.rego") {
				return nil
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return fmt.Errorf("read custom policy %q: %w", path, err)
			}
			rel, _ := filepath.Rel(policyDir, path)
			opts = append(opts, rego.Module("custom/"+filepath.ToSlash(rel), string(data)))
			return nil
		})
		if err != nil {
			return nil, err
		}
	}

	prepared, err := rego.New(opts...).PrepareForEval(ctx)
	if err != nil {
		return nil, fmt.Errorf("compile policies: %w", err)
	}
	return &Engine{query: prepared}, nil
}

// Findings holds every decision returned by the policies, grouped by action.
type Findings struct {
	Halts    []Decision `json:"halts"`
	Denials  []Decision `json:"denials"`
	Blocks   []Decision `json:"blocks"`
	Asks     []Decision `json:"asks"`
	Warnings []Decision `json:"warnings"`
}

// Evaluate runs the compiled policies against input and collapses the decision sets into one Verdict.
func (e *Engine) Evaluate(ctx context.Context, input preprocess.Input) (Verdict, error) {
	f, err := e.Findings(ctx, input)
	if err != nil {
		return Verdict{}, err
	}
	return f.Verdict(), nil
}

// Findings runs the compiled policies against input and returns every matching decision.
func (e *Engine) Findings(ctx context.Context, input preprocess.Input) (Findings, error) {
	// Convert struct to JSON-compatible map so Rego sees exact json field tags.
	raw, err := json.Marshal(input)
	if err != nil {
		return Findings{}, fmt.Errorf("marshal input: %w", err)
	}
	var inputDoc any
	if err := json.Unmarshal(raw, &inputDoc); err != nil {
		return Findings{}, fmt.Errorf("unmarshal input: %w", err)
	}

	rs, err := e.query.Eval(ctx, rego.EvalInput(inputDoc))
	if err != nil {
		return Findings{}, fmt.Errorf("evaluate policies: %w", err)
	}
	if len(rs) == 0 || len(rs[0].Expressions) == 0 {
		return Findings{}, fmt.Errorf("empty evaluation result from policy engine")
	}

	valBytes, err := json.Marshal(rs[0].Expressions[0].Value)
	if err != nil {
		return Findings{}, fmt.Errorf("marshal evaluation output: %w", err)
	}
	var f Findings
	if err := json.Unmarshal(valBytes, &f); err != nil {
		return Findings{}, fmt.Errorf("decode evaluation buckets: %w", err)
	}
	for _, ds := range [][]Decision{f.Halts, f.Denials, f.Blocks, f.Asks, f.Warnings} {
		sort.Slice(ds, func(i, j int) bool {
			if ds[i].RuleID != ds[j].RuleID {
				return ds[i].RuleID < ds[j].RuleID
			}
			return ds[i].Reason < ds[j].Reason
		})
	}
	return f, nil
}

// Verdict applies the precedence halt > deny > block > ask > allow.
func (f Findings) Verdict() Verdict {
	switch {
	case len(f.Halts) > 0:
		return Verdict{Action: "halt", Decisions: f.Halts, Warnings: f.Warnings}
	case len(f.Denials) > 0:
		return Verdict{Action: "deny", Decisions: f.Denials, Warnings: f.Warnings}
	case len(f.Blocks) > 0:
		return Verdict{Action: "deny", Decisions: f.Blocks, Warnings: f.Warnings}
	case len(f.Asks) > 0:
		return Verdict{Action: "ask", Decisions: f.Asks, Warnings: f.Warnings}
	default:
		return Verdict{Action: "allow", Warnings: f.Warnings}
	}
}
