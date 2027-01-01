// Package config defines the data-driven policy configuration for custos.
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Config governs all built-in custos policies.
type Config struct {
	CredentialGuard CredentialGuardConfig `json:"credential_guard"`
	ProtectedPaths  ProtectedPathsConfig  `json:"protected_paths"`
	PolicyLockdown  PolicyLockdownConfig  `json:"policy_lockdown"`
	GitGuard        GitGuardConfig        `json:"git_guard"`
	EgressGuard     EgressGuardConfig     `json:"egress_guard"`
	ContextGuard    ContextGuardConfig    `json:"context_guard"`
	WorkerGuard     WorkerGuardConfig     `json:"worker_guard"`
	AuditLog        AuditLogConfig        `json:"audit_log"`
	Holds           HoldsConfig           `json:"holds"`
}

// HoldsConfig controls opt-in holds placed by outside tools.
type HoldsConfig struct {
	Enabled  bool              `json:"enabled"`
	Dir      string            `json:"dir"`       // empty: "holds" beside the config file; relative: to the config file
	MaxTTL   string            `json:"max_ttl"`   // Go duration
	MaxHolds int               `json:"max_holds"` // hold files read per evaluation
	Sources  map[string]string `json:"sources"`   // source name -> strongest action it may request, "ask" or "deny"
}

// WorkerGuardConfig controls the opt-in boundaries for delegated workers. The rules apply only when
// Enabled is true and the hook process has CUSTOS_WORKER_MODE=1.
type WorkerGuardConfig struct {
	Enabled                  bool                `json:"enabled"`
	ExtraWriteRoots          []string            `json:"extra_write_roots"`
	ProtectedWorktreePaths   []string            `json:"protected_worktree_paths"`
	BlockedDeploySubcommands map[string][]string `json:"blocked_deploy_subcommands"`
	AllowedDeploySubcommands map[string][]string `json:"allowed_deploy_subcommands"`
	ProtectedBranches        []string            `json:"protected_branches"`
	BlockedHarnesses         []string            `json:"blocked_harnesses"`
}

// ContextGuardConfig controls opt-in context-bloat and polling-loop circuit breakers.
type ContextGuardConfig struct {
	Enabled                 bool    `json:"enabled"`
	AskThresholdTokens      int     `json:"ask_threshold_tokens"`
	AskWindowPct            int     `json:"ask_window_pct"`
	AskThreshold5hPct       int     `json:"ask_threshold_5h_pct"`
	AskTurnCalls            int     `json:"ask_turn_calls"`
	AskTurnInputTokens      int     `json:"ask_turn_input_tokens"`
	MinHeadroomScale        float64 `json:"min_headroom_scale"`
	BurnRatePctPerM         float64 `json:"burn_rate_pct_per_m"`
	AskMessage              string  `json:"ask_message"`
	BlockPolling            bool    `json:"block_polling"`
	PollingMinContextTokens int     `json:"polling_min_context_tokens"`
	PollingMaxStreak        int     `json:"polling_max_streak"`
	PollingMessage          string  `json:"polling_message"`
}

// AuditLogConfig controls optional local JSONL audit logging.
type AuditLogConfig struct {
	Enabled bool   `json:"enabled"`
	Path    string `json:"path"`
	Mode    string `json:"mode"` // "blocks" (default) or "all"
}

// EgressGuardConfig prevents private patterns from leaking into repositories not owned by OwnOwners
// or explicitly marked as public in PublicRepos (owner/repo).
type EgressGuardConfig struct {
	Enabled         bool     `json:"enabled"`
	Message         string   `json:"message"`
	OwnOwners       []string `json:"own_owners"`
	PublicRepos     []string `json:"public_repos"`
	PrivatePatterns []string `json:"private_patterns"`
}

// CredentialGuardConfig controls credential-file lockdown and no-source rules.
type CredentialGuardConfig struct {
	Enabled             bool     `json:"enabled"`
	Action              string   `json:"action"` // "deny" or "halt"
	Message             string   `json:"message"`
	FilePatterns        []string `json:"file_patterns"`
	DirectoryPatterns   []string `json:"directory_patterns"`
	AllowSuffixes       []string `json:"allow_suffixes"`
	AllowHelperCommands []string `json:"allow_helper_commands"`
	BlockSourceEnv      bool     `json:"block_source_env"`
	SourceAllowPatterns []string `json:"source_allow_patterns"`
	SourceBlockMessage  string   `json:"source_block_message"`

	// ResolveShell tests the paths a shell command reaches without naming them as a plain
	// argument: globs, literal variables, attached forms, nested shells and inline code.
	ResolveShell bool `json:"resolve_shell"`
	// RecursiveRead denies commands that read a whole directory holding a credential file.
	RecursiveRead       bool `json:"recursive_read"`
	RecursiveMaxEntries int  `json:"recursive_max_entries"` // directory entries walked per evaluation
	// ScanToolInputs tests path-like arguments of tools custos does not know, such as MCP tools.
	ScanToolInputs bool `json:"scan_tool_inputs"`
	// SecretCommands lists commands that print secrets: a base name, optionally followed by its
	// leading subcommand words.
	SecretCommands []string `json:"secret_commands"`
	// BlockEnvDump denies commands that print the whole environment.
	BlockEnvDump bool `json:"block_env_dump"`
	// SecretEnvPatterns are globs for variable names that may not be printed.
	SecretEnvPatterns   []string `json:"secret_env_patterns"`
	SecretSourceMessage string   `json:"secret_source_message"`
	// ContentDetection denies writes, commands and commits that contain a secret in a known format.
	ContentDetection bool   `json:"content_detection"`
	ContentMessage   string `json:"content_message"`
}

// ProtectedPathsConfig blocks modifications to system paths while permitting reads.
type ProtectedPathsConfig struct {
	Enabled bool     `json:"enabled"`
	Message string   `json:"message"`
	Paths   []string `json:"paths"`
}

// PolicyLockdownConfig enforces total lockdown (no read, write, or shell access) on policy directories.
type PolicyLockdownConfig struct {
	Enabled bool     `json:"enabled"`
	Message string   `json:"message"`
	Paths   []string `json:"paths"`
}

// GitGuardConfig controls branch protection, hook-bypass checks, secret/transcript commit guards, and
// attribution lines in commit messages and pull request texts.
type GitGuardConfig struct {
	Enabled                 bool     `json:"enabled"`
	ProtectedBranches       []string `json:"protected_branches"`
	ProtectedBranchMessage  string   `json:"protected_branch_message"`
	BlockNoVerify           bool     `json:"block_no_verify"`
	NoVerifyMessage         string   `json:"no_verify_message"`
	BlockTranscriptCommits  bool     `json:"block_transcript_commits"`
	TranscriptPatterns      []string `json:"transcript_patterns"`
	TranscriptCommitMessage string   `json:"transcript_commit_message"`

	// BlockAttribution denies a commit message or pull request text with a line that matches one of
	// AttributionPatterns: regular expressions, tested against each line without regard to case.
	BlockAttribution    bool     `json:"block_attribution"`
	AttributionPatterns []string `json:"attribution_patterns"`
	AttributionMessage  string   `json:"attribution_message"`
}

// AttributionRegexps compiles AttributionPatterns.
func (c GitGuardConfig) AttributionRegexps() ([]*regexp.Regexp, error) {
	out := make([]*regexp.Regexp, 0, len(c.AttributionPatterns))
	for i, p := range c.AttributionPatterns {
		re, err := regexp.Compile("(?i)" + p)
		if err != nil {
			return nil, fmt.Errorf("git_guard.attribution_patterns[%d]: %w", i, err)
		}
		out = append(out, re)
	}
	return out, nil
}

// Default returns the built-in default configuration.
func Default() Config {
	return Config{
		CredentialGuard: CredentialGuardConfig{
			Enabled: true,
			Action:  "deny",
			Message: "Access to credential or secret files is blocked by policy; use 'custos fingerprint' to compare hashes safely",
			FilePatterns: []string{
				".env",
				".env.*",
				"credentials.json",
				"*credentials*.json",
				"*.pem",
				"*.key",
				"*.p12",
				"*.pfx",
				"*.jks",
				".netrc",
				".npmrc",
				".pypirc",
				".pgpass",
				"id_rsa",
				"id_rsa.*",
				"id_ed25519",
				"id_ed25519.*",
				"*.tfstate",
				"*.tfstate.*",
				"*.tfvars",
				"*secret*.json",
				"*secret*.yaml",
				"*secret*.yml",
				"*secret*.env",
			},
			DirectoryPatterns: []string{
				"/.aws/credentials",
				"/.config/gh/hosts.yml",
				"/.docker/config.json",
				"/.kube/config",
				"/.gnupg/",
				"/.ssh/",
				"/.config/*/env",
				"/etc/*/env",
				"/proc/*/environ",
			},
			AllowSuffixes: []string{
				".example",
				".sample",
				".template",
				".dist",
				".pub",
			},
			AllowHelperCommands: []string{
				"custos",
			},
			BlockSourceEnv: true,
			SourceAllowPatterns: []string{
				"*.sh",
				"*.bash",
				"*.zsh",
				"*bashrc*",
				"*zshrc*",
				"*profile*",
				"*/activate",
				"*/nvm.sh",
			},
			SourceBlockMessage: "Sourcing non-script env or credential files in bash is blocked (syntax errors can print secret values); parse as text or use 'custos fingerprint'",

			ResolveShell:        true,
			RecursiveRead:       true,
			RecursiveMaxEntries: 10000,
			ScanToolInputs:      true,
			SecretCommands: []string{
				"gh auth token",
				"gh auth status --show-token",
				"aws ssm get-parameter --with-decryption",
				"aws ssm get-parameters --with-decryption",
				"aws secretsmanager get-secret-value",
				"aws configure export-credentials",
				"kubectl get secret",
				"kubectl get secrets",
				"vault kv get",
				"vault read",
				"op read",
				"pass show",
				"pass-cli",
			},
			BlockEnvDump: true,
			SecretEnvPatterns: []string{
				"*TOKEN*",
				"*SECRET*",
				"*PASSWORD*",
				"*PASSWD*",
				"*API_KEY*",
				"*ACCESS_KEY*",
				"*PRIVATE_KEY*",
				"*CREDENTIAL*",
			},
			SecretSourceMessage: "Printing secrets into the session is blocked by policy; pass the value to the program that needs it instead",
			ContentDetection:    true,
			ContentMessage:      "The content contains a secret in a known format; remove it or reference it by name",
		},
		ProtectedPaths: ProtectedPathsConfig{
			Enabled: true,
			Message: "System path modification is blocked by policy",
			Paths: []string{
				"/etc/",
				"/System/",
				"~/.ssh/",
			},
		},
		PolicyLockdown: PolicyLockdownConfig{
			Enabled: true,
			Message: "Policy configuration paths are locked down against agent access",
			Paths: []string{
				".custos/",
				".policy/",
				".git/hooks/",
			},
		},
		GitGuard: GitGuardConfig{
			Enabled:                true,
			ProtectedBranches:      []string{"main", "master"},
			ProtectedBranchMessage: "Direct commits, merges, or pushes on protected branches are not permitted — create a feature branch first",
			BlockNoVerify:          true,
			NoVerifyMessage:        "Skipping git hooks with --no-verify is blocked by policy",
			BlockTranscriptCommits: true,
			TranscriptPatterns: []string{
				"*.jsonl",
				"*session*.md",
				"*-local-command-*.txt",
			},
			TranscriptCommitMessage: "Staging or committing credential files or raw session transcripts is blocked by policy",

			BlockAttribution: false,
			AttributionPatterns: []string{
				`^\s*co-authored-by:`,
				`^[^\pL\pN]*generated\s+(?:with|by)\b.*[^\pL\pN](?:claude|codex|chatgpt|copilot|gemini|antigravity|cursor)(?:[^\pL\pN]|$)`,
			},
			AttributionMessage: "Attribution lines are not permitted in commit messages and pull request texts",
		},
		EgressGuard: EgressGuardConfig{
			Enabled:         false,
			Message:         "Private reference blocked from entering a repository outside own_owners",
			OwnOwners:       []string{},
			PublicRepos:     []string{},
			PrivatePatterns: []string{},
		},
		ContextGuard: ContextGuardConfig{
			Enabled:                 false,
			AskThresholdTokens:      180000,
			AskWindowPct:            0,
			AskThreshold5hPct:       0,
			AskTurnCalls:            25,
			AskTurnInputTokens:      3000000,
			MinHeadroomScale:        0.15,
			BurnRatePctPerM:         0,
			AskMessage:              "Deny this call and run /clear, compact context, or hand off to a fresh session",
			BlockPolling:            true,
			PollingMinContextTokens: 100000,
			PollingMaxStreak:        3,
			PollingMessage:          "Stop polling in a heavy context; yield the turn or submit detached work via a runner",
		},
		WorkerGuard: WorkerGuardConfig{
			Enabled:         false,
			ExtraWriteRoots: []string{},
			ProtectedWorktreePaths: []string{
				".claude/settings*.json",
				".codex/hooks.json",
				".codex/config.toml",
				".gemini/settings.json",
				".gemini/hooks.json",
				".agents/hooks.json",
				".agents/hooks/**",
			},
			BlockedDeploySubcommands: map[string][]string{
				"railway":   {"up", "deploy", "redeploy", "variables", "service", "domain", "delete"},
				"terraform": {"apply", "destroy", "import", "state"},
				"kubectl":   {"apply", "delete", "patch", "replace", "edit", "scale", "rollout"},
				"helm":      {"install", "upgrade", "uninstall", "rollback"},
				"docker":    {"push", "login"},
				"gh":        {"workflow run", "release create"},
				"aws":       {"*"},
				"gcloud":    {"*"},
				"az":        {"*"},
				"systemctl": {"*"},
			},
			AllowedDeploySubcommands: map[string][]string{
				"aws":    {"sts get-caller-identity", "s3 ls"},
				"gcloud": {"config list", "auth list"},
				"az":     {"account show"},
			},
			ProtectedBranches: []string{"main", "master"},
			BlockedHarnesses:  []string{"claude", "codex", "agy", "copilot"},
		},
		AuditLog: AuditLogConfig{
			Enabled: false,
			Path:    "~/.local/state/custos/audit.jsonl",
			Mode:    "blocks",
		},
		Holds: HoldsConfig{
			Enabled:  false,
			Dir:      "",
			MaxTTL:   "6h",
			MaxHolds: 64,
			Sources:  map[string]string{},
		},
	}
}

// Load reads a JSON config file and overlays it onto Default().
// If path is empty, Default() is returned unchanged.
func Load(path string) (Config, error) {
	cfg := Default()
	if path == "" {
		return cfg, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config %q: %w", path, err)
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("parse config %q: %w", path, err)
	}
	if _, err := cfg.GitGuard.AttributionRegexps(); err != nil {
		return Config{}, fmt.Errorf("parse config %q: %w", path, err)
	}
	cfg.Holds.Dir = resolveHoldsDir(cfg.Holds.Dir, path)
	return cfg, nil
}

// resolveHoldsDir makes the hold directory absolute. The default sits beside the config file. A
// directory that cannot be resolved is returned unchanged and refused by the hold package, so a
// problem with holds never makes the configuration unloadable.
func resolveHoldsDir(dir, configPath string) string {
	if dir == "" {
		dir = "holds"
	}
	if dir == "~" || strings.HasPrefix(dir, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return dir
		}
		return filepath.Join(home, dir[1:])
	}
	if filepath.IsAbs(dir) {
		return filepath.Clean(dir)
	}
	abs, err := filepath.Abs(filepath.Join(filepath.Dir(configPath), dir))
	if err != nil {
		return dir
	}
	return abs
}

// MarshalDefault returns pretty-printed JSON of the default configuration.
func MarshalDefault() ([]byte, error) {
	return json.MarshalIndent(Default(), "", "  ")
}
