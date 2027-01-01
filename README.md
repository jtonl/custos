# custos

`custos` is a single-binary, fail-closed `PreToolUse` policy gate for AI coding agents.

It parses shell commands into a real Bash AST (`mvdan.cc/sh/v3/syntax`), canonicalizes file paths against symlinks, and evaluates embedded [Open Policy Agent (OPA)](https://www.openpolicyagent.org/) Rego policies in-process — with zero runtime dependencies.

## Why custos

Prose rules in system prompts lose to task momentum. Regex-based hook scripts misread commit messages, redirects, and chained commands. External interpreter wrappers add startup latency and fail open when a runtime is missing or misconfigured.

`custos` combines:

- **Real Bash AST analysis:** Distinguishes command arguments from commit-message prose, redirects, `cd` chains, `source`/`.` targets, symlink operations, and nested `$(...)` substitutions.
- **In-process OPA evaluation:** Evaluates Rego v1 policies inside the same static Go binary — no `opa` CLI or Python interpreter required on `PATH`.
- **Fail-closed contract:** Any parse error, missing config, or policy compilation failure denies `PreToolUse` (exit code `2`) unless `CUSTOS_FAIL_OPEN=1` is explicitly set. Antigravity ignores a user or workspace hook that exits non-zero, so there such a failure does not block the call ([details](docs/architecture.md#verdict-precedence--fail-closed-contract)).
- **Safe credential inspection (`custos fingerprint`):** Compares `.env`, JSON, or INI credential files by key name and SHA-256 prefix without ever printing secret values or executing files in a shell.

## Installation

```bash
go install github.com/jtonl/custos/cmd/custos@latest
```

Or build from source:

```bash
CGO_ENABLED=0 go build -o custos ./cmd/custos
```

## Built-in Policies

All built-in policies are data-driven via JSON configuration (`custos config init`).

| Rule ID | Policy | Default Action | What it enforces |
|---|---|---|---|
| `CUSTOS-CRED-001` | `credential_guard` | `deny` | Blocks tool calls that reach a credential or secret file (`.env`, `credentials.json`, `*.pem`, `*.key`, `~/.aws/credentials`, `/.config/*/env`, `*.tfvars`, etc.): as a file argument, through a glob, a literal variable, a nested shell, inline code or an MCP tool argument, or by reading a whole directory that holds one. Allows `*.example`/`*.sample`/`*.pub` and `custos fingerprint`. |
| `CUSTOS-CRED-002` | `credential_guard` | `deny` | Blocks `source` / `.` in Bash on non-script env or credential files so shell syntax errors cannot echo secret values. |
| `CUSTOS-CRED-003` | `credential_guard` | `deny` | Blocks commands that print secrets held outside files: the whole environment (`env`, `printenv`), a secret variable (`echo $GH_TOKEN`), and commands such as `gh auth token`. |
| `CUSTOS-CRED-004` | `credential_guard` | `deny` | Blocks writes, command lines and commits that contain a secret in a known format (private keys, AWS, GitHub, Slack and API key formats). |
| `CUSTOS-PATH-001` | `protected_paths` | `halt` | Blocks modifications, output redirects, and destructive ancestor operations (`rm -rf`) targeting system paths (`/etc/`, `/System/`, `~/.ssh/`), while allowing safe reads. |
| `CUSTOS-LOCK-001` | `policy_lockdown` | `halt` | Total lockdown (no read, write, or shell access) on policy directories (`.custos/`, `.policy/`, `.git/hooks/`) and on the hold directory, and blocks agents from running `custos hold`. |
| `CUSTOS-GIT-001` | `git_guard` | `halt` | Blocks direct `git commit`, `git merge`, and `git push` on protected branches (`main`, `master`) and explicit refspec pushes to protected branches. Denies them when the branch cannot be determined. |
| `CUSTOS-GIT-002` | `git_guard` | `deny` | Blocks `--no-verify` (and `-n` on `git commit`) from parsed git argv, never false-flagging commit message text. |
| `CUSTOS-GIT-003` | `git_guard` | `deny` | Blocks `git add` / `git commit` targeting credential files or raw session transcripts (`*.jsonl`, `*session*.md`). |
| `CUSTOS-GIT-004` | `git_guard` | `deny` *(opt-in)* | Blocks commit messages and `gh pr` texts with an attribution line, such as `Co-Authored-By:` or "Generated with Claude Code". See [Attribution Lines](docs/policies.md#attribution-lines). |
| `CUSTOS-EGRESS-001` | `egress_guard` | `deny` *(opt-in)* | Blocks private patterns from entering file writes, commits, staged diffs, or `gh` PR/issue payloads targeting external repositories or repos listed in `public_repos`. Denies file writes when the file's repository cannot be determined. |
| `CUSTOS-CTX-001` | `context_guard` | `ask` *(opt-in)* | Pauses tool loops when cumulative turn input tokens exceed a dynamic headroom-scaled budget, or when single-call context, window percentage, 5h quota, or turn call count crosses configured limits. |
| `CUSTOS-POLL-001` | `context_guard` | `deny` *(opt-in)* | Blocks repeated polling calls (`write_stdin`, `sleep`, `ps`, `watch`, `tail -f`) when context exceeds `polling_min_context_tokens`. |
| `CUSTOS-HOLD-001` | `holds` | `ask` or `deny` *(opt-in)* | Pauses or blocks tool calls that match a live hold placed by a trusted outside tool with `custos hold place`. |
| `CUSTOS-WORK-000`–`004` | `worker_guard` | `deny` *(opt-in)* | Bounds a delegated worker (`CUSTOS_WORKER_MODE=1`) to one worktree (plus optional `CUSTOS_WORKER_EXTRA_ROOTS`), remote and branch, and blocks deploys, GitHub merges and nested agent harnesses. Computed command names are not analysed. See [Worker Guard](docs/policies.md#worker-guard). |

## Usage

### Claude Code hook

Add to `.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "*",
        "hooks": [
          {
            "type": "command",
            "command": "custos eval --format claude"
          }
        ]
      }
    ]
  }
}
```

### OpenAI Codex CLI hook

Add to `.codex/hooks.json` (or `~/.codex/hooks.json`):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": ".*",
        "hooks": [
          {
            "type": "command",
            "command": "custos eval --format codex",
            "timeout": 10
          }
        ]
      }
    ]
  }
}
```

### Antigravity hook

Configure `custos eval --format antigravity` as the `PreToolUse` command hook.

### GitHub Copilot CLI hook

Add `.github/hooks/custos.json`:

```json
{
  "version": 1,
  "hooks": {
    "preToolUse": [
      {
        "type": "command",
        "bash": "custos eval --format copilot",
        "timeoutSec": 10
      }
    ]
  }
}
```

### Local Audit Logging

Enable metadata-only JSONL audit logging via `config.json` (`audit_log.enabled: true`) or `--audit-log ~/.local/state/custos/audit.jsonl` (mode `blocks` or `all`). File contents, diffs, PR bodies, and raw Bash argument strings are never logged.

### Generic / CI evaluation

```bash
echo '{"hook_event_name":"PreToolUse","tool_name":"Read","cwd":"/app","tool_input":{"file_path":"/app/.env"}}' \
  | custos eval --format generic
```

### Safe credential comparison

```bash
custos fingerprint /path/to/service.env /path/to/credentials.json
```

Outputs only key names, value lengths, and 12-character SHA-256 prefixes — never raw values or raw source lines.

### Holds from outside tools

Let another tool pause or block a class of tool calls for a limited time:

```bash
custos hold place --source mytool --id mytool-release-42 --action deny --reason "Release in progress" --ttl 30m --command "git push"
custos hold list
custos hold release --id mytool-release-42
```

Enable `holds` and list the source in the config first. See [Holds](docs/holds.md).

### Validate configuration and custom policies

```bash
custos config init > .custos/config.json
custos check --config .custos/config.json --policy-dir .custos/policies
```

## Documentation

- [Architecture](docs/architecture.md)
- [Policy Configuration & Authoring](docs/policies.md)
- [Credential Guard](docs/credential-guard.md)
- [Cross-Repository Egress Guard](docs/egress-guard.md)
- [Holds](docs/holds.md), with an [agent skill](skills/custos-holds/SKILL.md) for agents that meet a hold or build a tool that places them
- [Context & Polling Guard](docs/context-guard.md) (deprecated in favour of holds)

## License

Apache License 2.0. See [LICENSE](LICENSE).
