# Policy Configuration & Authoring

## Configuration (`config.json`)

Generate a starter configuration file with:

```bash
custos config init > config.json
```

Pass it via `--config config.json` or the `CUSTOS_CONFIG` environment variable. Any omitted fields inherit the built-in defaults.

### Key sections

- `credential_guard`:
  - `file_patterns`: glob patterns matched against file basenames (`.env`, `.env.*`, `credentials.json`, `*.pem`, `*.key`, `*.tfvars`, etc.).
  - `directory_patterns`: path fragments/globs matched against canonical full paths (`/.aws/credentials`, `/.config/*/env`, `/.ssh/`, etc.).
  - `allow_suffixes`: safe template/public suffixes exempt from lockdown (`.example`, `.sample`, `.template`, `.dist`, `.pub`).
  - `allow_helper_commands`: commands permitted to reference credential paths (defaults to `["custos"]` so `custos fingerprint` works). A command is trusted only when it resolves to the same file as the helper.
  - `block_source_env` & `source_allow_patterns`: blocks `source` / `.` on non-script files.
  - `resolve_shell`, `recursive_read`, `scan_tool_inputs`, `secret_commands`, `block_env_dump`, `secret_env_patterns`, `content_detection`: see [Credential Guard](credential-guard.md).
- `protected_paths`: write/redirect/destructive protection for system paths (`/etc/`, `/System/`, `~/.ssh/`).
- `policy_lockdown`: total lockdown on policy config directories (`.custos/`, `.policy/`, `.git/hooks/`). The hold directory and the `custos hold` commands are locked down as well, independently of `enabled` and `paths`.
- `git_guard`: protected branches (`main`, `master`), `--no-verify` blocking, and transcript/credential commit prevention. Every commit, merge and push on a command line is judged by the branch of the repository it acts on, including one selected with `git -C`, a preceding `cd`, `--git-dir` or a `GIT_DIR=` prefix. When that repository is computed at run time (`git -C "$DIR"`, `cd "$(pwd)/x"`, `cd -`, or after `if cd x; then ...; fi`), or the lookup fails or times out, `CUSTOS-GIT-001` denies the commit, merge or push. Directories outside any repository and a detached `HEAD` are not affected.
- `egress_guard` *(disabled by default)*: set `enabled: true`, `own_owners`, optional `public_repos` (`["owner/repo"]` to enforce egress on public repos under `own_owners`), and `private_patterns` to block private references from being written, committed, or posted via `gh` into external or public repositories. See [Cross-Repository Egress Guard](egress-guard.md) for details.
- `context_guard` *(disabled by default)*: set `enabled: true` to enable dynamic cumulative-turn input budgets (`ask_turn_input_tokens`, scaled by remaining 5h quota via `min_headroom_scale`), outer static/window-percentage backstops (`ask_threshold_tokens`, `ask_window_pct`, `ask_turn_calls`), and polling-loop blocking (`block_polling`, `polling_min_context_tokens`, `polling_max_streak`). See [Context & Polling Guard](context-guard.md) for details. Deprecated in favour of `holds`.
- `holds` *(disabled by default)*: set `enabled: true` and list each trusted tool in `sources` with the strongest action it may request (`"ask"` or `"deny"`) to let outside tools pause or block tool calls (`CUSTOS-HOLD-001`). `max_ttl` (default `"6h"`), `max_holds` (default `64`) and `dir` (default: `holds` beside the config file) bound and locate them. See [Holds](holds.md) for details.
- `worker_guard` *(disabled by default)*: set `enabled: true` to bound delegated workers to one worktree, remote and branch. See [Worker Guard](#worker-guard).

## Worker Guard

`worker_guard` limits what a delegated coding agent can do in its assigned worktree. Its rules apply only when `worker_guard.enabled` is `true` and the hook process has `CUSTOS_WORKER_MODE=1`. Otherwise it does nothing, so interactive sessions are unaffected.

The dispatcher sets the scope in the environment of the agent process it starts:

| Variable | Purpose |
|---|---|
| `CUSTOS_WORKER_MODE=1` | Turns the rules on. |
| `CUSTOS_WORKER_ROOT` | Absolute path of the worktree the worker may modify. |
| `CUSTOS_WORKER_EXTRA_ROOTS` | Optional colon-separated list of additional absolute directories the worker may write to. Entries that are empty, relative, do not resolve to a directory, or resolve to `/` or the user's home directory are ignored and surfaced in the policy input as rejected entries; they grant nothing and do not block other valid writes. |
| `CUSTOS_WORKER_BRANCH` | The only branch the worker may push. |
| `CUSTOS_WORKER_REMOTE_URL` | The only URL the worker may push to. It must equal the output of `git remote get-url --push <remote>`. If unset, only the remote named `origin` is accepted, whatever its URL. |

The agent must pass these variables on to its hook process. If it does not, the rules are silently off, so check each harness first: have a worker run `CUSTOS_WORKER_MODE=0 true` and confirm that `CUSTOS-WORK-004` denies it.

| Rule | Denies |
|---|---|
| `CUSTOS-WORK-000` | Bash commands that cannot be parsed. |
| `CUSTOS-WORK-001` | Writes outside the worktree, `CUSTOS_WORKER_EXTRA_ROOTS`, `TMPDIR` and `extra_write_roots`; writes to `protected_worktree_paths` inside any allowed root; every recognized write when `CUSTOS_WORKER_ROOT` is missing or invalid. |
| `CUSTOS-WORK-002` | Subcommands in `blocked_deploy_subcommands`, unless `allowed_deploy_subcommands` lists them. |
| `CUSTOS-WORK-003` | Pushes to any other remote or branch, to a URL or path, or to a destination that cannot be determined; `--all`, `--mirror` and tag pushes; commands that redirect a remote; `gh pr merge`, `gh pr review --approve`, `gh repo delete`; `gh api` calls that are not plain `GET` or `HEAD`. |
| `CUSTOS-WORK-004` | Starting a harness in `blocked_harnesses`; changing or removing `CUSTOS_WORKER_*`; dynamic indirection such as `eval`, `sh -c "$x"` or a script piped to `sh`. |

The rules look through `timeout`, `nice`, `nohup`, `env`, `command`, `exec`, `sudo`, `time`, `stdbuf`, `setsid` and `xargs`, and into literal `sh -c` strings. The other built-in policies do not.

### Settings

- `protected_worktree_paths`: globs relative to the worktree root. `*` stays within one path segment and `**` crosses segments.
- `blocked_deploy_subcommands`: maps a binary to subcommand prefixes, such as `"gh": ["workflow run"]`. `["*"]` blocks the whole binary.
- `allowed_deploy_subcommands`: exceptions in the same form.
- `protected_branches`: never pushed, even if assigned as `CUSTOS_WORKER_BRANCH`.

A list in your config replaces the default list. The two subcommand maps are merged by binary, so set a binary to `[]` to drop its default entry.

### Limits

- File tools (`Write`, `Edit`, `MultiEdit`, `NotebookEdit`) are checked on every call. Tools with other names, such as MCP tools, are not.
- Bash write checks are best effort. They cover redirections and common commands such as `rm`, `cp`, `mv`, `tee` and `sed -i`. They do not see writes made by scripts, tests, build targets or other programs, or paths computed at runtime. Use an OS sandbox such as Landlock or Seatbelt as the filesystem boundary.
- A command whose name is computed at runtime (a variable or a path containing one, such as `$S/run.sh` or `"$BIN" --flag`) is not analysed by the worker rules.
- The GitHub rules do not see `curl` or other HTTP clients. Use a narrowly scoped token and repository rulesets as the push and merge boundary.

## Explaining a Verdict

`custos explain` evaluates a shell command as a Bash tool call in the current directory and environment, without running it. It prints the strictest matching action (`halt`, `deny`, `block`, `ask`, `warn` or `allow`), then every matching rule and reason:

```bash
custos explain --config config.json "terraform apply"
```

`--format json` prints the same result as JSON. The exit status is `0` for any verdict, `1` if the evaluation fails and `2` for a usage error.

## Authoring Custom Rego Policies

Place custom `.rego` files in a directory and pass `--policy-dir <dir>` (or `CUSTOS_POLICY_DIR`). Any package under `custos.policies.<name>` is automatically aggregated by `data.custos.system.evaluate`.

Example custom policy:

```rego
package custos.policies.no_terraform_apply

import rego.v1

deny contains decision if {
	input.hook_event_name == "PreToolUse"
	input.tool_name == "Bash"
	some cmd in input.shell.commands
	cmd.base_name == "terraform"
	some arg in cmd.non_prose_args
	arg == "apply"
	decision := {
		"rule_id": "CUSTOM-TF-001",
		"severity": "HIGH",
		"reason": "Local terraform apply is blocked; use CI",
	}
}
```

Validate all built-in and custom policies in CI with:

```bash
custos check --config config.json --policy-dir ./policies
```
