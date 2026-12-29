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
  - `allow_helper_commands`: safe commands permitted to reference credential paths (defaults to `["custos"]` so `custos fingerprint` works).
  - `block_source_env` & `source_allow_patterns`: blocks `source` / `.` on non-script files.
- `protected_paths`: write/redirect/destructive protection for system paths (`/etc/`, `/System/`, `~/.ssh/`).
- `policy_lockdown`: total lockdown on policy config directories (`.custos/`, `.policy/`, `.git/hooks/`). The hold directory and the `custos hold` commands are locked down as well, independently of `enabled` and `paths`.
- `git_guard`: protected branches (`main`, `master`), `--no-verify` blocking, and transcript/credential commit prevention.
- `egress_guard` *(disabled by default)*: set `enabled: true`, `own_owners`, optional `public_repos` (`["owner/repo"]` to enforce egress on public repos under `own_owners`), and `private_patterns` to block private references from being written, committed, or posted via `gh` into external or public repositories. See [Cross-Repository Egress Guard](egress-guard.md) for details.
- `context_guard` *(disabled by default)*: set `enabled: true` to enable dynamic cumulative-turn input budgets (`ask_turn_input_tokens`, scaled by remaining 5h quota via `min_headroom_scale`), outer static/window-percentage backstops (`ask_threshold_tokens`, `ask_window_pct`, `ask_turn_calls`), and polling-loop blocking (`block_polling`, `polling_min_context_tokens`, `polling_max_streak`). See [Context & Polling Guard](context-guard.md) for details. Deprecated in favour of `holds`.
- `holds` *(disabled by default)*: set `enabled: true` and list each trusted tool in `sources` with the strongest action it may request (`"ask"` or `"deny"`) to let outside tools pause or block tool calls (`CUSTOS-HOLD-001`). `max_ttl` (default `"6h"`), `max_holds` (default `64`) and `dir` (default: `holds` beside the config file) bound and locate them. See [Holds](holds.md) for details.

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
