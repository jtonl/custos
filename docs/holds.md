# Holds

A hold lets a tool outside custos pause or block a class of tool calls for a limited time. The tool decides when; custos only applies the hold. Typical uses are a usage meter that wants a person to confirm before more work is done, a deployment that freezes `git push`, or a migration that keeps agents out of a directory.

Holds are off by default. They only tighten: a hold can never turn another rule's `deny` or `ask` into an allow. With no holds present, every other rule decides exactly as before.

| Rule ID | Action | Trigger |
|---|---|---|
| `CUSTOS-HOLD-001` | `ask` or `deny` | A live hold from a trusted source matches the tool call. The reason reads `Hold <id> from <source>: <reason>`. |

## Configuration

```json
{
  "holds": {
    "enabled": true,
    "sources": {
      "mytool": "deny",
      "othertool": "ask"
    }
  }
}
```

| Option | Default | Meaning |
|---|---|---|
| `enabled` | `false` | Turns holds on. While off, evaluation reads nothing and `place` refuses. |
| `sources` | `{}` | The sources that are honoured, each with the strongest action it may request: `ask` or `deny`. |
| `max_ttl` | `"6h"` | The longest lifetime a hold may have. |
| `max_holds` | `64` | Hold files read per evaluation, from 1 to 1024. |
| `dir` | `""` | The hold directory. Empty means `holds` beside the config file; a relative path is relative to the config file. |

A hold from a source that is not listed, or one that asks for more than its source may, is refused by `place` and ignored at evaluation.

A source name is a label, not a credential: any process that can write to the hold directory can use any listed name. The directory is created with mode `0700`, so file permissions decide who can place holds.

`custos check` validates these options.

## Commands

All three commands find the hold directory through `--config` or `CUSTOS_CONFIG`, so pass the same config file as the hook. They exit `0` on success, `1` when refused or failed, and `2` on a usage error.

### Place

```bash
custos hold place --source mytool --id mytool-release-42 --action deny --reason "Release 42 is being cut" --ttl 30m --command "git push" --command "gh release"
```

`--source`, `--id`, `--action`, `--reason` and `--ttl` are required. `--ttl` takes a duration such as `90s`, `30m` or `2h`. The hold is written atomically. Placing an existing id replaces that hold, whichever source placed it, so start each id with the name of your tool.

### Release

```bash
custos hold release --id mytool-release-42 --source mytool
```

Releasing a hold that does not exist succeeds. With `--source`, a hold from another source is left in place.

### List

```bash
custos hold list
custos hold list --json
```

Prints the live holds. `--json` prints an array of objects in the file format below. Files that were ignored are reported on stderr.

## Matching

A hold applies when every match field it sets matches. Each flag can be repeated, and within one field any value may match. A hold without match fields applies to every tool call.

| Flag | File field | Matches |
|---|---|---|
| `--tool` | `tool` | The tool name, exactly, as custos normalizes it: shell tools are `Bash` and file tools are `Read`, `Edit`, `MultiEdit` and `Write` in every harness. Other names, including MCP tools, are used as the harness sends them. |
| `--command` | `command` | A shell command by base name, optionally followed by its leading subcommand words: `terraform`, `git push`. |
| `--path` | `path` | A file, or a directory and everything inside it. |
| `--harness` | `harness` | The `--format` value of the hook: `claude`, `codex`, `antigravity`, `copilot` or `generic`. |
| `--session` | `session` | The session identifier of the event. For Antigravity this is the conversation identifier. |

**Commands** are compared with the parsed commands of the shell call, including chained and nested ones, not with the raw text. `git push` matches `git -C /srv/app push origin feature` and does not match `echo git push` or `git commit -m "git push"`. Flags before the subcommand are skipped, but the value of a separate flag counts as a word: `kubectl delete` does not match `kubectl -n prod delete`. A command inside a string given to another shell (`bash -c "..."`) or inside a script is not seen.

**Paths** are resolved through symlinks and compared by whole components without regard to case, like the built-in path rules, so `/srv/app` does not match `/srv/app-old`. For a shell call, every argument that is not a flag counts as a possible path relative to the working directory. A path hold on a directory therefore also applies to most shell commands run from inside it.

## Ask once

An `ask` hold prompts once per hold id and session. After custos has returned `ask` for it, later matching calls in that session pass, whatever the person answered. To prompt again, place a hold with a new id; replacing a hold under the same id does not prompt again, and neither does releasing it and placing it again. If another rule denies the call, the person was not asked and the hold still prompts later.

An event without a session identifier is asked every time.

A `deny` hold applies to every matching call until it is released or expires. Use `deny` when the work must stay stopped.

custos remembers each ask with a small marker file in the `asked` subdirectory of the hold directory. The hold commands remove markers after 30 days.

What happens after custos answers `ask` is up to the harness:

- **Codex** does not support `ask` from a `PreToolUse` hook and continues the call. Use `deny` for holds that must work in Codex.
- **Copilot** treats `ask` as a denial where no person can answer, such as the cloud agent.

## Lifetime

Every hold has a creation and an expiry time. An expired hold is never applied. Evaluation skips expired files without deleting them; the hold commands delete them.

## File format

`custos hold place` is the recommended way to write a hold. The file format is a contract, so a tool may also write files itself. Each hold is one JSON file named `<id>.json` in the hold directory:

```json
{
  "schema": 1,
  "id": "mytool-release-42",
  "source": "mytool",
  "action": "deny",
  "reason": "Release 42 is being cut",
  "created_at": "2030-01-02T10:00:00Z",
  "expires_at": "2030-01-02T10:30:00Z",
  "match": {
    "command": ["git push", "gh release"]
  }
}
```

- `schema` is `1`. A file with another version is ignored.
- `created_at` and `expires_at` are RFC 3339 timestamps. They may be at most `max_ttl` apart, and `created_at` may not be in the future.
- `match` may be omitted or empty. Its fields are arrays of strings. Values in `path` must be absolute.
- A file with an unknown field is ignored, because a misspelt match field would otherwise widen the hold.
- Write to a temporary name that does not end in `.json`, then rename it into place.

## Limits

| Item | Limit |
|---|---|
| `id`, `source` | 1 to 64 characters: lowercase letters, digits, `.`, `_`, `-`, starting with a letter or digit |
| `reason` | One line of at most 300 characters. Line breaks become spaces, control characters are removed, and longer text is cut. |
| Match values | 16 per field, 1024 bytes each |
| Hold file | 16 KiB |
| Hold files read per evaluation | `max_holds`, in name order |
| Directory entries read per evaluation | 1024 |

`place` refuses a new id when the directory already holds `max_holds` files, because the hold might never be read.

## What agents cannot do

custos denies these tool calls with `CUSTOS-LOCK-001`:

- running `custos hold place`, `custos hold release` or `custos hold list`, also when holds are disabled. `list` is included because it reveals the reasons and shows what is being held;
- while holds are enabled, reading, writing or referencing the hold directory, wherever it is, and removing or moving one of its parent directories.

People and tools run the commands outside the agent, so custos never sees them. The limits of the shell analysis apply here too: custos sees the command an agent runs, not what a script or program does afterwards.

Agents can load [`skills/custos-holds/SKILL.md`](../skills/custos-holds/SKILL.md), which tells them how to behave when a call is held and how to build a tool that places holds.

## Failure behaviour

Holds fail open. An unreadable directory, an invalid `holds` option, or a malformed, oversized or untrusted hold file is ignored. If the ask marker cannot be written, the `ask` is still returned. Each evaluation that ignored something writes one record to the audit log, if enabled, with `"action":"error"` and `"fail_open":true`.

Everything else in custos stays fail-closed, including a config file that cannot be read or parsed. What a harness does with that failure is [its own](architecture.md#verdict-precedence--fail-closed-contract): Antigravity ignores it.

Because holds fail open, do not use one as the only safeguard for something that must never happen. Use a [policy](policies.md) for that.

## Worked example

`mytool` runs a database migration and keeps agents away from the schema files and from `terraform` meanwhile. The two conditions are separate holds, because fields within one hold must all match.

```bash
#!/usr/bin/env bash
set -euo pipefail
export CUSTOS_CONFIG=/srv/agent/custos.json
run="mytool-migrate-$(date +%s)"

release() {
  custos hold release --id "$run-files" --source mytool
  custos hold release --id "$run-tf" --source mytool
}
trap release EXIT

custos hold place --source mytool --id "$run-files" --action deny \
  --reason "Migration in progress; schema files are frozen" --ttl 45m \
  --path /srv/app/schema
custos hold place --source mytool --id "$run-tf" --action deny \
  --reason "Migration in progress; no infrastructure changes" --ttl 45m \
  --command terraform

mytool migrate
```

The trap releases the holds when the migration ends or fails. If the script is killed, they expire after 45 minutes. Meanwhile an agent that runs `terraform plan` receives:

```text
[CUSTOS-HOLD-001] Hold mytool-migrate-1893578400-tf from mytool: Migration in progress; no infrastructure changes
```

## Measured latency

Wall-clock time of one `custos eval` including process startup, 40 runs each, for a shell command that no hold matches. "Before" is the build without holds. Nearly all of the fixed cost is compiling the additional policy rules at startup.

| Case | Median | Min | Max |
|---|---:|---:|---:|
| Before | 38.9 ms | 30.6 ms | 58.2 ms |
| Holds disabled | 46.2 ms | 39.1 ms | 60.6 ms |
| Enabled, no holds | 46.2 ms | 35.2 ms | 63.6 ms |
| Enabled, 1 hold | 48.1 ms | 37.7 ms | 61.0 ms |
| Enabled, 64 holds | 53.1 ms | 45.0 ms | 65.9 ms |
