# Credential Guard (`credential_guard`)

`credential_guard` keeps credential files and other secrets out of an agent's session. It is on by default.

| Rule ID | Action | Trigger |
|---|---|---|
| `CUSTOS-CRED-001` | `deny` (or `halt`, see `action`) | A tool call reaches a file that matches `file_patterns` or `directory_patterns`. |
| `CUSTOS-CRED-002` | `deny` | `source` or `.` on a file that is not a shell script. |
| `CUSTOS-CRED-003` | `deny` | A command prints a secret that is not a file: the environment, a secret variable, or the output of a command in `secret_commands`. |
| `CUSTOS-CRED-004` | `deny` | What the call writes, runs or commits contains a secret in a known format. |
| `CUSTOS-CRED-005` | `warn` | A command could not be analysed. Recorded in the audit log; never blocks. |

## How a file is reached (`CUSTOS-CRED-001`)

A path matches when its base name matches a glob in `file_patterns` or its full path matches `directory_patterns`, unless it ends in one of `allow_suffixes`. Paths are resolved through symlinks first.

The rule tests:

- the file argument of `Read`, `Edit`, `Write`, `MultiEdit`, `NotebookEdit`, `Grep`, `Glob` and `WebFetch`;
- every argument of a shell command that is not a flag or prose.

With `resolve_shell` (default `true`) it also tests paths a shell command reaches without naming them as a plain argument:

| Form | Example |
|---|---|
| Globs, expanded against the files present | `cat .en*`, `cat *` |
| Variables assigned earlier in the same command line from literal text, `~`, `$HOME`, `$TMPDIR`, `$PWD` or another such variable | `f=.env; cat "$f"`, `d=$HOME; cat "$d/.aws/credentials"` |
| Values attached to a flag or a key | `--data=@.env`, `-d @.env`, `-F f=@.env` |
| Git objects | `git show HEAD:.env` |
| Commands in a literal `sh -c` string or in a here-document given to a shell | `bash -c 'cat .env'` |
| String literals in code given to an interpreter with `-c` or `-e`, or in a here-document | `python3 -c "open('.env')"` |

With `recursive_read` (default `true`) it denies a command that reads a whole directory when a credential file is inside it: `grep -r`, `rg`, `git grep`, `tar` when creating an archive, `zip -r`, `cp -r`, `rsync` and `scp -r`. The reason names the file. The walk follows what the command would read:

- `grep` honours `--include`, `--exclude` and `--exclude-dir`;
- `rg` skips hidden and git-ignored files unless `--hidden`, `--no-ignore` or `-u` says otherwise;
- `git grep` reads tracked files only, unless `--untracked` or `--no-index` is given;
- `tar` and `rsync` honour `--exclude`;
- a search that prints file names or counts only (`-l`, `-c`, `-q`) is not checked.

The walk skips `.git`, does not follow symlinks and stops after `recursive_max_entries` directory entries (default `10000`). A walk that stops early is reported as `CUSTOS-CRED-005`.

With `scan_tool_inputs` (default `true`) it tests the arguments of tools custos has no adapter for, such as MCP tools. Every string argument without whitespace is treated as a possible path.

### Helper commands

`allow_helper_commands` lists commands that may name credential files. The default is `custos`, so that `custos fingerprint` works. A name alone is not trusted:

- the command must resolve, through `PATH` and symlinks, to the same file as the helper;
- the command line must not assign `PATH` or define a function or alias with the helper's name;
- `custos` is a helper only for its `fingerprint` subcommand.

An entry may be an absolute path.

## Secrets that are not files (`CUSTOS-CRED-003`)

- **Commands.** `secret_commands` lists commands whose output is a secret. An entry is a base name, then subcommand words that must appear together and in order among the arguments that are not flags, then any flags that must be present: `gh auth token`, `aws ssm get-parameter --with-decryption`. The defaults cover the GitHub CLI, AWS Secrets Manager and Parameter Store, `kubectl get secret`, Vault, 1Password and `pass`.
- **The whole environment.** With `block_env_dump` (default `true`): `env` and `printenv` without a variable name, `export -p`, `declare -p`, `declare -x` and `set` without arguments.
- **One variable.** `printenv NAME`, `declare -p NAME`, and `echo` or `printf` with `$NAME`, when the name matches a glob in `secret_env_patterns`. Names are compared with their case. A variable the command line itself assigns is not counted, and neither is `${NAME:+word}`.

- **Inline code.** Code given to an interpreter with `-c` or `-e`, or in a here-document, that reads the environment and names a variable matching `secret_env_patterns`, or prints all of it: `python3 -c "print(os.environ['GH_TOKEN'])"`. The code is not parsed, so code that reads such a variable only to use it is denied as well; put it in a script file or pass the value another way.

Passing a secret to the program that needs it is not printing it: `curl -H "Authorization: Bearer $GH_TOKEN" …` is allowed.

## Secret content (`CUSTOS-CRED-004`)

With `content_detection` (default `true`), custos looks for these formats:

| Detector | Format |
|---|---|
| `private_key` | A PEM or OpenSSH private key header |
| `aws_access_key_id` | `AKIA…` and `ASIA…` key ids |
| `github_token` | `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_` and `github_pat_` tokens |
| `slack_token` | `xoxb-`, `xoxp-` and related tokens |
| `anthropic_api_key`, `openai_api_key` | `sk-ant-…` and `sk-…` keys |
| `stripe_live_key` | `sk_live_…` and `rk_live_…` keys |
| `google_api_key` | `AIza…` keys |

It reads the text a file tool would write, the whole command line of a shell call, and for `git commit` the lines the staged changes add (also the unstaged ones with `-a`), up to 512 KiB each. Values that contain `EXAMPLE` are ignored. The reason names the detector and the place, never the value.

Only formats that identify a secret on sight are included. There is no entropy check, so a secret without a recognisable prefix is not found.

## Configuration

```json
{
  "credential_guard": {
    "resolve_shell": true,
    "recursive_read": true,
    "recursive_max_entries": 10000,
    "scan_tool_inputs": true,
    "secret_commands": ["gh auth token", "docker inspect"],
    "block_env_dump": true,
    "secret_env_patterns": ["*TOKEN*", "*SECRET*"],
    "content_detection": true
  }
}
```

A list in your config replaces the default list. Run `custos config init` for the defaults.

## Limits

- custos sees the tool call, not what a program does afterwards. A script, a test or a build target that reads a credential file is not seen. Use an OS sandbox with a deny-read list as the boundary.
- A path computed at run time is not resolved: a variable that the same command line does not assign, or assigns from anything not listed above, command substitution, and code that builds a path from parts.
- A variable whose value is longer than 4096 bytes, the longest path Linux accepts, is not followed. Substitution stops after 64 KiB for one command line, which is reported as `CUSTOS-CRED-005`.
- A variable is followed through the whole command line without regard to subshells and functions, so a rare command is denied although the shell would have used another value.
- `echo '$GH_TOKEN'` in single quotes is denied although nothing is expanded.
- `find … -exec cat {} +` and `find … | xargs cat` are not treated as directory reads.
- Output is not inspected. A secret printed by a command that custos allowed is already in the session.
