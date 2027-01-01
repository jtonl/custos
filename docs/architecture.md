# Architecture

`custos` evaluates each `PreToolUse` event through a single-process, fail-closed pipeline:

```text
stdin JSON
  -> adapter.ParseEvent      (normalize Claude / Antigravity / generic payloads)
  -> preprocess.Build        (canonicalize paths, parse Bash AST, gather git branch signal, resolve credential facts, load live holds)
  -> engine.Evaluate         (embedded OPA Rego v1 evaluation across built-in + custom policies)
  -> adapter.RenderVerdict   (format verdict JSON and exit code)
```

## Bash AST Preprocessing (`internal/shell`)

Shell commands are parsed with `mvdan.cc/sh/v3/syntax` (`LangBash`). Walking the AST rather than matching raw strings eliminates entire classes of false positives and bypasses:

- **Prose isolation:** Values of `-m` / `--message` / `--body` / `--title` are excluded from `non_prose_args` and `path_candidates`, while nested `$(...)` and backtick substitutions inside those values are still walked and evaluated.
- **Directory tracking:** Sequential `cd` commands across `&&`, `||`, and `;` update the effective working directory for downstream path resolution and `git -C` resolution. A `cd` in the condition of an `if` or `while` applies to the body that runs when it succeeds. Everywhere else after such a condition, paths resolve against the directory before the statement and `git_dir_computed` is set.
- **Wrapper unwrapping:** Prefixes such as `sudo`, `env`, `command`, `builtin`, `exec`, and `nohup` are unwrapped to identify the actual executable.
- **Structured git parsing:** `git` invocations are parsed into `git_op`, `git_dir`, `git_flags`, and `git_args` so flags belonging to another command in a pipeline (`git commit -m "fix" && jq -nc '{}'`), or words inside commit messages, never trigger git rules. `git_dir_computed` marks a directory that depends on an expansion the parser cannot resolve, or on whether a `cd` in a condition succeeded. `signals.current_branch` describes the first git command that adds, commits, merges or pushes in the repository around its directory. A commit, merge or push that acts on another repository, or that selects one with `--git-dir` or a `GIT_DIR=` prefix, has its own `branch` or `branch_error` in `git_repo`.
- **Message texts:** When `block_attribution` is on, a separate pass follows commit messages and pull request texts through quotes, variables, here-documents, pipes and files. It never runs anything, and its work is bounded. What it does not know stays unknown. Only where a matching line is and its kind reach the policies (`attribution`), not the line or the content of a file.
- **Symlink & redirect awareness:** Redirection targets (`>`, `>>`) and `ln -s` operations are extracted as structured fields; destructive commands (`rm`, `mv`, `chmod`, `chown`, etc.) populate `affected_parents` so ancestor deletions of protected directories are caught.

## Path Canonicalization (`internal/preprocess`)

Before policy evaluation, file paths are expanded (`~`), joined against `cwd`, cleaned, and symlink-resolved via `filepath.EvalSymlinks` (falling back to the deepest existing ancestor when creating a new file). This defeats symlink indirection pointing at protected or credential paths. The home directory that `~` stands for in policy paths is resolved the same way.

## Git Facts (`internal/preprocess`)

Whether a path is inside a repository is decided by walking up its parents for a `.git` directory or file, without running git. Git lookups run only when one is found, or when `--git-dir` or `GIT_DIR` names a repository, and each is limited to 2 seconds. The branch of a repository is looked up once per call, and not at all for a command whose directory is computed at run time. A lookup that fails sets `signals.branch_error`, `git_repo.branch_error` or `egress.file_repo_error` instead of leaving the fact empty, and the enabled policies that depend on the fact deny.

## Verdict Precedence & Fail-Closed Contract

Policies emit decisions into five Rego sets under `data.custos.policies.<name>`:

1. `halt` (highest precedence — non-overridable deny)
2. `deny`
3. `block` (collapsed to `deny`)
4. `ask`
5. `warn` (advisory; does not block)

If any step fails during `PreToolUse` (malformed stdin JSON, unreadable config, Rego compilation error, or evaluation error), `custos` denies by exiting with code `2` (Claude Code's blocking error code). Setting `CUSTOS_FAIL_OPEN=1` explicitly opts out for debugging and exits with code `1` alongside a warning on `stderr`.

A harness decides what a non-zero exit means. Antigravity logs and ignores a user or workspace hook that exits non-zero, and continues the tool call as if the hook had printed nothing; only hooks that an organization requires stay fail-closed there ([Antigravity hooks](https://antigravity.google/docs/hooks.md)). On Antigravity, a failure of `custos` itself therefore does not block the call. A verdict that `custos` does reach is printed with exit code `0` and is honoured.

[Holds](holds.md) are the one exception: a hold that cannot be read is ignored and recorded in the audit log. Holds can only add an `ask` or a `deny`, so ignoring one leaves the verdict of every other rule unchanged.
