# Cross-Repository Egress Guard (`egress_guard`)

`egress_guard` (`CUSTOS-EGRESS-001`) prevents private references — such as internal documentation paths, runbook names, or private repository URLs — from leaking into external repositories when an AI coding agent works across multiple checkouts.

It is **opt-in** (`enabled: false` by default) and emits a `deny` verdict when triggered.

## Configuration

Enable `egress_guard` in your `config.json`:

```json
{
  "egress_guard": {
    "enabled": true,
    "message": "Private reference blocked from entering an external repository",
    "own_owners": ["my-org"],
    "private_patterns": [
      "internal-notes/",
      "private-runbook-",
      "my-org/private-docs"
    ]
  }
}
```

- `own_owners`: GitHub/Git repository owners (users or organizations, case-insensitive) where `private_patterns` are allowed.
- `private_patterns`: Case-insensitive substrings blocked from entering any repository outside `own_owners`.

## How It Works

Every `PreToolUse` event is evaluated in two steps: **ownership resolution** followed by **three interception layers**.

### 1. Repository Ownership Resolution

`custos` determines whether the target repository belongs to `own_owners`:

- **File writes (`Edit`, `Write`, `MultiEdit`, `NotebookEdit`):** Resolves the canonical file path, walks up its parent directories for a `.git` directory or file, reads the git root (`git rev-parse --show-toplevel`), and parses the owner from `git remote get-url origin` (supporting both SCP-style SSH `git@host:owner/repo.git` and URL-style `https://` / `ssh://` remotes).
  - Files with no `.git` in any parent directory (e.g. `/tmp` scratch files) are exempt, and git is not run for them.
  - Files whose repository **cannot be determined** are denied, whatever their content. This happens when a parent directory cannot be read, or when git times out or refuses the repository (for example because of dubious ownership or a corrupt `.git`).
  - Files **inside** a git repository with no resolvable `origin` remote are treated as **not owned** (fail-safe).
- **`git commit`:** Uses the effective repository directory tracked by the Bash AST (`cd` chains and `git -C`) and resolves its `origin` owner.
- **`gh` CLI commands:** Parses `-R` / `--repo` (e.g. `owner/repo` or `github.com/owner/repo`) from the command's AST arguments, falling back to `origin` in the effective working directory.

### 2. Three Interception Layers

When the target repository is **not** in `own_owners`, `CUSTOS-EGRESS-001` inspects the outgoing payload before the tool runs:

| Layer | Trigger | Inspected payload |
|---|---|---|
| **1. File writes** | `Edit`, `Write`, `MultiEdit`, `NotebookEdit` (including Antigravity `write_to_file`, `replace_file_content`, `multi_replace_file_content`) | `new_string` / `content` / `new_source` / each `edits[].new_string` |
| **2. Git commits** | `Bash` running `git commit` | `-m` / `--message` values **and** `git diff --cached` (capped at 512 KiB) |
| **3. GitHub CLI** | `Bash` running `gh pr`, `gh issue`, or `gh release` with `create`, `comment`, `edit`, or `review` | `-t` / `--title`, `-b` / `--body`, `-m`, `--notes` |

If any configured `private_patterns` substring appears in the inspected payload, the tool call is denied with the rule ID, layer, and matched pattern before the write, commit, or API call executes.

### Example Flow

```text
Write /work/external-repo/README.md ("See internal-notes/guide.md")
  -> git root: /work/external-repo
  -> origin: git@github.com:external-org/repo.git -> owner = "external-org"
  -> "external-org" not in own_owners (["my-org"])
  -> content matches "internal-notes/"
  -> DENY [CUSTOS-EGRESS-001]

Write /work/my-docs/README.md ("See internal-notes/guide.md")
  -> origin: git@github.com:my-org/private-docs.git -> owner = "my-org"
  -> "my-org" in own_owners
  -> ALLOW
```

## Scope and Limitations

- **Staged diff cap:** `git diff --cached` inspection is capped at 512 KiB per commit to keep hook latency bounded.
- **Command-line file reads:** For `gh pr create --body-file <path>`, inspect the file write at Layer 1 (when written inside a foreign repo); `--body-file` contents written outside git are not read by Layer 3.
- **No network calls:** Ownership resolution reads local git configuration (`origin` URL) and command flags only.
