---
name: custos-holds
description: Handle custos holds. Load when a tool call is paused or denied with rule id CUSTOS-HOLD-001, or when asked to make a tool integrate with custos holds (place, release or list holds).
---

# custos holds

A hold is a temporary instruction from a tool outside custos to pause (`ask`) or block (`deny`) matching tool calls. It ends when that tool releases it or when it expires. custos applies the hold but does not know why it exists.

A held call carries the rule id `CUSTOS-HOLD-001` and names the hold:

```text
[CUSTOS-HOLD-001] Hold <id> from <source>: <reason>
```

## When your tool call is held

1. Stop that action.
2. Tell the user the hold's source, id and reason in plain words, and what you were trying to do.
3. Do not attempt the same action in another form: no other tool, shell, script or subagent.
4. Do not place, release, list, read or edit holds or the hold directory. custos denies this to agents by design (`CUSTOS-LOCK-001`).
5. Continue only with work the hold does not cover. If there is none, end your turn.

- **`ask`:** the person answers the prompt, not you. If they decline, do not repeat the call. An ask hold prompts only once per session, so custos may let a repeat through; that is not permission.
- **`deny`:** the work waits until the source releases the hold or it expires. Do not poll or retry in a loop; resume when the user tells you to.

## When asked to build a tool that uses holds

The tool runs these commands itself, outside the agent. You cannot run them from a tool call, so have the user or an automated test run outside the agent exercise them.

```bash
custos hold place --source mytool --id mytool-run-42 --action deny --reason "Deployment in progress" --ttl 30m --command "git push"
custos hold release --id mytool-run-42 --source mytool
custos hold list --json
```

- **Config:** pass the hook's config file with `--config` or `CUSTOS_CONFIG`. The user must set `holds.enabled` and list the tool in `holds.sources` with the strongest action it may request (`ask` or `deny`). Do not edit the custos config yourself.
- **Match:** `--tool`, `--command`, `--path`, `--harness`, `--session`. Each is repeatable. Any value within a field may match; all fields that are set must match. No match flags means every tool call.
- **Lifetime:** `--ttl` is required and may not exceed `holds.max_ttl` (default `6h`). Choose the shortest that covers the work.
- **Release:** release every hold when its condition ends, including on failure. Expiry is only the backstop.
- **Ask again:** an `ask` hold prompts once per id and session. To prompt again, use a new id. Placing the same id again only replaces the hold.
- **Ids:** start each id with the tool's name, because ids are shared between sources. Use lowercase letters, digits, `.`, `_` and `-`.
- **Codex:** use `deny`. Codex continues a call when a hook answers `ask`.
- **Not a safeguard:** holds fail open. Check the exit code of `place`, and never rely on a hold for safety.

Read `docs/holds.md` in the custos repository (<https://github.com/jtonl/custos/blob/main/docs/holds.md>) for the full contract: file format, limits, matching details and failure behaviour.
