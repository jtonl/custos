# Context & Polling Guard (`context_guard`)

> **Deprecated:** use [holds](holds.md) placed by a tool that measures usage instead. `context_guard` still works as described here.

`context_guard` is an opt-in built-in policy (`enabled: false` by default) that prevents long tool loops in heavy contexts and tight background-polling loops from exhausting usage allowances before auto-compaction triggers.

## Rules

| Rule ID | Action | Trigger |
|---|---|---|
| `CUSTOS-CTX-001` | `ask` | Cumulative turn input tokens reach `effective_turn_budget`, or single-call context (`ask_threshold_tokens`), model window percentage (`ask_window_pct`), 5h quota (`ask_threshold_5h_pct`), or turn tool calls (`ask_turn_calls`) reach configured limits. |
| `CUSTOS-POLL-001` | `deny` | Consecutive polling calls (`write_stdin`, `sleep`, `ps`, `pgrep`, `watch`, `tail -f`, `relay_wait`) reach `polling_max_streak` while context is at least `polling_min_context_tokens`. |

## Dynamic Threshold Model

A static single-request token gate treats a 1-call follow-up at 195k tokens (~0.2M input) the same as a 48-call tool loop at 260k tokens (~12.6M cumulative input). `context_guard` models actual turn cost using cumulative input tokens re-read since the latest turn boundary:

```math
\mathrm{TurnInput} = \sum_{i=1}^{k} C_i \ge B_{\mathrm{eff}}
```

When the harness transcript reports 5-hour quota usage $u$ (`rate_limit_5h_pct`), the turn budget $B_{\mathrm{turn}}$ (`ask_turn_input_tokens`) scales automatically with remaining headroom $R = (100 - u) / 100$, bounded below by `min_headroom_scale` ($s_{\min}$, default `0.15`):

```math
B_{\mathrm{eff}} = B_{\mathrm{turn}} \cdot \max(R, s_{\min})
```

When `rate_limit_5h_pct` is not present in the transcript, $B_{\mathrm{eff}} = B_{\mathrm{turn}}$.

If an empirical marginal burn rate $r$ (`burn_rate_pct_per_m`, % of 5h quota per 1M cached input tokens) is configured, `preprocess` also exposes `signals.estimated_calls_remaining`:

```math
\mathrm{CallsLeft} \approx \frac{100 - u}{r \cdot (C / 10^6)}
```

## Transcript Tail-Reader

On each `PreToolUse` event carrying `transcript_path` (or `transcriptPath` in Antigravity), `custos` tail-reads up to 256 KB of the session JSONL and fails safe (zeros) if the file is absent:

| Harness | Turn Boundary | Context & Usage Fields |
|---|---|---|
| **Codex** (`rollout-*.jsonl`) | `event_msg` (`task_started`) | `token_count` (`last_token_usage.input_tokens`, `model_context_window`, `rate_limits.primary.used_percent`) or `token_usage_record` |
| **Claude Code** (`*.jsonl`) | Non-`tool_result` `user` message | `assistant.message.usage` (`input_tokens + cache_creation_input_tokens + cache_read_input_tokens`), deduplicated by `message.id` |
| **Antigravity** (`transcript.jsonl`) | `USER_INPUT` | `PLANNER_RESPONSE` top-level `input_tokens + cache_read_tokens` and `tool_calls[].args.CommandLine` |

## Configuration Example

```json
{
  "context_guard": {
    "enabled": true,
    "ask_threshold_tokens": 350000,
    "ask_window_pct": 0,
    "ask_threshold_5h_pct": 0,
    "ask_turn_calls": 25,
    "ask_turn_input_tokens": 3000000,
    "min_headroom_scale": 0.15,
    "burn_rate_pct_per_m": 0,
    "block_polling": true,
    "polling_min_context_tokens": 100000,
    "polling_max_streak": 3
  }
}
```

- Set `ask_threshold_tokens` as an outer backstop (e.g., `350000` on an 828k/1M window) so short 1–3 call follow-ups at ~200k tokens proceed uninterrupted while multi-call loops hit `ask_turn_input_tokens`.
- Set any threshold to `0` to disable that individual check.

## Measured Latency

Because the transcript reader seeks directly to the final 256 KB instead of scanning from byte 0, evaluation latency stays constant regardless of total transcript size.

End-to-end wall-clock measurements (5 runs each, including process startup, embedded OPA compilation, 256 KB tail-read, AST parsing, and policy evaluation):

| Case | Median | Min | Max | Added Overhead |
|---|---:|---:|---:|---:|
| Baseline (no transcript) | 33.6 ms | 30.8 ms | 34.7 ms | — |
| Antigravity transcript (256 KB tail) | 42.9 ms | 39.4 ms | 51.8 ms | +9.3 ms |
| Codex 3.75 MB rollout (256 KB tail) | 43.0 ms | 39.7 ms | 46.1 ms | +9.4 ms |
| Claude Code 650 KB transcript (256 KB tail) | 49.2 ms | 44.0 ms | 50.1 ms | +15.6 ms |
