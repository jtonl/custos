package custos.policies.context_guard

import rego.v1

# CUSTOS-POLL-001: Block repeated polling loops when context is heavy.
deny contains d if {
	cfg := input.config.context_guard
	cfg.enabled
	cfg.block_polling
	input.signals.is_polling_call
	input.signals.context_tokens >= cfg.polling_min_context_tokens
	input.signals.poll_streak >= cfg.polling_max_streak
	d := {
		"rule_id": "CUSTOS-POLL-001",
		"severity": "high",
		"reason": sprintf(
			"Blocked polling call #%d at %d context tokens (%s). %s",
			[input.signals.poll_streak, input.signals.context_tokens, quota_summary, cfg.polling_message],
		),
	}
}

# CUSTOS-CTX-001: Ask before continuing tool calls once context exceeds the configured soft gate.
ask contains d if {
	cfg := input.config.context_guard
	cfg.enabled
	cfg.ask_threshold_tokens > 0
	input.signals.context_tokens >= cfg.ask_threshold_tokens
	d := {
		"rule_id": "CUSTOS-CTX-001",
		"severity": "medium",
		"reason": sprintf(
			"Context is %s (exceeds %d custos soft gate; %s). %s",
			[context_summary, cfg.ask_threshold_tokens, quota_summary, cfg.ask_message],
		),
	}
}

# CUSTOS-CTX-001: Ask when 5-hour quota crosses configured threshold.
ask contains d if {
	cfg := input.config.context_guard
	cfg.enabled
	cfg.ask_threshold_5h_pct > 0
	input.signals.rate_limit_5h_pct >= cfg.ask_threshold_5h_pct
	d := {
		"rule_id": "CUSTOS-CTX-001",
		"severity": "medium",
		"reason": sprintf(
			"5h quota is %d%% (exceeds %d%% custos gate; context %s). %s",
			[input.signals.rate_limit_5h_pct, cfg.ask_threshold_5h_pct, context_summary, cfg.ask_message],
		),
	}
}

# CUSTOS-CTX-001: Ask when a single turn exceeds the configured tool call budget.
ask contains d if {
	cfg := input.config.context_guard
	cfg.enabled
	cfg.ask_turn_calls > 0
	input.signals.turn_tool_calls >= cfg.ask_turn_calls
	d := {
		"rule_id": "CUSTOS-CTX-001",
		"severity": "medium",
		"reason": sprintf(
			"Turn has reached %d tool calls (limit %d; context %s; %s). %s",
			[input.signals.turn_tool_calls, cfg.ask_turn_calls, context_summary, quota_summary, cfg.ask_message],
		),
	}
}

context_summary := sprintf("%d / %d tokens", [input.signals.context_tokens, input.signals.model_context_window]) if {
	input.signals.model_context_window > 0
} else := sprintf("%d tokens", [input.signals.context_tokens])

quota_summary := sprintf("5h quota: %d%%", [input.signals.rate_limit_5h_pct]) if {
	input.signals.rate_limit_5h_pct > 0
} else := "5h quota: n/a"
