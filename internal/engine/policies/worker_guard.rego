package custos.policies.worker_guard

import rego.v1

cfg := input.config.worker_guard

# input.worker exists only when CUSTOS_WORKER_MODE=1 reached the hook process.
active if {
	cfg.enabled
	input.worker.mode == "1"
	input.hook_event_name == "PreToolUse"
}

violation(rule_id, reason) := {
	"rule_id": rule_id,
	"severity": "HIGH",
	"reason": reason,
}

# CUSTOS-WORK-000: a Bash command that cannot be parsed cannot be checked.
deny contains violation("CUSTOS-WORK-000", reason) if {
	active
	input.tool_name == "Bash"
	not input.worker.shell.parsed
	reason := sprintf("Worker mode: the command could not be parsed, so it is denied (%s)", [input.worker.shell.parse_error])
}
