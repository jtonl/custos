package custos.policies.credential_guard

import data.custos.helpers.paths
import rego.v1

cfg := input.config.credential_guard

file_tools := {"Read", "Edit", "Write", "MultiEdit", "NotebookEdit", "Grep", "Glob", "WebFetch"}

is_allowed_helper(cmd) if {
	some allowed in cfg.allow_helper_commands
	cmd.base_name == allowed
}

is_allowed_source(target) if {
	norm := paths.normalize(target)
	base := paths.basename(norm)
	some pat in cfg.source_allow_patterns
	glob.match(lower(pat), ["/"], base)
}

is_allowed_source(target) if {
	norm := paths.normalize(target)
	some pat in cfg.source_allow_patterns
	contains(pat, "/")
	glob.match(concat("", ["**/", lower(pat)]), [], norm)
}

# Emit either halt or deny based on config.credential_guard.action.
halt contains decision if {
	cfg.enabled
	cfg.action == "halt"
	some decision in credential_violations
}

deny contains decision if {
	cfg.enabled
	cfg.action != "halt"
	some decision in credential_violations
}

# Rule 1a: File-oriented tools targeting a credential path.
credential_violations contains decision if {
	input.hook_event_name == "PreToolUse"
	input.tool_name in file_tools
	p := input.resolved_file_path
	paths.matches_credential_path(p, cfg)
	decision := {
		"rule_id": "CUSTOS-CRED-001",
		"severity": "HIGH",
		"reason": concat("", [cfg.message, " (", p, ")"]),
	}
}

# Rule 1b: MultiEdit entries targeting a credential path.
credential_violations contains decision if {
	input.hook_event_name == "PreToolUse"
	input.tool_name == "MultiEdit"
	some p in input.edit_paths
	paths.matches_credential_path(p, cfg)
	decision := {
		"rule_id": "CUSTOS-CRED-001",
		"severity": "HIGH",
		"reason": concat("", [cfg.message, " (", p, ")"]),
	}
}

# Rule 1c: Bash commands referencing a credential path (except allowlisted safe helpers like `custos fingerprint`).
credential_violations contains decision if {
	input.hook_event_name == "PreToolUse"
	input.tool_name == "Bash"
	some cmd in input.shell.commands
	not is_allowed_helper(cmd)
	some p in cmd.path_candidates
	paths.matches_credential_path(p, cfg)
	decision := {
		"rule_id": "CUSTOS-CRED-001",
		"severity": "HIGH",
		"reason": concat("", [cfg.message, " (command '", cmd.base_name, "' references ", p, ")"]),
	}
}

# Rule 2: Block `source` / `.` on non-script env or credential files in Bash.
deny contains decision if {
	cfg.enabled
	cfg.block_source_env
	input.hook_event_name == "PreToolUse"
	input.tool_name == "Bash"
	some cmd in input.shell.commands
	cmd.is_source
	cmd.source_target != ""
	not is_allowed_source(cmd.source_target)
	decision := {
		"rule_id": "CUSTOS-CRED-002",
		"severity": "HIGH",
		"reason": concat("", [cfg.source_block_message, " (", cmd.source_target, ")"]),
	}
}
