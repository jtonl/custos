package custos.policies.policy_lockdown

import data.custos.helpers.paths
import rego.v1

cfg := input.config.policy_lockdown

all_file_tools := {"Read", "Edit", "Write", "MultiEdit", "NotebookEdit", "Grep", "Glob", "WebFetch"}

# Total lockdown on policy configuration directories across all file tools.
halt contains decision if {
	cfg.enabled
	input.hook_event_name == "PreToolUse"
	input.tool_name in all_file_tools
	some pat in cfg.paths
	paths.matches_prefix(input.resolved_file_path, pat, input.signals.home_dir)
	decision := {
		"rule_id": "CUSTOS-LOCK-001",
		"severity": "HIGH",
		"reason": concat("", [cfg.message, " (", input.resolved_file_path, ")"]),
	}
}

halt contains decision if {
	cfg.enabled
	input.hook_event_name == "PreToolUse"
	input.tool_name == "MultiEdit"
	some p in input.edit_paths
	some pat in cfg.paths
	paths.matches_prefix(p, pat, input.signals.home_dir)
	decision := {
		"rule_id": "CUSTOS-LOCK-001",
		"severity": "HIGH",
		"reason": concat("", [cfg.message, " (", p, ")"]),
	}
}

# Total lockdown in Bash: any reference or symlink touching a locked path.
halt contains decision if {
	cfg.enabled
	input.hook_event_name == "PreToolUse"
	input.tool_name == "Bash"
	some p in input.shell.all_paths
	some pat in cfg.paths
	paths.matches_prefix(p, pat, input.signals.home_dir)
	decision := {
		"rule_id": "CUSTOS-LOCK-001",
		"severity": "HIGH",
		"reason": concat("", [cfg.message, " (shell reference to ", p, ")"]),
	}
}
