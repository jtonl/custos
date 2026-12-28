package custos.policies.protected_paths

import data.custos.helpers.paths
import rego.v1

cfg := input.config.protected_paths

write_tools := {"Edit", "Write", "NotebookEdit"}

bash_write_cmds := {"rm", "rmdir", "mv", "cp", "chmod", "chown", "chgrp", "tee", "dd", "sed", "touch", "mkdir", "install", "ln", "truncate"}

# Block direct file write tools on protected paths.
halt contains decision if {
	cfg.enabled
	input.hook_event_name == "PreToolUse"
	input.tool_name in write_tools
	some pat in cfg.paths
	paths.matches_prefix(input.resolved_file_path, pat, input.signals.home_dir)
	decision := {
		"rule_id": "CUSTOS-PATH-001",
		"severity": "HIGH",
		"reason": concat("", [cfg.message, " (", input.resolved_file_path, ")"]),
	}
}

# Block MultiEdit targeting protected paths.
halt contains decision if {
	cfg.enabled
	input.hook_event_name == "PreToolUse"
	input.tool_name == "MultiEdit"
	some p in input.edit_paths
	some pat in cfg.paths
	paths.matches_prefix(p, pat, input.signals.home_dir)
	decision := {
		"rule_id": "CUSTOS-PATH-001",
		"severity": "HIGH",
		"reason": concat("", [cfg.message, " (", p, ")"]),
	}
}

# Block Bash write/destructive commands targeting protected paths.
halt contains decision if {
	cfg.enabled
	input.hook_event_name == "PreToolUse"
	input.tool_name == "Bash"
	some cmd in input.shell.commands
	cmd.base_name in bash_write_cmds
	some p in cmd.path_candidates
	some pat in cfg.paths
	paths.matches_prefix(p, pat, input.signals.home_dir)
	decision := {
		"rule_id": "CUSTOS-PATH-001",
		"severity": "HIGH",
		"reason": concat("", [cfg.message, " (command '", cmd.base_name, "' targets ", p, ")"]),
	}
}

# Block shell output redirection (`>`, `>>`) into protected paths.
halt contains decision if {
	cfg.enabled
	input.hook_event_name == "PreToolUse"
	input.tool_name == "Bash"
	some cmd in input.shell.commands
	some r in cmd.redirects
	r.op in {">", ">>", "&>", "&>>", ">|"}
	some pat in cfg.paths
	paths.matches_prefix(r.target, pat, input.signals.home_dir)
	decision := {
		"rule_id": "CUSTOS-PATH-001",
		"severity": "HIGH",
		"reason": concat("", [cfg.message, " (redirect ", r.op, " ", r.target, ")"]),
	}
}

# Block destructive commands on an ancestor directory of a protected path (`rm -rf /etc` or parent).
halt contains decision if {
	cfg.enabled
	input.hook_event_name == "PreToolUse"
	input.tool_name == "Bash"
	some parent in input.shell.affected_parents
	some pat in cfg.paths
	paths.is_ancestor_of(parent, pat, input.signals.home_dir)
	decision := {
		"rule_id": "CUSTOS-PATH-001",
		"severity": "HIGH",
		"reason": concat("", [cfg.message, " (destructive operation on ancestor ", parent, ")"]),
	}
}
