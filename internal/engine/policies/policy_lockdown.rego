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

# The hold directory is locked down wherever it is configured, for every tool that names a path.
# input.holds.dir is only set while holds are enabled.
hold_dir_refs contains input.resolved_file_path

hold_dir_refs contains p if some p in input.edit_paths

hold_dir_refs contains p if some p in input.shell.all_paths

halt contains decision if {
	input.hook_event_name == "PreToolUse"
	some p in hold_dir_refs
	paths.matches_prefix(p, input.holds.dir, input.signals.home_dir)
	decision := {
		"rule_id": "CUSTOS-LOCK-001",
		"severity": "HIGH",
		"reason": concat("", ["The hold directory is locked down against agent access (", p, ")"]),
	}
}

# Removing or moving away a parent directory would release every hold.
halt contains decision if {
	input.hook_event_name == "PreToolUse"
	some cmd in input.shell.commands
	some i, p in cmd.path_candidates
	removes_candidate(cmd, i)
	paths.is_ancestor_of(p, input.holds.dir, input.signals.home_dir)
	decision := {
		"rule_id": "CUSTOS-LOCK-001",
		"severity": "HIGH",
		"reason": concat("", ["The hold directory is locked down against agent access (", cmd.base_name, " on its parent ", p, ")"]),
	}
}

removes_candidate(cmd, _) if cmd.base_name == "rm"

# The last operand of mv is its destination.
removes_candidate(cmd, i) if {
	cmd.base_name == "mv"
	i < count(cmd.path_candidates) - 1
}

# Agents may not manage holds, whether or not holds are enabled.
halt contains decision if {
	input.hook_event_name == "PreToolUse"
	input.tool_name == "Bash"
	runs_custos_hold
	decision := {
		"rule_id": "CUSTOS-LOCK-001",
		"severity": "HIGH",
		"reason": "Agents may not place, release or list custos holds",
	}
}

runs_custos_hold if {
	some cmd in input.shell.commands
	cmd.base_name == "custos"
	cmd.args[0] == "hold"
}

# The same command handed to a launcher or to another shell.
launchers := {
	"bash", "sh", "zsh", "dash", "ksh", "eval", "xargs", "timeout", "time", "nice", "ionice",
	"stdbuf", "setsid", "watch", "parallel", "find", "go", "doas", "su", "script",
}

hold_command := `(^|[^\w.-])custos["']?\s+["']?hold($|[^\w-])`

runs_custos_hold if {
	some cmd in input.shell.commands
	cmd.base_name in launchers
	regex.match(hold_command, concat(" ", cmd.args))
}

runs_custos_hold if {
	not input.shell.parsed
	regex.match(hold_command, input.shell.raw)
}
