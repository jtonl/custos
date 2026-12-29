package custos.policies.holds

import data.custos.helpers.paths
import rego.v1

# input.holds.active contains only live holds from trusted sources; see internal/hold.

deny contains decision if {
	some hold in input.holds.active
	hold.action == "deny"
	applies(hold)
	decision := verdict(hold, "HIGH")
}

# An ask hold prompts once per session.
ask contains decision if {
	some hold in input.holds.active
	hold.action == "ask"
	not hold.asked
	applies(hold)
	decision := verdict(hold, "MEDIUM")
}

verdict(hold, severity) := {
	"rule_id": "CUSTOS-HOLD-001",
	"severity": severity,
	"reason": sprintf("Hold %s from %s: %s", [hold.id, hold.source, hold.reason]),
	"hold_id": hold.id,
}

# Every field the hold sets must match; an unset field matches everything.
applies(hold) if {
	input.hook_event_name == "PreToolUse"
	field_ok(hold, "tools", input.tool_name)
	field_ok(hold, "harness", input.harness)
	field_ok(hold, "sessions", input.session_id)
	command_ok(hold)
	path_ok(hold)
}

field_ok(hold, field, _) if not hold[field]

field_ok(hold, field, value) if value in hold[field]

command_ok(hold) if not hold.commands

command_ok(hold) if {
	some want in hold.commands
	some cmd in input.shell.commands
	cmd.base_name == want[0]
	subcommand := array.slice(want, 1, count(want))
	array.slice(words(cmd), 0, count(subcommand)) == subcommand
}

# The words after the command name, without flags. Git's are already parsed, so `git -C dir push`
# starts with "push".
words(cmd) := array.concat([cmd.git_op], object.get(cmd, "git_args", [])) if {
	cmd.is_git
	cmd.git_op
} else := [a | some a in cmd.non_prose_args; not startswith(a, "-")]

path_ok(hold) if not hold.paths

path_ok(hold) if {
	some want in hold.paths
	some p in target_paths
	paths.matches_prefix(p, want, input.signals.home_dir)
}

target_paths contains input.resolved_file_path if not target_is_remote

target_paths contains p if some p in input.edit_paths

target_paths contains p if some p in input.shell.all_paths

# preprocess also resolves a web URL as if it were a path; that is not a file target.
target_is_remote if {
	regex.match(`(?i)^[a-z][a-z0-9+.-]*://`, input.tool_input.url)
	not startswith(input.tool_input.url, "file://")
	not input.tool_input.file_path
	not input.tool_input.path
	not input.tool_input.pattern
}
