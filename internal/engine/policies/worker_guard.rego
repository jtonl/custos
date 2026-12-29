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

write_tools := {"Write", "Edit", "MultiEdit", "NotebookEdit"}

git_write_ops := {
	"add", "am", "apply", "checkout", "cherry-pick", "clean", "clone", "commit", "init", "merge", "mv",
	"pull", "push", "rebase", "reset", "restore", "revert", "rm", "stash", "switch", "worktree",
}

# CUSTOS-WORK-001: without a valid root there is no scope to check a write against.
deny contains violation("CUSTOS-WORK-001", reason) if {
	active
	input.worker.root_error
	write_capable
	reason := sprintf("Worker mode: writes are denied because the worktree root is invalid (%s)", [input.worker.root_error])
}

write_capable if input.tool_name in write_tools

write_capable if {
	some cmd in input.worker.shell.commands
	cmd.mutates
}

write_capable if {
	some cmd in input.worker.shell.commands
	cmd.git_op in git_write_ops
}

deny contains violation("CUSTOS-WORK-001", reason) if {
	active
	some w in input.worker.writes
	w.unresolved
	reason := sprintf("Worker mode: %s does not name a literal target path, so it is denied", [w.command])
}

deny contains violation("CUSTOS-WORK-001", reason) if {
	active
	input.worker.root != ""
	some w in input.worker.writes
	not w.unresolved
	not w.inside
	reason := sprintf("Worker mode: %s writes outside the assigned worktree (%s)", [w.command, w.path])
}

deny contains violation("CUSTOS-WORK-001", reason) if {
	active
	some w in input.worker.writes
	some rel in w.rels
	some pattern in cfg.protected_worktree_paths
	touches_protected(w, rel, pattern)
	reason := sprintf("Worker mode: %s modifies a protected harness settings or hook path (%s matches %s)", [w.command, w.path, pattern])
}

touches_protected(_, rel, pattern) if glob.match(lower(pattern), ["/"], lower(rel))

# Replacing or removing a directory that holds protected files.
touches_protected(w, rel, pattern) if {
	w.tree
	startswith(lower(pattern), concat("", [lower(rel), "/"]))
}

# CUSTOS-WORK-004: a nested harness would start its own hooks with whatever environment it is given.
deny contains violation("CUSTOS-WORK-004", reason) if {
	active
	some cmd in input.worker.shell.commands
	cmd.base_name in cfg.blocked_harnesses
	reason := sprintf("Worker mode: starting another agent harness is denied (%s)", [cmd.base_name])
}

deny contains violation("CUSTOS-WORK-004", reason) if {
	active
	some cmd in input.worker.shell.commands
	some name in changed_variables(cmd)
	startswith(name, "CUSTOS_WORKER_")
	reason := sprintf("Worker mode: changing or removing %s is denied", [name])
}

deny contains violation("CUSTOS-WORK-004", reason) if {
	active
	some cmd in input.worker.shell.commands
	cmd.clears_env
	reason := "Worker mode: clearing the environment removes CUSTOS_WORKER_* and is denied"
}

deny contains violation("CUSTOS-WORK-004", reason) if {
	active
	some cmd in input.worker.shell.commands
	cmd.dynamic
	reason := sprintf("Worker mode: the command that would run cannot be determined (%s); write it literally", [cmd.dynamic])
}

changed_variables(cmd) := {a.name | some a in cmd.assigns} | {n | some n in cmd.unsets}
