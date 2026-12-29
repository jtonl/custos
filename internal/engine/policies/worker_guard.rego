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

# CUSTOS-WORK-003: pushes go to the assigned remote and branch only.
push_denied(detail) := violation("CUSTOS-WORK-003", concat("", ["Worker mode: git push is denied: ", detail]))

deny contains push_denied("CUSTOS_WORKER_BRANCH is not set") if {
	active
	count(input.worker.pushes) > 0
	input.worker.branch == ""
}

deny contains push_denied(sprintf("%s updates more than the assigned branch", [push.broad])) if {
	active
	some push in input.worker.pushes
	push.broad
}

deny contains push_denied(sprintf("the remote must be a configured name, not a URL or path (%s)", [push.remote])) if {
	active
	some push in input.worker.pushes
	push.remote_is_url
}

deny contains push_denied(sprintf("remote '%s' does not push to CUSTOS_WORKER_REMOTE_URL", [push.remote])) if {
	active
	input.worker.remote_url != ""
	some push in input.worker.pushes
	not push.remote_is_url
	not pushes_only_to(push, input.worker.remote_url)
}

deny contains push_denied(sprintf("remote '%s' is not origin and CUSTOS_WORKER_REMOTE_URL is not set", [push.remote])) if {
	active
	input.worker.remote_url == ""
	some push in input.worker.pushes
	not push.remote_is_url
	push.remote != "origin"
}

pushes_only_to(push, url) if {
	count(push.remote_urls) > 0
	every u in push.remote_urls { u == url }
}

deny contains push_denied(sprintf("the destination cannot be determined: %s", [push.unresolved])) if {
	active
	some push in input.worker.pushes
	push.unresolved
}

deny contains push_denied(sprintf("'%s' is a protected branch", [target])) if {
	active
	some push in input.worker.pushes
	some target in push.targets
	target in cfg.protected_branches
}

deny contains push_denied(sprintf("'%s' is not the assigned branch '%s'", [target, input.worker.branch])) if {
	active
	input.worker.branch != ""
	some push in input.worker.pushes
	some target in push.targets
	target != input.worker.branch
}

# The lookups above describe the repository before this command line runs.
deny contains push_denied(sprintf("git %s on the same command line can change its destination", [cmd.git_op])) if {
	active
	some push in input.worker.pushes
	push.uses_head
	some cmd in input.worker.shell.commands
	cmd.git_op in {"checkout", "switch", "config"}
}

deny contains push_denied(sprintf("git config %s on the same command line can change its destination", [arg])) if {
	active
	some push in input.worker.pushes
	push.uses_config
	some cmd in input.worker.shell.commands
	cmd.git_op == "config"
	some arg in cmd.git_args
	some section in {"push.", "branch."}
	startswith(lower(arg), section)
}

deny contains push_denied(sprintf("%s on the same command line can change its destination", [name])) if {
	active
	count(input.worker.pushes) > 0
	some cmd in input.worker.shell.commands
	some name in changed_variables(cmd)
	some prefix in {"GIT_CONFIG", "GIT_DIR"}
	startswith(name, prefix)
}

deny contains violation("CUSTOS-WORK-003", reason) if {
	active
	some cmd in input.worker.shell.commands
	some key in cmd.git_config_keys
	some section in {"remote.", "url.", "push.", "branch.", "alias."}
	startswith(key, section)
	reason := sprintf("Worker mode: git -c %s can redirect a push and is denied", [key])
}

deny contains violation("CUSTOS-WORK-003", reason) if {
	active
	some cmd in input.worker.shell.commands
	cmd.git_op == "remote"
	some verb in {"add", "set-url", "rename"}
	cmd.git_args[0] == verb
	reason := sprintf("Worker mode: git remote %s is denied because it can redirect a push", [verb])
}

deny contains violation("CUSTOS-WORK-003", reason) if {
	active
	some cmd in input.worker.shell.commands
	cmd.git_op == "config"
	not reads_config(cmd)
	some arg in cmd.git_args
	some section in {"remote.", "url."}
	startswith(lower(arg), section)
	reason := sprintf("Worker mode: git config %s is denied because it can redirect a push", [arg])
}

reads_config(cmd) if {
	some flag in cmd.git_flags
	flag in {"--get", "--get-all", "--get-regexp", "--get-urlmatch", "--list", "-l"}
}

reads_config(cmd) if cmd.git_args[0] in {"get", "list"}

# GitHub mutations that belong to the reviewer or the owner.
gh_denied(what) := violation("CUSTOS-WORK-003", sprintf("Worker mode: %s is denied", [what]))

runs_subcommand(tool, subcommand) if {
	wanted := split(subcommand, " ")
	some words in tool.subcommands
	array.slice(words, 0, count(wanted)) == wanted
}

deny contains gh_denied(concat(" ", ["gh", subcommand])) if {
	active
	some tool in input.worker.tools
	tool.name == "gh"
	some subcommand in {"pr merge", "repo delete"}
	runs_subcommand(tool, subcommand)
}

deny contains gh_denied("gh pr review --approve") if {
	active
	some tool in input.worker.tools
	tool.name == "gh"
	runs_subcommand(tool, "pr review")
	tool.approves
}

deny contains gh_denied(sprintf("gh api with method %s", [method])) if {
	active
	some tool in input.worker.tools
	runs_subcommand(tool, "api")
	some method in tool.api.methods
	not method in {"GET", "HEAD"}
}

deny contains gh_denied("gh api with -f, -F or --input (sent as POST)") if {
	active
	some tool in input.worker.tools
	runs_subcommand(tool, "api")
	tool.api.sends_input
}

deny contains gh_denied("gh api graphql (always POST)") if {
	active
	some tool in input.worker.tools
	runs_subcommand(tool, "api")
	tool.api.endpoint == "graphql"
}

# CUSTOS-WORK-002: live infrastructure, deploys and releases.
deny contains violation("CUSTOS-WORK-002", reason) if {
	active
	some tool in input.worker.tools
	some subcommand in cfg.blocked_deploy_subcommands[tool.name]
	matches_subcommand(tool, subcommand)
	not has_allowed_subcommand(tool)
	reason := sprintf("Worker mode: %s is denied by blocked_deploy_subcommands (%s)", [tool.name, subcommand])
}

matches_subcommand(_, "*")

matches_subcommand(tool, subcommand) if {
	subcommand != "*"
	runs_subcommand(tool, subcommand)
}

has_allowed_subcommand(tool) if {
	not tool.ambiguous
	not tool.via_xargs
	some subcommand in cfg.allowed_deploy_subcommands[tool.name]
	matches_subcommand(tool, subcommand)
}

# The subcommand is unknown, so it cannot be compared with the blocked list.
deny contains violation("CUSTOS-WORK-002", reason) if {
	active
	some tool in input.worker.tools
	count(cfg.blocked_deploy_subcommands[tool.name]) > 0
	unknown_subcommand(tool)
	reason := sprintf("Worker mode: %s is denied because its subcommand cannot be determined", [tool.name])
}

unknown_subcommand(tool) if tool.ambiguous

unknown_subcommand(tool) if {
	tool.via_xargs
	count(tool.subcommands) == 0
}

unknown_subcommand(tool) if {
	some words in tool.subcommands
	regex.match("[$`]", words[0])
}
