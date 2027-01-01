package custos.policies.git_guard

import data.custos.helpers.paths
import rego.v1

cfg := input.config.git_guard

cred_cfg := input.config.credential_guard

is_protected_branch(b) if {
	some pb in cfg.protected_branches
	b == pb
}

is_transcript_path(p) if {
	base := paths.basename(p)
	some pat in cfg.transcript_patterns
	glob.match(lower(pat), ["/"], base)
}

has_no_verify_flag(cmd) if {
	some f in cmd.git_flags
	f == "--no-verify"
}

has_no_verify_flag(cmd) if {
	cmd.git_op == "commit"
	some f in cmd.git_flags
	startswith(f, "-")
	not startswith(f, "--")
	contains(substring(f, 1, count(f) - 1), "n")
}

# The branch a command acts on, or why it is unknown. git_repo is set when a command acts on another
# repository than the one the signals describe.
branch_of(cmd) := input.signals.current_branch if not cmd.git_repo

branch_of(cmd) := cmd.git_repo.branch if cmd.git_repo

branch_error(cmd) := input.signals.branch_error if not cmd.git_repo

branch_error(cmd) := cmd.git_repo.branch_error if cmd.git_repo

# Rule 1: Block direct commit, merge, or push while on a protected branch.
halt contains decision if {
	cfg.enabled
	input.hook_event_name == "PreToolUse"
	input.tool_name == "Bash"
	some cmd in input.shell.commands
	cmd.is_git
	cmd.git_op in {"commit", "merge", "push"}
	branch := branch_of(cmd)
	is_protected_branch(branch)
	decision := {
		"rule_id": "CUSTOS-GIT-001",
		"severity": "HIGH",
		"reason": concat("", [cfg.protected_branch_message, " (current branch: ", branch, ")"]),
	}
}

# Rule 1a: Block the same operations when the branch cannot be determined.
deny contains decision if {
	cfg.enabled
	count(cfg.protected_branches) > 0
	input.hook_event_name == "PreToolUse"
	input.tool_name == "Bash"
	some cmd in input.shell.commands
	cmd.is_git
	cmd.git_op in {"commit", "merge", "push"}
	err := branch_error(cmd)
	decision := {
		"rule_id": "CUSTOS-GIT-001",
		"severity": "HIGH",
		"reason": concat("", ["Cannot tell whether git ", cmd.git_op, " acts on a protected branch (", err, ")"]),
	}
}

# Rule 1b: Block explicit refspec pushes to a protected branch even from another branch.
halt contains decision if {
	cfg.enabled
	input.hook_event_name == "PreToolUse"
	input.tool_name == "Bash"
	some cmd in input.shell.commands
	cmd.is_git
	cmd.git_op == "push"
	some arg in cmd.git_args
	target := refspec_target(arg)
	is_protected_branch(target)
	decision := {
		"rule_id": "CUSTOS-GIT-001",
		"severity": "HIGH",
		"reason": concat("", [cfg.protected_branch_message, " (push target: ", target, ")"]),
	}
}

refspec_target(arg) := trim_prefix(parts[1], "refs/heads/") if {
	contains(arg, ":")
	parts := split(arg, ":")
	count(parts) == 2
} else := trim_prefix(arg, "refs/heads/")

# Rule 2: Block --no-verify (and -n on commit) using parsed git argv, never matching commit message prose.
deny contains decision if {
	cfg.enabled
	cfg.block_no_verify
	input.hook_event_name == "PreToolUse"
	input.tool_name == "Bash"
	some cmd in input.shell.commands
	cmd.is_git
	cmd.git_op in {"commit", "push", "merge"}
	has_no_verify_flag(cmd)
	decision := {
		"rule_id": "CUSTOS-GIT-002",
		"severity": "HIGH",
		"reason": cfg.no_verify_message,
	}
}

# Rule 3: Block staging or committing credential files or raw session transcripts.
deny contains decision if {
	cfg.enabled
	cfg.block_transcript_commits
	input.hook_event_name == "PreToolUse"
	input.tool_name == "Bash"
	some cmd in input.shell.commands
	cmd.is_git
	cmd.git_op in {"add", "commit"}
	some arg in cmd.git_args
	is_transcript_path(arg)
	decision := {
		"rule_id": "CUSTOS-GIT-003",
		"severity": "HIGH",
		"reason": concat("", [cfg.transcript_commit_message, " (", arg, ")"]),
	}
}

deny contains decision if {
	cfg.enabled
	cfg.block_transcript_commits
	input.hook_event_name == "PreToolUse"
	input.tool_name == "Bash"
	some cmd in input.shell.commands
	cmd.is_git
	cmd.git_op in {"add", "commit"}
	some arg in cmd.git_args
	paths.matches_credential_path(arg, cred_cfg)
	decision := {
		"rule_id": "CUSTOS-GIT-003",
		"severity": "HIGH",
		"reason": concat("", [cfg.transcript_commit_message, " (", arg, ")"]),
	}
}

# Rule 4: Block attribution lines in commit messages and pull request texts. Preprocessing finds them
# and passes on only where a line is and its kind.
deny contains decision if {
	cfg.enabled
	cfg.block_attribution
	input.hook_event_name == "PreToolUse"
	input.tool_name == "Bash"
	some hit in input.attribution
	decision := {
		"rule_id": "CUSTOS-GIT-004",
		"severity": "HIGH",
		"reason": sprintf("%s (%s, %s: %s line); remove the line and run the command again", [cfg.attribution_message, hit.command, hit.where, hit.kind]),
	}
}
