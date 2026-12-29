package custos.policies.credential_guard

import data.custos.helpers.paths
import rego.v1

cfg := input.config.credential_guard

file_tools := {"Read", "Edit", "Write", "MultiEdit", "NotebookEdit", "Grep", "Glob", "WebFetch"}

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

# Rule 1c: Bash commands referencing a credential path. preprocess marks a command as a trusted
# helper only when it resolves to a configured helper binary, such as `custos fingerprint`.
credential_violations contains decision if {
	input.hook_event_name == "PreToolUse"
	input.tool_name == "Bash"
	some cmd in input.shell.commands
	not cmd.trusted_helper
	some p in cmd.path_candidates
	paths.matches_credential_path(p, cfg)
	decision := {
		"rule_id": "CUSTOS-CRED-001",
		"severity": "HIGH",
		"reason": concat("", [cfg.message, " (command '", cmd.base_name, "' references ", p, ")"]),
	}
}

# Rule 1d: paths a call reaches without naming them as a plain argument: globs, literal
# variables, attached forms, nested shells, inline code, and the arguments of unknown tools.
credential_violations contains decision if {
	input.hook_event_name == "PreToolUse"
	some c in input.credential.paths
	paths.matches_credential_path(c.path, cfg)
	decision := {
		"rule_id": "CUSTOS-CRED-001",
		"severity": "HIGH",
		"reason": concat("", [cfg.message, " (", reached_by(c), " reaches ", c.path, ")"]),
	}
}

reached_by(c) := sprintf("command '%s', by %s,", [c.command, c.via]) if {
	c.command != ""
} else := sprintf("tool '%s', by %s,", [input.tool_name, c.via])

# Rule 1e: commands that read a whole directory holding a credential file.
credential_violations contains decision if {
	input.hook_event_name == "PreToolUse"
	some hit in input.credential.recursive_hits
	decision := {
		"rule_id": "CUSTOS-CRED-001",
		"severity": "HIGH",
		"reason": sprintf(
			"%s (command '%s' reads all of %s, which holds %s; name the files or subdirectories you need, or exclude that file)",
			[cfg.message, hit.command, hit.dir, hit.file],
		),
	}
}

# Rule 3: commands that print secrets held outside files.
deny contains decision if {
	cfg.enabled
	input.hook_event_name == "PreToolUse"
	some s in input.credential.secret_sources
	decision := {
		"rule_id": "CUSTOS-CRED-003",
		"severity": "HIGH",
		"reason": concat("", [cfg.secret_source_message, " (", secret_source_detail(s), ")"]),
	}
}

secret_source_detail(s) := sprintf("'%s' prints stored secrets", [s.detail]) if s.kind == "command"

secret_source_detail(s) := sprintf("'%s' prints the whole environment", [s.detail]) if s.kind == "env_dump"

secret_source_detail(s) := sprintf("'%s' prints the variable %s", [s.command, s.detail]) if s.kind == "env_print"

# Rule 4: secret formats in what the call writes, runs or commits.
deny contains decision if {
	cfg.enabled
	input.hook_event_name == "PreToolUse"
	some hit in input.credential.content
	decision := {
		"rule_id": "CUSTOS-CRED-004",
		"severity": "HIGH",
		"reason": sprintf("%s (%s in the %s)", [cfg.content_message, hit.detector, hit.where]),
	}
}

# Rule 5: what the analysis could not follow. Advisory: recorded in the audit log, never blocks.
warn contains decision if {
	cfg.enabled
	input.hook_event_name == "PreToolUse"
	some u in input.credential.unresolved
	decision := {
		"rule_id": "CUSTOS-CRED-005",
		"severity": "LOW",
		"reason": sprintf("command '%s' was not analysed for credential access: %s", [u.command, u.reason]),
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
