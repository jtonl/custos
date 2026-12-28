package custos.policies.egress_guard

import rego.v1

cfg := input.config.egress_guard

matches_private(text, pat) if {
	text != ""
	pat != ""
	contains(lower(text), lower(pat))
}

file_write_content := input.tool_input.new_string if input.tool_name == "Edit"

file_write_content := input.tool_input.content if input.tool_name == "Write"

file_write_content := input.tool_input.new_source if input.tool_name == "NotebookEdit"

# Layer 1a: File writes into a non-own git repository containing a private pattern.
deny contains decision if {
	cfg.enabled
	input.hook_event_name == "PreToolUse"
	input.tool_name in {"Edit", "Write", "NotebookEdit"}
	input.egress.file_in_git_repo
	not input.egress.file_is_own_repo
	some pat in cfg.private_patterns
	matches_private(file_write_content, pat)
	decision := {
		"rule_id": "CUSTOS-EGRESS-001",
		"severity": "HIGH",
		"reason": concat("", [cfg.message, " (file write matching '", pat, "')"]),
	}
}

# Layer 1b: MultiEdit writes into a non-own git repository containing a private pattern.
deny contains decision if {
	cfg.enabled
	input.hook_event_name == "PreToolUse"
	input.tool_name == "MultiEdit"
	input.egress.file_in_git_repo
	not input.egress.file_is_own_repo
	some edit in input.tool_input.edits
	some pat in cfg.private_patterns
	matches_private(edit.new_string, pat)
	decision := {
		"rule_id": "CUSTOS-EGRESS-001",
		"severity": "HIGH",
		"reason": concat("", [cfg.message, " (multi-edit matching '", pat, "')"]),
	}
}

# Layer 2: git commit message or staged diff in a non-own repository.
deny contains decision if {
	cfg.enabled
	input.hook_event_name == "PreToolUse"
	input.tool_name == "Bash"
	input.egress.kind == "commit"
	not input.egress.target_is_own_repo
	some pat in cfg.private_patterns
	matches_private(input.egress.payload, pat)
	decision := {
		"rule_id": "CUSTOS-EGRESS-001",
		"severity": "HIGH",
		"reason": concat("", [cfg.message, " (commit message matching '", pat, "')"]),
	}
}

deny contains decision if {
	cfg.enabled
	input.hook_event_name == "PreToolUse"
	input.tool_name == "Bash"
	input.egress.kind == "commit"
	not input.egress.target_is_own_repo
	some pat in cfg.private_patterns
	matches_private(input.egress.staged_diff_payload, pat)
	decision := {
		"rule_id": "CUSTOS-EGRESS-001",
		"severity": "HIGH",
		"reason": concat("", [cfg.message, " (staged diff matching '", pat, "')"]),
	}
}

# Layer 3: gh PR/issue body or title targeting a non-own repository.
deny contains decision if {
	cfg.enabled
	input.hook_event_name == "PreToolUse"
	input.tool_name == "Bash"
	input.egress.kind == "gh_body"
	not input.egress.target_is_own_repo
	some pat in cfg.private_patterns
	matches_private(input.egress.payload, pat)
	decision := {
		"rule_id": "CUSTOS-EGRESS-001",
		"severity": "HIGH",
		"reason": concat("", [cfg.message, " (gh payload matching '", pat, "')"]),
	}
}
