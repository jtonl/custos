package custos.helpers.paths

import rego.v1

normalize(p) := lower(replace(p, "\\", "/"))

basename(p) := parts[count(parts) - 1] if {
	norm := trim_right(normalize(p), "/")
	parts := split(norm, "/")
	count(parts) > 0
}

expand_tilde(p, home) := concat("", [home, substring(p, 1, count(p) - 1)]) if {
	home != ""
	startswith(p, "~/")
} else := home if {
	home != ""
	p == "~"
} else := p

has_allowed_suffix(p, suffixes) if {
	norm := normalize(p)
	some s in suffixes
	endswith(norm, lower(s))
}

matches_credential_path(p, cfg) if {
	p != ""
	not has_allowed_suffix(p, cfg.allow_suffixes)
	base := basename(p)
	some pat in cfg.file_patterns
	glob.match(lower(pat), ["/"], base)
}

matches_credential_path(p, cfg) if {
	p != ""
	not has_allowed_suffix(p, cfg.allow_suffixes)
	norm := normalize(p)
	some pat in cfg.directory_patterns
	matches_dir_pattern(norm, lower(pat))
}

matches_dir_pattern(norm, pat) if {
	contains(pat, "*")
	glob.match(concat("", ["**", pat]), [], norm)
}

matches_dir_pattern(norm, pat) if {
	not contains(pat, "*")
	endswith(pat, "/")
	contains(norm, pat)
}

matches_dir_pattern(norm, pat) if {
	not contains(pat, "*")
	endswith(pat, "/")
	trimmed := trim_right(pat, "/")
	endswith(norm, trimmed)
}

matches_dir_pattern(norm, pat) if {
	not contains(pat, "*")
	not endswith(pat, "/")
	endswith(norm, pat)
}

matches_dir_pattern(norm, pat) if {
	not contains(pat, "*")
	not endswith(pat, "/")
	contains(norm, concat("", [pat, "/"]))
}

# Component-boundary matching for directory/prefix rules (protected paths & policy lockdown).
matches_prefix(p, pattern, home) if {
	p != ""
	norm_p := normalize(p)
	expanded := normalize(expand_tilde(pattern, home))
	trimmed := trim_right(expanded, "/")
	startswith(expanded, "/")
	norm_p == trimmed
}

matches_prefix(p, pattern, home) if {
	p != ""
	norm_p := normalize(p)
	expanded := normalize(expand_tilde(pattern, home))
	trimmed := trim_right(expanded, "/")
	startswith(expanded, "/")
	startswith(norm_p, concat("", [trimmed, "/"]))
}

matches_prefix(p, pattern, home) if {
	p != ""
	norm_p := normalize(p)
	expanded := normalize(expand_tilde(pattern, home))
	trimmed := trim_right(expanded, "/")
	not startswith(expanded, "/")
	norm_p == trimmed
}

matches_prefix(p, pattern, home) if {
	p != ""
	norm_p := normalize(p)
	expanded := normalize(expand_tilde(pattern, home))
	trimmed := trim_right(expanded, "/")
	not startswith(expanded, "/")
	startswith(norm_p, concat("", [trimmed, "/"]))
}

matches_prefix(p, pattern, home) if {
	p != ""
	norm_p := normalize(p)
	expanded := normalize(expand_tilde(pattern, home))
	trimmed := trim_right(expanded, "/")
	not startswith(expanded, "/")
	contains(norm_p, concat("", ["/", trimmed, "/"]))
}

matches_prefix(p, pattern, home) if {
	p != ""
	norm_p := normalize(p)
	expanded := normalize(expand_tilde(pattern, home))
	trimmed := trim_right(expanded, "/")
	not startswith(expanded, "/")
	endswith(norm_p, concat("", ["/", trimmed]))
}

# True when `parent` is an ancestor directory of a protected path (catches `rm -rf <parent>`).
# The filesystem root trims to "" and is an ancestor of every absolute path.
is_ancestor_of(parent, pattern, home) if {
	parent != ""
	norm_parent := trim_right(normalize(parent), "/")
	expanded := trim_right(normalize(expand_tilde(pattern, home)), "/")
	startswith(expanded, "/")
	startswith(expanded, concat("", [norm_parent, "/"]))
}
