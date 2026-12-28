package custos.system

import rego.v1

# Aggregate decisions across every loaded policy under data.custos.policies.*.
evaluate := {
	"halts": halts,
	"denials": denials,
	"blocks": blocks,
	"asks": asks,
	"warnings": warnings,
}

halts contains d if {
	some pkg in data.custos.policies
	some d in pkg.halt
}

denials contains d if {
	some pkg in data.custos.policies
	some d in pkg.deny
}

blocks contains d if {
	some pkg in data.custos.policies
	some d in pkg.block
}

asks contains d if {
	some pkg in data.custos.policies
	some d in pkg.ask
}

warnings contains d if {
	some pkg in data.custos.policies
	some d in pkg.warn
}
