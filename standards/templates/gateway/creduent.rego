package creduent.authz

import rego.v1

default decision := "deny"

trust_rank := {
	"unverified": 0,
	"verified": 1,
	"trusted": 2,
}

reversibility_rank := {
	"read-only": 0,
	"reversible": 1,
	"external-reversible": 2,
	"irreversible": 3,
}

# Two-Issuer Effective Authority: C_platform intersect S_grant intersect S_cdt
effective_capabilities := caps if {
	platform := {c | some c in input.platform_capabilities}
	grant := {c | some c in input.grant_scopes}
	base := platform & grant
	caps := {c | some c in base; c in input.cdt_capabilities}
} else := (platform & grant) if {
	platform := {c | some c in input.platform_capabilities}
	grant := {c | some c in input.grant_scopes}
}

allow if {
	not input.agent_id in input.policy.denied_agents
	not input.policy.require_http_signature
	trust_rank[input.trust_level] >= trust_rank[input.policy.min_trust_level]
	some rule in input.policy.rules
	rule.effect == "allow"
	action_matches(rule.actions, input.action)
	every req in rule.required_capabilities {
		req in effective_capabilities
	}
}

allow if {
	not input.agent_id in input.policy.denied_agents
	input.policy.require_http_signature
	input.http_signature_valid == true
	trust_rank[input.trust_level] >= trust_rank[input.policy.min_trust_level]
	some rule in input.policy.rules
	rule.effect == "allow"
	action_matches(rule.actions, input.action)
	every req in rule.required_capabilities {
		req in effective_capabilities
	}
}

decision := "allow" if allow

action_matches(patterns, action) if {
	some p in patterns
	p == "*"
}

action_matches(patterns, action) if {
	some p in patterns
	endswith(p, "*")
	prefix := trim_suffix(p, "*")
	startswith(action, prefix)
}

action_matches(patterns, action) if {
	some p in patterns
	p == action
}
