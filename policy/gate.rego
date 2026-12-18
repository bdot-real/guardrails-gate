# Policy rules R1-R9. The written version is docs/policy-rules.md; keep the two in step.
package gate

version := "0.3.0"

# Vulnerability data older than this many days no longer counts.
max_data_age_days := 7

required_sources := {"gitleaks", "osv-scanner", "semgrep", "ai-reviewer"}

# Strictest first. The first outcome with a match wins.
precedence := ["blocked", "human_review", "engineering", "team", "personal"]

class_rank := {"none": 0, "internal": 1, "client": 2}

severities := {"critical", "high", "medium", "low", "info"}

scanners := {"gitleaks", "osv-scanner", "semgrep"}

decision := {
	"outcome": outcome,
	"matched_rules": matched_rules,
	"reasons": sort([r | some r in matches]),
	"policy_version": version,
}

matched_rules := sort({m.rule | some m in matches})

default outcome := "human_review"

outcome := [o | some o in precedence; some m in matches; m.outcome == o][0]

# Every rule but R8 collects in `restrictive`, so R8 can require that none of them matched.
matches contains m if some m in restrictive

# R1: only a scanner can report a secret. An AI report of one goes to R3.
restrictive contains {"rule": "R1", "outcome": "blocked", "reason": "exposed secret"} if {
	some f in input.findings
	f.kind == "secret"
	f.source in scanners
}

restrictive contains {"rule": "R2", "outcome": "blocked", "reason": "dependency with a known critical vulnerability"} if {
	some f in input.findings
	f.kind == "vulnerability"
	f.source in scanners
	f.severity == "critical"
}

# R3: evidence is incomplete, invalid or low confidence.
restrictive contains {"rule": "R3", "outcome": "human_review", "reason": sprintf("no complete evidence from %s", [s])} if {
	some s in required_sources
	not source_complete(s)
}

restrictive contains {"rule": "R3", "outcome": "human_review", "reason": sprintf("vulnerability data is more than %d days old, or its age is unknown", [max_data_age_days])} if {
	source_complete("osv-scanner")
	not fresh_data
}

restrictive contains {"rule": "R3", "outcome": "human_review", "reason": "declaration is missing or invalid"} if {
	not valid_declaration
}

restrictive contains {"rule": "R3", "outcome": "human_review", "reason": "findings are missing or invalid"} if {
	not valid_findings
}

restrictive contains {"rule": "R3", "outcome": "human_review", "reason": "observations are missing or invalid"} if {
	not valid_observed
}

restrictive contains {"rule": "R3", "outcome": "human_review", "reason": "vulnerability with unknown severity"} if {
	some f in input.findings
	f.kind == "vulnerability"
	f.severity == "unknown"
}

restrictive contains {"rule": "R3", "outcome": "human_review", "reason": "AI reviewer reported low confidence, or none"} if {
	source_complete("ai-reviewer")
	not confident
}

restrictive contains {"rule": "R3", "outcome": "human_review", "reason": "AI reviewer reported a secret or vulnerability the scanners did not"} if {
	some f in input.findings
	not f.source in scanners
	f.kind in {"secret", "vulnerability"}
}

# R4: the code does something the declaration does not mention.
restrictive contains {"rule": "R4", "outcome": "human_review", "reason": sprintf("code appears to use %s data, declared %s", [c, input.declaration.data_class])} if {
	some c in input.observed.data_classes
	class_rank[c] > class_rank[input.declaration.data_class]
}

restrictive contains {"rule": "R4", "outcome": "human_review", "reason": sprintf("code appears to use undeclared system %s", [s])} if {
	some s in input.observed.systems
	not s in {d | some d in input.declaration.systems}
}

restrictive contains {"rule": "R4", "outcome": "human_review", "reason": "code appears to write to a core system, not declared"} if {
	input.observed.writes_core_system == true
	input.declaration.writes_core_system == false
}

restrictive contains {"rule": "R4", "outcome": "human_review", "reason": "output appears to go to a client, not declared"} if {
	input.observed.client_facing_output == true
	input.declaration.client_facing_output == false
}

restrictive contains {"rule": "R5", "outcome": "engineering", "reason": "client or deal data"} if {
	"client" in all_classes
}

restrictive contains {"rule": "R6", "outcome": "engineering", "reason": "writes to a core system"} if {
	some x in [input.declaration, input.observed]
	x.writes_core_system == true
}

restrictive contains {"rule": "R6", "outcome": "engineering", "reason": "output goes to a client"} if {
	some x in [input.declaration, input.observed]
	x.client_facing_output == true
}

restrictive contains {"rule": "R7", "outcome": "team", "reason": "more than one user"} if {
	input.declaration.users > 1
}

restrictive contains {"rule": "R7", "outcome": "team", "reason": "internal data"} if {
	"internal" in all_classes
}

# R9: a serious security problem in the code itself. "unknown" counts, because it cannot be ruled out.
restrictive contains {"rule": "R9", "outcome": "human_review", "reason": "serious security finding in the code"} if {
	some f in input.findings
	f.kind == "code"
	f.severity in {"critical", "high", "unknown"}
}

# R8 requires positive proof of every condition, so missing input cannot satisfy it.
matches contains {"rule": "R8", "outcome": "personal", "reason": "one user, no sensitive data, nothing else matched"} if {
	valid_declaration
	valid_findings
	valid_observed
	every s in required_sources { source_complete(s) }
	input.declaration.users == 1
	all_classes == {"none"}
	count(restrictive) == 0
}

all_classes := {c | some c in input.observed.data_classes} | {input.declaration.data_class}

fresh_data if {
	age := input.evidence["osv-scanner"].data_age_days
	is_number(age)
	age >= 0
	age <= max_data_age_days
}

confident if input.evidence["ai-reviewer"].confidence in {"medium", "high"}

source_complete(s) if input.evidence[s].status == "complete"

valid_declaration if {
	d := input.declaration
	is_number(d.users)
	d.users >= 1
	class_rank[d.data_class] >= 0
	is_boolean(d.writes_core_system)
	is_boolean(d.client_facing_output)
	is_array(d.systems)
}

valid_observed if {
	o := input.observed
	is_array(o.data_classes)
	every c in o.data_classes { class_rank[c] >= 0 }
	is_array(o.systems)
	is_boolean(o.writes_core_system)
	is_boolean(o.client_facing_output)
}

valid_findings if {
	is_array(input.findings)
	every f in input.findings {
		f.source in required_sources
		f.kind in {"secret", "vulnerability", "code"}
		f.severity in (severities | {"unknown"})
	}
}
