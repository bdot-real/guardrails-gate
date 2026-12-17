"""Runs inside the scanner image (see pack-semgrep-rules.sh). Merges its Semgrep rules into one JSON file.

Semgrep takes about 50 seconds to parse the YAML rules on every run, and about 3 to load the same rules
as JSON. Any rule file that cannot be read fails the build, so no rule is dropped unnoticed.
"""
import json
import pathlib

from ruamel.yaml import YAML

root = pathlib.Path("/opt/semgrep-rules")
yaml = YAML(typ="safe")
rules = {}
for path in sorted([*root.rglob("*.yaml"), *root.rglob("*.yml")]):
    if any(part.startswith(".") for part in path.relative_to(root).parts):
        continue  # the rule repository's own tooling config
    doc = yaml.load(path)
    if not isinstance(doc, dict) or "rules" not in doc:
        raise SystemExit(f"not a rule file: {path}")
    prefix = ".".join(path.relative_to(root).parent.parts)
    for rule in doc["rules"]:
        rule_id = f"{prefix}.{rule['id']}"
        if rule_id in rules:
            rule_id = f"{prefix}.{path.stem}.{rule['id']}"
        if rule_id in rules:
            raise SystemExit(f"duplicate rule: {rule_id}")
        rules[rule_id] = {**rule, "id": rule_id}

pathlib.Path("/rules/rules.json").write_text(json.dumps({"rules": list(rules.values())}, default=str))
commit = pathlib.Path("/opt/semgrep-rules.commit").read_text().strip()
pathlib.Path("/rules/commit").write_text(commit + "\n")
print(f"packed {len(rules)} rules from {commit}")
