# Policy rules, first draft

These are starting points. A business owner and a security owner should agree on them before real use.

## Order of precedence

`blocked` > `human review` > `engineering` > `team` > `personal`

The strictest matching rule wins. The result lists every match, not only the winner.

| ID | When | Outcome |
|---|---|---|
| R1 | A scanner reports an exposed secret | Blocked |
| R2 | A dependency has a known critical vulnerability | Blocked |
| R3 | Evidence is incomplete, or the AI reviewer reports low confidence or none | Human review |
| R4 | The declaration conflicts with the code | Human review |
| R5 | Client or deal data is declared or detected | Engineering |
| R6 | The tool writes to a core system, or its output goes to a client | Engineering |
| R7 | More than one user, or internal data | Team |
| R9 | The code has a serious security finding | Human review |
| R8 | One user, no sensitive data, nothing above matched | Personal |

If no rule matches, the outcome is human review.

The rules run from `policy/gate.rego`. These details were settled while writing it and need the owners' agreement:

- A missing or invalid declaration counts as incomplete evidence (R3).
- A vulnerability with no severity score goes to human review (R3). A known-malicious package counts as critical (R2).
- Dependencies not pinned to exact versions cannot be checked, so that evidence is incomplete (R3).
- Vulnerability data more than 7 days old, or of unknown age, does not count (R3).
- R9 counts critical, high and unrated findings. Semgrep also rates style advice as an error, so only its security rules can count as serious.
- A file that may hold data, such as a CSV, is never shown to the AI reviewer, so it makes the evidence incomplete (R3).
- R3 also applies when a secret is found, because nothing is then sent to the AI reviewer.
- Only a scanner can trigger R1 or R2. If the AI reviewer alone reports a secret or vulnerability, it goes to human review (R3).

## Tests

The gate does not run submitted code, so it cannot confirm that tests pass. Version one records whether tests exist and shows that to the team reviewer. Accepting a signed CI result is a later option.

## Examples

| Tool | Matches | Outcome |
|---|---|---|
| Notes formatter, one user, no sensitive data | R8 | Personal |
| Fee tracker, eight users, internal data | R7 | Team |
| Deal summarizer with a hardcoded key | R1, R3, R5, R7, R9 | Blocked |
| Same summarizer, key removed | R5, R7 | Engineering |

## Changing a rule

Change it by pull request, run the known-answer set ([ADR 0010](adr/0010-known-answer-set-gates-changes.md)), and bump the policy version. Past decisions keep the version they were made under.
