# Architecture

## Flow

```mermaid
flowchart TD
  P[Submission portal] --> I[Intake: snapshot and hash]
  I --> Q[(Postgres job table)]
  Q --> S[Scanners: code-audit-kit image, no network]
  Q --> A[AI reviewer: no tools]
  S --> E[Evidence record]
  A --> E
  E --> O[Policy engine: OPA]
  O -->|blocked| F[Fix list to submitter]
  O -->|personal| R1[Approved]
  O -->|team| R2[Reviewer signs]
  O -->|engineering| R3[Engineering brief]
  O -->|unsure or incomplete| H[Human review]
  P & I & E & O & R2 & H --> L[(Audit log)]
```

## Components

| Component | Demo | Production direction | ADR |
|---|---|---|---|
| Portal and API | React, Node, TypeScript | Add company sign-in | [0002](adr/0002-typescript-app-on-postgres.md) |
| Jobs | Postgres table | Managed queue if volume needs it | [0002](adr/0002-typescript-app-on-postgres.md) |
| Scanners | code-audit-kit static image | Same, or the security suite already in place | [0004](adr/0004-reuse-code-audit-kit-scanners.md) |
| AI reviewer | Claude API, structured output | Approved model provider | [0005](adr/0005-ai-reviewer-can-only-raise-risk.md) |
| Policy engine | Open Policy Agent | Same, rules reviewed in Git | [0003](adr/0003-rules-decide-ai-explains.md) |
| Audit log | Append-only, hash-chained table | Add write-once storage | [0007](adr/0007-append-only-hash-chained-audit-log.md) |
| Handoff | Generated brief | Jira or ServiceNow ticket | [0009](adr/0009-buy-first-build-only-the-gate.md) |

## Steps

1. **Submit.** The person uploads a zip or links a repo, then declares purpose, audience, data class and systems touched.
2. **Snapshot.** Intake checks size and paths, stores the files and records a SHA-256 content hash.
3. **Gather evidence.** Scanners and the AI reviewer run separately. Neither can approve anything.
4. **Decide.** OPA receives the declaration and evidence, and returns an outcome plus every rule that matched.
5. **Act.** The outcome goes to the submitter, a reviewer or engineering.
6. **Record.** Each step appends to the audit log.

## Integration note: zip uploads

The kit runs `gitleaks git` and `trufflehog git`, which expect a Git repository. A zip has none, so the files are committed to a fresh repository before scanning. A secrets scan that silently finds nothing would be the worst failure here, so:

- Each scan repository also holds a planted fake secret. If the report does not include it, the evidence is incomplete.
- Ignore files, scanner configs and `gitleaks:allow` comments inside a submission are not obeyed.
- Gitleaks' default rules skip folders such as `node_modules` and files such as images and lockfiles without saying so. `config/gitleaks.toml` is a copy with that list removed.
- A zip that contains a `.git` folder is refused. Its contents could run hooks, and Git skips nested repositories.

`test/secret-scan.test.ts` covers this with the Gitleaks version the kit pins. `test/scanners.container.ts` repeats it in the kit container.

## Integration note: scanners that skip without saying so

Found by running the real tools. Each one reported a clean result for something it had not checked.

| Scanner | Skips | What the gate does |
|---|---|---|
| Semgrep | `tests`, `node_modules` (which intake now refuses), files over 1 MB, anything in `.semgrepignore` | Runs with an empty ignore file and no size limit |
| OSV-Scanner | npm lockfile entries with no registry URL | Asks for every package, and marks the evidence incomplete if any was not looked up |
| OSV-Scanner | Everything, if its database does not load | Checks its log, and marks the evidence incomplete |

## Integration note: Semgrep speed

Semgrep took about 50 seconds per submission, nearly all of it parsing YAML rules. `npm run pack:semgrep-rules` merges the image's rules into one JSON file, which loads in about 3 seconds. Both forms gave the same 333 findings on a 202-file codebase. The gate runs all 2,153 rules, so languages the kit's own list leaves out, such as C# and shell, are covered.

## Worker

- Each submission queues three scans. The last one to finish queues the decision.
- Before each scan the worker re-hashes the stored files. If they are not what was submitted, they are not scanned.
- A failure that may pass, such as Docker being down, gets three attempts with a growing wait. One that cannot change, such as an unpinned dependency, gets one.
- If a worker dies on every attempt, the job is closed as incomplete evidence, so every submission still reaches a decision.
- The decision stores its full policy input, so it can be replayed.

## Data model

| Table | Key fields |
|---|---|
| `submission` | id, submitter, purpose, users, declared_data_class, systems, writes_core_system, client_facing_output |
| `version` | id, submission_id, content_hash, created_at |
| `job` | id, version_id, kind, state, attempts, locked_until |
| `evidence` | version_id, tool, status, reason, data_updated_at |
| `finding` | id, version_id, source, tool, severity, confidence, file, line, summary |
| `decision` | id, version_id, outcome, matched_rules, reasons, input, policy_version, model_version, prompt_version |
| `signoff` | id, decision_id, reviewer, verdict, reason |
| `audit_event` | seq, at, actor, action, subject, payload_hash, prev_hash, hash |

## Failure behaviour

Any scanner failure, timeout, model error or malformed output marks evidence as incomplete. Incomplete evidence always goes to human review. See [ADR 0006](adr/0006-fail-to-human-review.md).
