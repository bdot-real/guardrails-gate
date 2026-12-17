# guardrails-gate

A review gate for tools that non-engineers build with AI coding and low-code platforms. Submit a tool, and the gate gathers evidence, applies written rules, and says whether it can be used personally, shared with a team, or needs engineering.

**Status:** the core is built and tested. There is no portal or AI reviewer yet. All ADRs are Proposed.

| Part | State |
|---|---|
| Policy rules and known-answer set | Working |
| Zip intake and content hash | Working |
| Gitleaks, Semgrep and OSV-Scanner | Working in the kit container |
| Worker | Working, from a submitted zip to a recorded decision |
| Audit log and job queue | Working on real Postgres |
| AI reviewer, portal, sign-off and audit screens | Not started |

Until the AI reviewer exists its evidence is always missing, so the rules send every submission that is not blocked to human review.

## Develop

Needs Node 22.18 or later and Git. Tests start their own temporary Postgres.

```bash
npm install
npm run setup:tools   # pinned, checksum-verified OPA and Gitleaks, into .tools/
npm test
npm run typecheck
```

The container tests take about a minute. They need Docker, the kit image (`python3 -m kit toolbox build --image static` in `code-audit-kit`) and vulnerability data:

```bash
npm run update:vuln-db       # about 300 MB, into data/. Results stop counting when it is 7 days old
npm run pack:semgrep-rules   # again whenever the image is rebuilt
npm run test:container       # includes the four demo submissions
```

To run it against your own Postgres, migrate as the database owner, then run the worker as a login role that is a member of `gate_app`:

```bash
DATABASE_URL=... npm run db:migrate
DATABASE_URL=... npm run worker
DATABASE_URL=... npm run submit -- tool.zip --submitter ana@example.com --purpose "Tidy notes" --users 1 --data-class none
```

## The idea in one line

AI explains the risk; fixed rules decide the rating; every step is recorded.

## Read in this order

1. [Architecture](docs/architecture.md): components, flow, data model
2. [Policy rules](docs/policy-rules.md): the first rule set
3. [Threat model](docs/threat-model.md): what can go wrong and what stops it
4. [Demo script](docs/demo-script.md): three tools in three minutes
5. [Decision records](docs/adr/README.md): why it is built this way
6. [Open questions](docs/open-questions.md): what is not settled

## Version one scope

In: portal, intake, scanning, AI reviewer, policy rules, human sign-off, audit view.

Out: company sign-in, cloud queue, live ticketing, low-code platform exports, running submitted code.

All sample tools and data are invented. Do not submit real client material.
