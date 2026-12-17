# 0004. Reuse the code-audit-kit scanner image

- Status: Proposed
- Date: 2026-12-17
- Deciders: Blake

## Context

The gate needs secret, dependency and code scanning. `code-audit-kit` (Apache-2.0) already packages Gitleaks, TruffleHog, Semgrep, OSV-Scanner, Trivy and others in a pinned image. It mounts code read-only, runs with no network, and updates vulnerability data separately.

## Decision

We will run selected scanners from that image and convert their output into our `finding` format. Version one uses Gitleaks, Semgrep and OSV-Scanner.

## Consequences

- Isolation and redaction are already designed, so the work moves to the adapter.
- Uploaded zips need a temporary Git repository, because the kit scans Git history for secrets.
- Vulnerability data must be refreshed on a schedule, and its age recorded with each result.
- Some kit commands end in `|| true`, so exit codes alone do not prove success. The adapter must check that a valid report exists.

## Alternatives considered

- **Install each scanner directly**: repeats work already done.
- **Use the whole kit**: it is built around client audit engagements, which is more than a single submission needs.
- **Commercial suite**: sensible in production if one is already licensed.
