# 0007. Append-only, hash-chained audit log

- Status: Proposed
- Date: 2026-12-17
- Deciders: Blake

## Context

The audit trail is a main reason for the gate to exist. It should show who decided what, on which evidence, under which rules.

## Decision

We will write events to a Postgres table where the application role can insert and read but not update or delete. Each event includes the previous event's hash. A command verifies the chain.

## Consequences

- Edits and gaps are detectable.
- It is tamper-evident, not tamper-proof. An administrator could rebuild the chain, so production should regularly copy the latest hash to write-once storage.
- Appends must be serialized, which is acceptable at this volume.
- Events store hashes and references, not secrets or client data.

## Alternatives considered

- **Ordinary application logs**: easy to lose or alter.
- **Ledger database or blockchain**: more machinery than the need justifies.
