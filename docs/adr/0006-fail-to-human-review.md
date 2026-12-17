# 0006. Fail to human review

- Status: Proposed
- Date: 2026-12-17
- Deciders: Blake

## Context

Scanners time out, models fail and evidence can be ambiguous. Treating missing evidence as clean would be dangerous.

## Decision

We will send any submission with missing, invalid or low-confidence evidence to human review. The record says what was missing. An unmatched case also goes to a human.

## Consequences

- An outage slows decisions but never approves a tool.
- Reviewers can be flooded during an outage, so retries come first and queue size is monitored.

## Alternatives considered

- **Approve low-risk declarations during outages**: trusts the claim the gate exists to check.
- **Reject outright**: teaches people to avoid the gate.
