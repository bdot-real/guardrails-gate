# 0008. Approval covers one exact version

- Status: Proposed
- Date: 2026-12-17
- Deciders: Blake

## Context

AI-built tools change quickly. An approval that follows the tool's name would soon cover code nobody reviewed.

## Decision

We will tie every approval to the SHA-256 hash of the submitted content. Any change creates a new version and a new check.

## Consequences

- It is always clear what was approved.
- Small edits trigger another review, so automatic checks must be fast and reviewers should see a diff.
- The gate cannot stop someone running a changed copy. That needs enforcement where tools are hosted or data is accessed.
- Old approvals can go stale as new vulnerabilities appear. Scheduled rescans are a later step.

## Alternatives considered

- **Approve by tool name**: no control after the first review.
- **Let submitters mark changes as minor**: relies on self-assessment.
