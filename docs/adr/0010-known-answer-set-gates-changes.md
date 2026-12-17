# 0010. Known-answer tests gate every change

- Status: Proposed
- Date: 2026-12-17
- Deciders: Blake

## Context

Changing a rule, prompt or model can quietly change outcomes.

## Decision

We will keep a set of invented sample tools with agreed correct outcomes. Every policy, prompt, model or scanner change must run against it. A looser-than-expected outcome fails the build; a stricter one needs review.

## Consequences

- Changes have visible effects before release.
- The set starts with the four demo submissions plus manipulation attempts, which is too small to support accuracy claims.
- Real reviewer overrides should become new cases, with sensitive details removed.

## Alternatives considered

- **Manual spot checks**: inconsistent and easily skipped.
- **Monitor production only**: finds mistakes after approval.
