# 0005. The AI reviewer can only raise risk

- Status: Proposed
- Date: 2026-12-17
- Deciders: Blake

## Context

Scanners miss intent, such as what a tool does with client data. A model can describe this, but submitted code may contain text written to manipulate it.

## Decision

We will give the AI reviewer no tools and require output that matches a fixed schema. Its findings can move a tool to a stricter outcome, never a looser one. It runs only after secret scanning completes and finds nothing; otherwise nothing is sent.

## Consequences

- A successful manipulation cannot remove a scanner finding or grant approval.
- It can still suppress a concern only the AI would have raised. Declarations and known-answer tests reduce this, but do not remove it.
- False alarms cost reviewer time, so overrides must be tracked.
- Model and prompt versions are stored with every decision.

## Alternatives considered

- **Agent with repository tools**: deeper review, but a larger attack surface.
- **No AI**: misses purpose and data use, and loses the plain-language explanation.
