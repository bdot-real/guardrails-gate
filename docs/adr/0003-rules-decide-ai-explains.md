# 0003. Rules decide, AI explains

- Status: Proposed
- Date: 2026-12-17
- Deciders: Blake

## Context

Model output can vary between runs. An approval must be repeatable and explainable to a partner, auditor or client.

## Decision

We will make every rating in Open Policy Agent, from versioned rules over structured evidence. The AI reviewer supplies findings and plain-language explanations, never a rating.

## Consequences

- The same evidence and policy version always give the same outcome.
- AI findings can still vary between runs, so evidence is stored and decisions replay from it.
- Rules are testable, but someone must own and maintain them.
- Rego is another language to learn.

## Alternatives considered

- **AI assigns the rating**: hard to repeat, explain or defend.
- **Rules in TypeScript**: simpler for eight rules, but mixes policy with application code. This is the fallback if Rego slows the demo.
