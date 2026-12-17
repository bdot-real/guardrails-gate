# 0009. Buy first, build only the gate

- Status: Proposed
- Date: 2026-12-17
- Deciders: Blake

## Context

Scanning, sign-in, ticketing and models are mature products. Building them would add cost without adding value.

## Decision

We will use existing products or open source for everything except three parts: the policy rules, the review workflow and the evidence record. Before any production build, we will check whether existing security or ticketing tools can cover those too.

## Consequences

- A small codebase with several integrations to maintain.
- Each bought part sits behind a narrow interface so it can be replaced.
- The honest result may be to configure an existing platform instead of shipping this.

## Alternatives considered

- **Build the full platform**: slow and hard to justify.
- **Buy a complete governance product**: worth evaluating for production. No vendor comparison has been done yet.
