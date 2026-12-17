# 0002. One TypeScript app on Postgres

- Status: Proposed
- Date: 2026-12-17
- Deciders: Blake

## Context

Version one is a small demo that should be easy to run and explain. It needs a web app, background jobs and durable records.

## Decision

We will build one TypeScript codebase (React and Node) with a separate worker process. Postgres holds both application data and the job queue, using `FOR UPDATE SKIP LOCKED`.

## Consequences

- One database to run, and a job is created in the same transaction as its submission.
- Scanning stays in the kit's container, so its Python does not enter this codebase.
- A managed queue may be needed at higher volume. The job interface should hide that.

## Alternatives considered

- **Managed queue from day one**: ties the demo to a cloud before we know which one applies.
- **Separate services**: more to deploy with no benefit at this size.
