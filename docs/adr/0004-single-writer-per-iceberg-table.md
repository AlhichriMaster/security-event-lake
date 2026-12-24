# ADR 0004 — Fence Iceberg writers

**Status** Accepted

**Date** 2026-12-06 (updated 2026-12-24)

## Context

A timed-out Lambda may leave an Athena query running. Maintenance can conflict with another commit even when the original worker has stopped.

## Decision

Use deterministic scheduled slots and a cycle Guard to check other executions and drain or cancel outstanding writer queries. The cycle maintains staged tables, projections and the run log. Daily dbt maintains its own dimensions and observations. Keep audit appends distinct from maintenance.

## Rejected Alternatives

- [Review 1](../reviews/01-security-event-lake-plan.codex-review.md) finding 4 identifies conflicts between parallel rule writes, maintenance and alert updates.
- [Review 2](../reviews/01-security-event-lake-plan.codex-review-2.md) finding 3 shows that an expired lease cannot stop an already submitted Athena query. Reserved Lambda concurrency alone has the same gap.

## Consequences

Serial commits simplify retry handling. The replay orphan-fence scenario exercises recovery. Athena optimistic locking remains a safeguard against conflicts.

## Deliberate Limits

Slow work can delay the next run. Manual operations must respect the same ownership and workgroup boundaries.
