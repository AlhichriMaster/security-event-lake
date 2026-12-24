# ADR 0002 — Overlap staging merges

**Status** Accepted

**Date** 2026-12-06 (updated 2026-12-24)

## Context

A CloudTrail object can arrive in a partition already read. SQS can deliver the same object twice, and one file can feed multiple tables.

## Decision

Write landing files by arrival hour. Revisit hours from merged_through minus two hours through the current hour, collapse duplicate natural keys and insert only missing rows with Iceberg MERGE. Advance the marker after blocking checks pass.

## Rejected Alternatives

- [Review 1](../reviews/01-security-event-lake-plan.codex-review.md) findings 1 and 4 expose the visibility gap in a timestamp cursor and duplicate source keys even with deterministic names.
- [Review 2](../reviews/01-security-event-lake-plan.codex-review-2.md) findings 1 and 2 describe stranded processing claims and ambiguous batch ownership after a crash. Avoid a separate manifest state machine.

## Consequences

Overlapping scans cost additional reads. A retry after a partial commit can fill missing tables without duplicating previously inserted keys. Receipts support reconciliation.

## Deliberate Limits

The overlap is bounded. Investigate DLQ messages and use explicit merge bounds for repairs outside the normal window.
