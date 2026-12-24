# ADR 0003 — Own alert state in DynamoDB

**Status** Accepted

**Date** 2026-12-06 (updated 2026-12-24)

## Context

An alert can aggregate several occurrences. A crash between updating that aggregate and scheduling delivery must leave recoverable work.

## Decision

Keep occurrences, alerts, pending notification state and markers in DynamoDB. Use conditional writes and small transactions. Project detections and alerts into Iceberg by ID and revision for Athena readers.

## Rejected Alternatives

- [Review 1](../reviews/01-security-event-lake-plan.codex-review.md) finding 3 shows how additive retry updates double-count evidence and publishing only new rows loses deliveries.
- [Review 2](../reviews/01-security-event-lake-plan.codex-review-2.md) finding 5 identifies a gap between an Iceberg alert commit and a separate outbox write. Keep delivery intent with the alert.

## Consequences

Retrying projection repairs stale analytics without replaying the notification decision. Operators can requeue projections independently.

## Deliberate Limits

SNS acceptance is the measurement boundary. A crash after publish and before recording acceptance can produce duplicate email.
