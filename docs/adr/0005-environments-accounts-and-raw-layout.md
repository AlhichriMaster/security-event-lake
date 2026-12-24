# ADR 0005 — Isolate environments and preserve native paths

**Status** Accepted

**Date** 2026-12-06 (updated 2026-12-24)

## Context

Captured events retain identifiers that can collide with live events. CloudTrail also delivers digest files alongside event logs.

## Decision

Management handles organization controls, security hosts separate live and replay deployments of the same module, and sandbox generates activity. Separate buckets, Glue databases, state, topics and IAM scopes. Preserve AWSLogs under cloudtrail/ and guardduty/ and partition inventory and GeoIP by ingest_date.

## Rejected Alternatives

- [Review 1](../reviews/01-security-event-lake-plan.codex-review.md) findings 6 and 12 show that data_origin cannot isolate duplicate IDs and that suffix filtering alone cannot distinguish digests.
- [Review 2](../reviews/01-security-event-lake-plan.codex-review-2.md) finding 10 identifies missing namespace routing and shared audit paths. Deploy replay separately and use disposable CI databases.

## Consequences

Fixtures can exercise the same processing code without writing live alert state. EventBridge filters native paths and the normaliser rejects digests defensively.

## Deliberate Limits

Live and replay share a security account and quotas. Original sandbox activity still enters the organization trail. Clean-clone rebuild verification was skipped by owner decision.
