# ADR 0001 — Recompute detection windows

**Status** Accepted

**Date** 2026-12-06 (updated 2026-12-24)

## Context

An intermediate login can turn a suspicious A–C journey into two ordinary journeys. A late success can also escalate an existing burst.

## Decision

On a full evaluation, recompute all anchors in the last 24 hours with rule-specific context. Reconcile stable occurrence IDs, updating changed evidence and retracting missing results only for evaluated rules. Gate baseline rules on observation freshness.

## Rejected Alternatives

- [Review 1](../reviews/01-security-event-lake-plan.codex-review.md) finding 2 shows why ingest-time candidates miss both neighbours of a late event.
- [Review 2](../reviews/01-security-event-lake-plan.codex-review-2.md) findings 4 and 7 show why insert-only output retains invalid pairs and a candidate-only window can miss follow-up success.

## Consequences

Recovery can repeat evaluation. The price is repeated scans, mitigated by skipping quiet cycles after a recent successful evaluation.

## Deliberate Limits

Anchors older than 24 hours require manual evaluation. Novelty depends on the facts available during that horizon.
