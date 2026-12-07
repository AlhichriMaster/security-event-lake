# Codex review 2 of 01-security-event-lake-plan.md (revision 2)

> Reviewer: Codex CLI 0.174.0, model gpt-6-astra (as reported in the run header), read-only sandbox, 2026-12-06. Unedited output below.

## Verdict

**Needs another revision.** Revision 2 substantially improves the architecture, but its central correctness claims still exceed the specified protocols: objects can become permanently stuck, lease expiry can admit concurrent writers, recovery can stop when ingestion is idle, and alerts can be persisted without recoverable notifications. Late-data handling also conflicts with insert-only detections. Five weeks is **not a credible commitment for the full revised scope** without simplifying the operational state model and cutting optional infrastructure early. This review covers all five documents; no files were modified.

## Status of earlier findings

| # | Status | Reason |
| --- | --- | --- |
| 1 | Partially resolved | Closed batches replace unsafe timestamps, but processing recovery, batch ownership, quarantine gaps and idle recovery remain unspecified. |
| 2 | Partially resolved | Candidate-relative context is correct in principle; affected-window coverage and invalidation of previously emitted results remain incomplete. |
| 3 | Partially resolved | Unique occurrences and an outbox help, but alert assignment, escalation and outbox creation still have crash gaps. |
| 4 | Partially resolved | Merge-source deduplication is explicit; an expiring lease alone does not prevent overlapping Athena writers. |
| 5 | Partially resolved | Daily observations and independent country/ASN checks improve semantics, but the interval is not an exact trailing 30 days and late history is not repaired. |
| 6 | Partially resolved | Database/state namespaces are specified, but raw routing, notification audit paths, CI isolation and original attack classification remain open. |
| 7 | Partially resolved | Known-user grouping and success correlation improve; insert-only occurrences can discard the escalation they are supposed to preserve. |
| 8 | Partially resolved | Supported resources, identifiers and regional exports are narrowed appropriately; interval-based candidate lookup and fallback identity resolution remain incomplete. |
| 9 | Partially resolved | Views and archived inventory address the original dependency problem; mutable enrichment and partial daily builds still affect reproducibility. |
| 10 | Partially resolved | Athena merge gates and fixture inventory are strong improvements; explicit threshold-plus-one cases and several adversarial sequences remain absent. |
| 11 | Resolved | Manual prerequisites, ordered applies, delegated administration, SCP verification and SNS confirmation are now explicit. |
| 12 | Resolved | EventBridge wildcard filtering, defensive digest rejection and logical processing acceptance replace the invalid notification assumptions. |
| 13 | Partially resolved | Coverage matrix and dev-schema dbt checks are present, but multi-output reconciliation, all-job bounds and metadata exceptions need completion. |
| 14 | Partially resolved | Publish acceptance and condition time are clearer, but excluding late live detections biases the headline and multi-event source-delay attribution remains ambiguous. |
| 15 | Partially resolved | Milestone sequencing improves; statement counts still omit required work, and scope remains too large for five weeks. |
| 16 | Partially resolved | Better replay and failure tests are promised, but lease takeover, cross-store gaps and realistic bootstrap/measurement isolation are not covered adequately. |

## New findings

1. **Blocker — §6.2: Manifest-first processing can permanently strand an object.**  
   A worker conditionally inserts `processing`, then crashes before writing Parquet or changing the status. The next SQS delivery finds the item and becomes a “duplicate” no-op. The daily audit finds an existing manifest entry but has no specified recovery action; the alarm only watches stale `landed` entries.

   **Fix:** Give processing claims an owner, expiry and conditional recovery transition. Only completed states should acknowledge duplicates as finished. Persist stable ingestion metadata and output paths across retries, including retries across midnight. Test crashes immediately after claim and after landing-file creation.

2. **Blocker — §§6.3, 7.2: Batch ownership, publication and recovery do not form a complete protocol.**  
   Querying `landed` entries does not reserve them. A crash after committing a batch but before marking its objects `merged` can expose them to another claim. “Latest committed batch” is unsafe if an earlier claimed batch remains unresolved. Quarantine “moves on without advancing” does not explain whether subsequent batches proceed or how repaired data avoids an already advanced rule cursor. Crucially, “no new batch means no Athena queries” prevents recovery when a previous batch committed but detection failed.

   **Fix:** Persist object-to-batch ownership, resume outstanding work before claiming new work, and define an ordered publication frontier with explicit terminal quarantine behavior. Repair quarantined inputs through a fresh batch. Skip detection only when **all rule cursors and downstream reconciliation are caught up**, irrespective of new arrivals. Revalidate GSI candidates conditionally: DynamoDB GSIs are eventually consistent. A 500-object claim also cannot simply become one transaction; transactions support at most 100 items. [AWS consistency documentation](https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/HowItWorks.ReadConsistency.html), [transaction limits](https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/transaction-apis.html).

3. **Blocker — §§6.3, 8.1, 11: Lease expiry does not make overlap impossible.**  
   Worker A can submit an Athena query, lose its lease, and continue running while worker B takes over. Conditional lease acquisition does not fence A’s already submitted query. Three conflict retries do not establish application-level exclusivity or prevent a stale cursor update. Daily dbt writes also need to follow the same ownership protocol explicitly.

   **Fix:** Specify lease owner tokens, renewal, conditional release and guarded state updates. Persist Athena execution IDs; takeover must resolve or cancel outstanding queries and wait for terminal status before submitting replacement writes. Test a live query continuing beyond lease expiry, not merely takeover of an idle expired lease. Athena uses Glue optimistic locking; the DynamoDB lease is additional application coordination. [Athena Iceberg locking](https://docs.aws.amazon.com/athena/latest/ug/querying-iceberg.html).

4. **Blocker — §§7.2–7.4: Insert-only detections prevent escalation and retain invalidated results.**  
   A brute-force occurrence first stored as medium is ignored when the same occurrence later becomes critical: `WHEN NOT MATCHED` preserves its original severity and evidence. Conversely, a late intermediate login can invalidate the previously detected consecutive pair A–C. Adding A–B and B–C does not remove A–C from alert aggregation.

   **Fix:** Define occurrence revisions or idempotent updates to evidence/severity, plus superseded/retracted state for non-monotonic rules. Derive alerts from the applicable occurrence versions. If historical alerts intentionally remain immutable, distinguish “observed at the time” from current validity and specify correction behavior. Explicitly test medium→critical and invalidated consecutive pairs.

5. **Blocker — §7.3: The outbox only protects notifications that were successfully enqueued.**  
   A crash after the alerts merge but before the DynamoDB put leaves no pending item for the minute-by-minute notifier. On retry, the alert is no longer “new,” and its severity may no longer appear to have risen. Similarly, a cursor can advance after detections commit while assignment remains unfinished. “Touched in this run” does not discover abandoned work. A crash after marking sent but before the S3 audit append loses measurement data.

   **Fix:** Make each stage discover durable unfinished work: unassigned detections, assignments lacking materialized alerts, and desired notification versions lacking outbox entries. Reconcile these independently of current ingestion. Persist notification payload/version and delivery evidence durably, then export audit records idempotently. Consider DynamoDB transactions for operational alert state plus outbox, with Iceberg as an analytical projection. Remove “nothing is ever lost” until these boundaries are covered.

6. **Major — §7.3: Alert generation and suppression remain ambiguous under retries and late arrivals.**  
   The suppression predicate has only an upper bound. An occurrence from January can attach to an open December alert because January is before `December last_seen + suppression`. Generation allocation consults alerts before all assigned detections necessarily have corresponding alert rows; a crash in that interval can reuse or incorrectly allocate generations. Processing order for several new occurrences is unspecified. The dedup key also needs explicit rule/account scoping.

   **Fix:** Define event-time versus processing-time suppression, two-sided membership, deterministic processing order, and behavior for historical occurrences. Persist generation reservation and occurrence assignment recoverably. Include namespace, rule and appropriate account/entity identity in keys, with an explicit rule-version policy.

7. **Major — §§7.1–7.4: “Each event is a candidate” does not establish complete affected-window evaluation.**  
   The brute-force example has `after: 30m`. A late failure at 12:00 can complete a burst ending at 12:04, followed by success at 12:34; that success lies outside its context. GuardDuty presents a different mismatch: findings are partitioned by `updated_at`, while matching uses potentially long activity intervals. A sensitive-call candidate cannot discover all overlapping findings merely by scanning nearby update dates. Finally, a “window start bucket” is not a defined identity for a sliding window and can collapse distinct occurrences.

   **Fix:** Specify candidate-specific query bounds and affected anchors for each rule. Brute-force forward context must cover burst duration plus follow-up duration. Give GuardDuty an explicit interval-overlap lookup strategy. Define deterministic sliding-window anchors and tie-breaking. Test both arrival orders at the outermost boundaries.

8. **Major — §§6.5, 7.4: Baselines are neither exact trailing windows nor reliably updated for late data.**  
   `[date − 30, date)` plus earlier same-day events includes extra hours at the oldest boundary. The daily job rebuilds yesterday only, so an event arriving for an older day never reaches its observation partition. A failed daily build can omit known history and manufacture “unusual” alerts; this is a correctness effect, not just harmless staleness. Later history can also invalidate an earlier novelty detection without triggering reevaluation.

   **Fix:** Either document calendar-day semantics as a deliberate deviation or query exact timestamp boundaries. Rebuild observation days touched by newly committed events. Define baseline freshness gating and whether novelty means “new among facts known then” or “new in reconstructed event-time history.” For portfolio volume, direct queries over retained staged events may be simpler.

9. **Major — §§6.2–6.3: The manifest and quality gate do not represent one source object producing multiple tables.**  
   One CloudTrail object produces `api_activity` rows and potentially `authentication` rows, but its manifest has singular `table`, `landing_path` and `row_count`. The described row-count comparison also compares output with a count recorded by the same producer; it cannot detect records silently dropped during normalization.

   **Fix:** Store per-output-table paths/counts and publish `landed` only after all required outputs exist. Reconcile source records, accepted records, rejected records and expected class projections. Test mixed objects containing API calls, logins and malformed records; verify no partially published object enters a batch.

10. **Major — §§5.2, 6.1, 7.3, 8.1: Namespace isolation is a promise without complete routing or enforcement.**  
    Synthetic/capture raw paths contain no namespace, while jobs default to `live`; routing from S3 notification to the intended namespace is unspecified. Notification audit records use a shared `ops/notifications/` path. Every PR and nightly job uses the same `ci` namespace, allowing fixtures and dbt rebuilds to interfere. Original live Stratus activity still lacks a capture-labeling mechanism. A replay test requiring unchanged live snapshot IDs also fails when legitimate live ingestion runs concurrently.

    **Fix:** Carry an explicit namespace through raw routing, manifests, every S3 output and metric key; prohibit implicit `live` for import/replay jobs. Use per-run CI namespaces and permissions that prevent non-live writes to live resources. Define capture labels and test isolation against a controlled live sentinel or attributed writes.

11. **Major — §§6.5, 7.4: Enrichment is mutable, and several lookup details can change detection results.**  
    Weekly replacement of GeoIP changes historical results on retry. Updating IAM history can similarly change joins. A `/16` bucket optimization needs ranges crossing bucket boundaries to be split or replicated; physical bucketing alone does not establish a cheap range join. GuardDuty fallback by username needs event-time/account/type resolution and an explicit ambiguous/unresolved outcome.

    **Fix:** Pin enrichment versions for an evaluation/backtest and define whether refreshes trigger reevaluation. Specify the range expansion and equality-plus-range join. Fail closed on ambiguous identity resolution. For v1, consider requiring exact account/access-key matches for GuardDuty and deferring the fallback.

12. **Major — §§8, 10, 12: The tests do not yet prove the revised guarantees, and two acceptance claims conflict with at-least-once delivery.**  
    “Exactly one email” and “each step twice is a no-op” cannot hold across publish-before-ack crashes. Multiple such crashes can produce more than one duplicate. Current cases also omit the strongest counterexamples above: orphaned `processing`, empty-input recovery, a running query after lease expiry, alert-merge-before-outbox failure, and late baseline correction. Threshold-plus-one is promised in §1 but missing from §8.2.

    **Fix:** Separate failure-free logical idempotency from transport delivery semantics. Assert durable notification identity and no loss, while allowing duplicates after ambiguous publication. Add these targeted state-transition tests and a small real-AWS recovery suite; mocks and DuckDB cannot validate Athena commit behavior. Test bootstrap on a disposable deployment so teardown does not interrupt the seven-day live measurement.

13. **Major — §9.3: The revised cost estimate still omits necessary work.**  
    The listed statements total **15**, but exclude quality queries, candidate-bound queries, alert lookup/aggregation reads, recovery reconciliation, daily dbt/tests, maintenance, CI and dashboards. Whole-table natural-key merges and historical context scans can exceed minimum billing substantially. At the stated 25 transitions per active cycle, there are 216,000 transitions/month—about **$5.30** after 4,000 free transitions at the published US East example rate, before additional workflows. KMS keys alone cost $1/key/month, making “everything else under $2” unsupported without a resource count. [Step Functions pricing](https://aws.amazon.com/step-functions/pricing/), [KMS pricing](https://aws.amazon.com/kms/pricing/).

    **Fix:** Budget from one complete execution trace, including reads and recovery, and itemize fixed charges, dbt runtime, Firehose and CI. Specify `.sync` Athena orchestration or include polling transitions; Step Functions supports the former. [Athena integration](https://docs.aws.amazon.com/step-functions/latest/dg/connect-athena.html). Treat the Athena minimum as a lower bound, not a worst-case estimate. [Athena pricing](https://aws.amazon.com/athena/pricing/).

14. **Major — §§2, 10: The five-week scope remains over-engineered for one person.**  
    Week 1 already allocates 2.5 days to spikes before account/bootstrap work, platform infrastructure, CI and eight-rule fixture inventory. Week 2 adds a custom ingestion coordinator and a cross-store alert delivery protocol. Weeks 3–4 then add temporal enrichment, eight tested rules, dual engines, dual orchestrators and replay. **Feasibility is uncertain without available hours and prior experience**, but this is not a defensible default five-week commitment.

    **Fix:** Cut Slack, Firehose fast path, archive importer and elaborate Grafana immediately. Keep one minimal Airflow DAG. Use direct staged-event baselines initially; defer IAM-based fallback correlation and sophisticated historical enrichment. Prefer one operational alert-state store with Iceberg projections over multiple independently committed operational tables. Keep three accounts if already available; otherwise budget setup explicitly. If all eight rules plus seven days of measurement remain mandatory, extend the schedule rather than postponing correctness work.

15. **Minor — §§7.4, 9.2: Rule deviations and latency exclusions need more honest presentation.**  
    Impossible travel now excludes all distances below 500 km, changing the spec’s speed-only rule; this also makes the separate zero-gap `>50 km` threshold ineffective below 500 km. Excluding all live occurrences older than 24 hours removes the worst latency cases from the headline. For late-arriving evidence, the event that completes knowledge of a condition can differ from the latest event-time evidence; the source/pipeline decomposition does not distinguish them.

    **Fix:** Document the distance filter as a deliberate detection limitation and reconcile the thresholds. Report all-live latency alongside an explicitly labeled on-time subset and late-event count/rate. Persist both condition event time and the source arrival that enabled detection, rather than assuming they identify the same object.

## What improved

- Closed batches, deterministic occurrence IDs and recomputed alert counts are substantial improvements.
- Known-user grouping, candidate-relative context and independent country/ASN checks address real semantic errors.
- Bootstrap prerequisites, required Athena fixtures, an early end-to-end slice and explicit measurement week make the plan more reviewable.
- The EventBridge wildcard approach is supported, and the corrected GuardDuty regional/export timing claims match AWS documentation. [EventBridge operators](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html), [GuardDuty exports](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_exportfindings.html).