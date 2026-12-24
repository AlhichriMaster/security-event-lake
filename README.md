# Security Event Lake

## Problem

AWS audit events arrive late, out of order and sometimes twice. A security team needs one actionable alert per incident, even when new evidence changes the severity or invalidates an earlier conclusion.

## Architecture

![Account boundaries and the path from CloudTrail to alerts](docs/architecture.svg)

The organization trail and GuardDuty export to S3. EventBridge and SQS deliver object notifications to a Lambda normaliser. Every five minutes Step Functions drives staging, detection and notification. Daily dbt builds enrichment and baseline tables. A separate deployment handles replay.

## Demo

![Five slides covering rules, readiness, live samples, compaction and Grafana](docs/demo.gif)

The [renderer](tools/render_demo_gif.py) requires Pillow and regular and bold DejaVu Sans fonts (`fonts-dejavu-core` on Debian/Ubuntu). Run `uv run --with pillow python tools/render_demo_gif.py` or, if the system Python has Pillow, `/usr/bin/python3 tools/render_demo_gif.py`. The measurements below provide a text equivalent.

## Data model

| Layer | Contents and ownership |
| --- | --- |
| Bronze | Native exports, IAM snapshots and GeoIP archives in S3. The normaliser writes flat, OCSF-mapped landing events with receipts and rejects. |
| Silver | The cycle merges natural keys into Iceberg `api_activity`, `authentication` and `detection_finding`. |
| Gold | dbt maintains principal history, GeoIP ranges, enriched views and daily observations. The cycle projects `detections` and `alerts` for Athena. |
| Operational state | DynamoDB holds authoritative occurrences, alert groups, notification state and progress markers. Iceberg `run_log` records job steps. |

See the [data dictionary](docs/data-dictionary.md) for field semantics and [data sources](docs/data-sources.md) for provenance, terms and refresh schedules.

## The hard part and how we solved it

A late login between A and C changes which journeys were consecutive. A late success after a burst of failures can turn a medium alert into a critical one. Both cases require revisiting previous decisions.

| [Rule](detections/rules/) | Condition |
| --- | --- |
| `brute_force_burst` | 10 failed console logins in 5 minutes by IP or known user. A matching success within 30 minutes escalates the alert. |
| `discovery_burst` | 30 distinct discovery operations or 20 access denials per principal in 10 minutes. |
| `guardduty_correlation` | Sensitive call with the same account and access key within the finding activity interval extended one hour on either side. |
| `impossible_travel` | Consecutive successful logins within 24 hours, at least 500 km apart and over 900 km/h, including simultaneous distant logins. |
| `key_used_from_new_place` | Long-term key used from a new country or ASN, tested independently against the prior 30 days. |
| `logging_tampering` | Attempts to disable or narrow logging or delete a detector, including denied attempts. |
| `root_account_use` | Root API or console activity outside the operation allow-list. |
| `unusual_api_call` | Principal uses a service operation absent from the preceding 30 days. |

1. [Recompute each eligible rule](docs/adr/0001-recomputation-over-watermarks.md) over 24 hours of anchors with rule-specific context. Update or retract occurrences by stable ID.
2. [Merge overlapping arrival hours](docs/adr/0002-time-window-staging-merge.md) with two hours of overlap. Deduplicate source keys before inserting missing rows, so retries are idempotent.
3. [Store state in DynamoDB](docs/adr/0003-dynamodb-state-iceberg-projections.md) and project revisions into Iceberg. Pending delivery survives a crash.
4. [Fence writers](docs/adr/0004-single-writer-per-iceberg-table.md) by checking running executions and outstanding Athena queries. Each owner compacts its own tables.
5. [Isolate replay](docs/adr/0005-environments-accounts-and-raw-layout.md) with separate storage, state, roles and topics.

The [fixture harness](detections/README.md) exercises the same rules in DuckDB and Athena. [Property tests](tests/test_alerts.py) check idempotence and escalation. The [crash harness](tests/test_crash_recovery.py) interrupts cycle steps, and the [replay suite](tools/recovery/) tests recovery on AWS.

## Measured results

**Skipped by owner decision** — the seven-day live measurement wait (#43) and the clean-clone `security-replay` bootstrap re-test (#45). The following snapshots and smoke tests provide partial evidence. They establish neither a seven-day latency percentile nor a clean rebuild.

### Week 2 · [24-hour snapshot](docs/measurements/week2-security-live-24h.json)

| Sample | Observation | Monthly projection |
| --- | --- | --- |
| Active cycles, n=287 | p50 38.0 s, p95 49.0 s, max 60.0 s | — |
| `sec-live-writer` | 5,317 statements in 24 h | $7.61 |
| `sec-live-cycle` | 288 runs in 24 h, 12.08 mean transitions across 50 sampled executions | $2.51 with free tier, $2.61 without |

### Week 4 · [Iceberg maintenance](docs/measurements/week4-maintenance-before-after.json) and partition pruning

| Measurement | Before | After |
| --- | --- | --- |
| `api_activity` data files | 2,939 | 11 (−99.6%) |
| `run_log` data files | 5,902 | 13 (−99.8%) |
| `run_log_7d_summary` scan | 650,878 bytes | 38,258 bytes (−94.1%) |
| Same query, engine time | 3,310 ms | 758 ms (−77.1%) |
| Daily dbt, one run each (operator-recorded live run) | Exceeded 5 GiB scan cap, failed in 303.21 s | `geo_ranges` read `ingest_date=2026-12-23`, built 4,323,361 rows in 24.53 s. Total dimensions scan 844,168,489 bytes (~805 MiB). |

The file counts compare two snapshots across multiple maintenance passes. The query ran once per snapshot. Its seven-day lookback describes the query, not the observation period. The final `run_log` vacuum was deferred.

At [readiness](docs/measurements/week4-live-readiness.json) (`T0 = 2026-12-24T05:13:03.975131+00:00`), 8/8 rules ran with none skipped, `obs_built_through = 2026-12-23` and `daily_dbt` succeeded. All 13/13 alarms were OK, DLQ visible/in-flight counts were 0/0, all four live schedules and `sec-sandbox-normal-activity-schedule` were enabled, and `sec_live_staged.api_activity` contained 36 recent sandbox events.

### Week 4 · `make evaluate-live` smoke tests (operator-recorded live runs)

The recent window ran from `2026-12-23T00:00:00Z` to `2026-12-24T05:53:29Z` (29.89 h). The separate post-T0 sample covered 0.72 h.

| Window and sample | Result |
| --- | --- |
| Recent source delay, n=200 matches | p50 211 s, p95 301 s, max 308 s, 0/61 unresolved |
| Recent staging delay, n=292 | p50 514 s, p95 637 s, max 695 s, 0 late (0.0%) |
| Recent `unusual_api_call` baseline | 277/277 low confidence (100.0%). All fired at 05:10:53 UTC as observations caught up. This pre-T0 backlog inflated pipeline delay. |
| Recent Athena cost | $0.52 actual → $12.50/month projected (writer $12.17, dbt $0.19, reader $0.14). Step Functions projected $2.61/month before free tier. |
| Post-T0 source delay, n=50 | p50 261 s, p95 262 s, 0/4 unresolved |
| Post-T0 active cycles, n=8 | 8/8 succeeded, p50 52.3 s, p95 65.5 s |
| Post-T0 `discovery_burst`, **n=1** | 439 s staging + 67.8 s pipeline = **506.8 s** to SNS acceptance (8.4 min, within the 15 min target for this alert). |

## Tradeoffs

### Amazon Security Lake comparison

[Amazon Security Lake](https://docs.aws.amazon.com/security-lake/latest/userguide/source-management.html) manages collection and OCSF Parquet conversion for supported sources. This project owns ingestion and uses flat OCSF-mapped fields, which adds schema and maintenance work. Its focus is the detection lifecycle, including late evidence, retractions and recovery. Recomputing windows spends Athena scans to simplify retries.

### Seven deliberate limits

1. The 24-hour detection horizon requires manual evaluation for older anchors.
2. IPv6 addresses are not geolocated.
3. Impossible travel ignores pairs under 500 km because GeoIP city estimates can be imprecise.
4. GuardDuty correlation needs an exact access-key match.
5. Novelty means new among facts known while the event was inside the horizon.
6. Notifications are at least once. A retry can duplicate an email.
7. The flaws.cloud backfill remains a stretch goal.

### What next

Collect seven continuous days after baseline warm-up, review alerts by rule and confidence, and report on-time and all-live latency separately. Rebuild replay from a clean clone and record the prerequisites and elapsed time.

## Getting started

Run `uv sync` and `uv run pytest` locally. For AWS, follow [bootstrap](docs/bootstrap.md) and check Lambda concurrency before deployment. Each stack reserves concurrency 1 on `merge`, `project` and `maintain`, so both stacks together need at least 16 concurrent executions to reserve six and leave ten unreserved. Use `make help` for operator commands and `make readiness ENV=security-live` for a deployed environment.

### Grafana dashboards

Follow the [local setup](dashboards/grafana/README.md) with a reader profile. Open Alerts, Principal Timeline, Login Map, Detection Latency and Pipeline Health share one Athena datasource.

### Repository layout and docs

- [Infrastructure](infra/), [ingestion](ingestion/), [cycle](pipeline/) and [orchestration](orchestration/)
- [Rules](detections/), [dbt models](transform/models/), [operator tools](tools/) and [tests](tests/)
- [ADRs](docs/adr/README.md), [build plan](docs/plan.md), [gate checklist](docs/gate-checklist.md), [fixture inventory](docs/fixture-inventory.md) and [captures](captures/README.md)
