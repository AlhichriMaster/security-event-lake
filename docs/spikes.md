# Spikes

## Spike 1: Athena Iceberg MERGE from landing + RANGE interval windows (issue #12)

The host's 2026-12-10 run and cleanup both passed. Evidence: the redacted
`07-results.json` and `07-cleanup.json` supplied with work order 07, round 5.
These are fixture results, not a production scale or performance measurement.

The run used Athena engine v3 in `us-east-1`, workgroup `sec-live-writer`
(enforced result location, 5 GiB scan cap), temporary database `sec_live_spike`,
and prefix `spike/athena-merge/` for landing and Iceberg data. The harness is
[`tools/spikes/athena_merge/`](../tools/spikes/athena_merge/README.md).
Seven initial Parquet files span two dates, with four included arrival hours
(`2026-01-01/22–23`, `2026-01-02/00–01`) and two excluded hours, each containing
512 extra keys. An eighth file arrives at `2026-01-02/02`. Duplicates occur
within files, across files and across hours. The small event schema carries
UID, event time, principal, source IP, operation and outcome, plus source-file
provenance, an epoch-microseconds precision probe and target staging time.
All outcomes are failures; fixtures include timestamp ties, exact boundaries,
longer gaps and an isolated `.123456` timestamp.

Projection worked with string partition columns: `arrival_date` projected as
date `yyyy-MM-dd` over `2026-01-01,2026-01-02`, and `arrival_hour` as integer
`0–23`, `digits=2`. No partition registration was needed.

After the host obtains user approval, rerun from the checkout with the security
account's `AWS_PROFILE`, AWS CLI and the pyarrow-enabled Python environment:

```sh
uv run --no-sync python tools/spikes/athena_merge/run.py run \
  --bucket '<platform-bucket>' --out /tmp/athena-merge-results.json
uv run --no-sync python tools/spikes/athena_merge/run.py cleanup \
  --bucket '<platform-bucket>' --out /tmp/athena-merge-cleanup.json
```

The reserved database and prefix must be absent before a new run. Cleanup is
separate and can be used after a partial run; see the harness README.

**3.1 — MERGE and replay.** The inner `row_number()` deduplication by `event_uid`
(ordered by `_source_file`), arrival-window filter and `WHEN NOT MATCHED THEN
INSERT` worked. The initial half-open window was
`[2026-01-01 22:00, 2026-01-02 02:00)`, crossing midnight.

| Check | Observed result |
| --- | --- |
| Initial merge | 12 rows, matching the 12 distinct expected keys and snapshot |
| Identical MERGE replay | 12 rows; snapshot unchanged, including `_staged_at` |
| Late merge, `[2026-01-02 02:00, 03:00)` | 13 rows; only new key `k` inserted; old rows unchanged |

Snapshots compare `event_time` at millisecond precision; the separate precision
probes below establish the limitation of the baseline mapping.

**3.2 — Partition pruning.** The window scan read **366 bytes**, versus
**6,990 bytes** over all initial hours. Their `sum(length(event_uid))` results
were 18 and 12,308, both matching Python. `EXPLAIN (TYPE IO, FORMAT JSON)` showed
`sec_live_spike.landing` with `constraint.none=false`, non-null date domains
exactly `2026-01-01` and `2026-01-02`, and hour domains exactly `00,01,22,23`.
Those separate column domains do not establish date/hour correlation; the scan
sums and MERGE snapshots also verify exclusion of incorrect date/hour pairings.

**3.3 — Five-minute RANGE.** Every one of the 13 per-IP window counts matched
Python's explicit inclusive timestamp arithmetic. Rows `a` and `b` at 23:00
each count 2; `c` at 23:05 counts 3, demonstrating the inclusive five-minute
lower boundary. Tied rows `d` and `e` at 23:11 each count 3; `f` at 23:16 also
counts 3. After the longer gap, `g` and late row `k` at 23:30 each count only
their two timestamp peers. RANGE includes all peers at the current timestamp.

**3.4 — Threshold crossing.** With threshold 3, selecting current count >= 3
and previous count < 3 returned exactly `c,d`, matching Python. Previous rows
are ordered within each IP by `(event_time ASC, event_uid ASC)`, defaulting to
count zero before the first row. Row `l` at 23:10 has count 2; the subsequent
`d,e` tie has count 3, so only `d` crosses.

**3.5 — Distinct operations in a ten-minute RANGE.** Native DISTINCT was an
expected rejection, recorded exactly as:

```text
NOT_SUPPORTED: line 1:1: DISTINCT in window function parameters not yet supported: count(DISTINCT operation) OVER (PARTITION BY principal_key ORDER BY event_time ASC RANGE BETWEEN INTERVAL '10' MINUTE PRECEDING AND CURRENT ROW)
```

`cardinality(array_distinct(array_agg(operation) OVER (PARTITION BY principal_key
ORDER BY event_time RANGE BETWEEN INTERVAL '10' MINUTE PRECEDING AND CURRENT ROW)))`
succeeded. All 13 counts matched Python, including repeated operations and the
ten-minute boundary (`j` counts 3 distinct operations).

**Timestamp mapping observed in `mapping`.** The precision fixture was
`2026-01-01 23:45:00.123456` (naive UTC).

| Mapping | Observed value / outcome |
| --- | --- |
| Parquet `timestamp[us]` through Hive `timestamp` | Landing reads `.123`; baseline Iceberg CAST to `timestamp(6)` stores `.123000` |
| Hive DDL `timestamp(6)` over the same Parquet | DDL rejected; dependent target probe not run |
| Parquet int64 / Hive bigint `event_time_us`, converted in MERGE | Iceberg probe preserves `.123456` exactly |

The exact Hive DDL error was:

```text
FAILED: ParseException line 3:22 mismatched input '(' expecting ) near 'timestamp' in create table statement
```

The successful integer conversion was
`CAST(from_unixtime_nanos(event_time_us * BIGINT '1000') AT TIME ZONE 'UTC' AS timestamp(6))`.
Casting the baseline timestamp cannot restore the microseconds lost on read.
For the week-2 normaliser, the schema remains an **open choice for the user**:
recommend writing `event_time_us` int64 alongside or instead of the timestamp
and converting in MERGE when microsecond preservation is required. This run
does not select a production mapping. The runner now labels the baseline
`mapping_used_for_q1_checks`; the supplied historical report used `selected_mapping`.

**Cost and duration.** The following are per-query measurements from the run;
“total” is Athena's query execution time, including its overhead.

| Query step | Bytes scanned | Engine ms | Total ms |
| --- | ---: | ---: | ---: |
| create_database | 0 | 260 | 378 |
| create_landing | 0 | 379 | 465 |
| create_target | 0 | 424 | 503 |
| precision_landing | 138 | 473 | 648 |
| create_landing_us (rejected) | 0 | 1,356 | 2,087 |
| create_target_epoch | 0 | 534 | 613 |
| merge_epoch | 4,789 | 1,555 | 1,993 |
| precision_target_epoch | 193 | 867 | 1,010 |
| merge_initial | 4,789 | 2,812 | 3,347 |
| precision_target | 193 | 961 | 1,141 |
| snapshot_initial | 941 | 872 | 1,026 |
| count_initial | 0 | 1,495 | 1,837 |
| merge_replay | 4,863 | 1,352 | 1,647 |
| snapshot_replay | 941 | 831 | 1,009 |
| count_replay | 0 | 835 | 1,017 |
| scan_window | 366 | 830 | 1,119 |
| scan_all | 6,990 | 596 | 786 |
| explain_window | 0 | 859 | 1,217 |
| merge_late | 1,028 | 1,884 | 2,182 |
| snapshot_late | 1,406 | 873 | 1,107 |
| count_late | 0 | 696 | 890 |
| range_counts | 418 | 1,457 | 1,652 |
| threshold_crossings | 418 | 1,035 | 1,219 |
| distinct_native (rejected) | 0 | 438 | 625 |
| distinct_array | 575 | 878 | 1,045 |

Cleanup recorded these queries, followed by successful spike-prefix deletion:

| Query step | Bytes scanned | Engine ms | Total ms |
| --- | ---: | ---: | ---: |
| drop_target_epoch | 0 | 1,998 | 2,390 |
| drop_target_us | 0 | 268 | 472 |
| drop_landing_us | 0 | 449 | 621 |
| drop_target | 0 | 1,815 | 2,099 |
| drop_landing | 0 | 706 | 877 |
| drop_database | 0 | 401 | 521 |

| Report | Queries | Bytes scanned | Engine sum | Total-query-time sum | Estimated USD |
| --- | ---: | ---: | ---: | ---: | ---: |
| Run | 25 | 28,048 | 24.552 s | 30.563 s | $0.00125 |
| Cleanup | 6 | 0 | 5.637 s | 6.980 s | $0.00030 |

Run wall time is **unavailable**: the supplied report records neither elapsed
wall time nor start/end timestamps. Summed query times exclude fixture generation,
uploads, CLI and polling overhead and cannot substitute for wall time.
The report estimates $5 per decimal TB, rounding scans up to MB with a 10 MB
minimum per submitted query ($0.00005 each here). Its conservative estimate
includes DDL and failed queries, totals $0.00155 including cleanup, excludes
S3/Glue/KMS costs and is not an invoice. Cleanup dropped the temporary metadata
and deleted the spike prefix; Athena result files under the enforced result
location are not part of cleanup.

For the plan, section 6.3's MERGE design works as written on this fixture,
including the midnight-crossing window and replay. Section 7.4's discovery-burst
rule cannot use `count(DISTINCT) OVER` on the tested engine; it must use the array
workaround or another formulation. The normaliser timestamp choice remains open.

## Spike 2: Stratus tampering and SCP-denied attempts in CloudTrail (issue #13)

The host's 2026-12-10 run captured successful trail tampering and a denied
organization-trail stop attempt. Evidence: the sanitised
[`cloudtrail-stop` fixture](../tests/fixtures/cloudtrail/stratus/cloudtrail-stop/records.json)
(66 records) and
[`org-trail-stop-denied` fixture](../tests/fixtures/cloudtrail/stratus/org-trail-stop-denied/records.json)
(3 records), plus the host's run, delivery and cleanup observations supplied
with work order 08, round 4. The denied record does **not** establish that an
SCP caused the denial.

**Setup and execution.** The host used Stratus Red Team v2.38.2 in sandbox,
with its release tarball SHA256 verified against `checksums.txt`. Both cases
used `sec-stratus-runner`; the technique session was
`stratus-aws.defense-evasion.cloudtrail-stop`, and the manual attempt session
was `stratus-denied-org-trail`. The organization-trail SCP was in place.

`stratus detonate aws.defense-evasion.cloudtrail-stop --cleanup` ran from
22:25:05 to 22:25:36 UTC (31 seconds). Warm-up used Stratus's own Terraform to
create a bucket, bucket policy and trail. Terraform's trail creation also
called `StartLogging`. Detonation stopped that temporary trail at 22:25:27;
revert restarted it at 22:25:28. Terraform destroy deleted the trail, then
the bucket: its first `DeleteBucket` failed with `BucketNotEmpty`, and the
retry succeeded.

At 22:25:45 UTC, the host ran
`aws cloudtrail stop-logging --name <organization trail ARN>` from sandbox
under the manual attempt session. The CLI returned `AccessDeniedException`
with the message quoted below. This was the single denied attempt.

**Events observed.** Times below are UTC on 2026-12-10. “Absent” means that
the raw record has no `errorCode` field (represented by null in metadata).

| Phase | eventTime (UTC) | eventName | errorCode | readOnly | eventCategory |
| --- | --- | --- | --- | --- | --- |
| Warm-up | 22:25:24 | CreateTrail | Absent | false | Management |
| Terraform create | 22:25:24 | StartLogging | Absent | false | Management |
| Detonation | 22:25:27 | StopLogging | Absent | false | Management |
| Revert | 22:25:28 | StartLogging | Absent | false | Management |
| Destroy | 22:25:35 | DeleteTrail | Absent | false | Management |
| Destroy, first attempt | 22:25:35 | DeleteBucket | BucketNotEmpty | false | Management |
| Destroy, retry | 22:25:36 | DeleteBucket | Absent | false | Management |
| Manual organization-trail attempt | 22:25:45 | StopLogging | AccessDenied | false | Management |

The fixture also includes setup and read calls and the matching STS
`AssumeRole` records. The observed create-time `StartLogging` and cleanup-time
`BucketNotEmpty` were normal parts of this technique's lifecycle; neither is
evidence of tampering by itself. This is an observation from the run, not a
decision about the final rule logic.

**Denied record and implications for plan 7.4.** The relevant fields are:

```json
{
  "eventSource": "cloudtrail.amazonaws.com",
  "eventName": "StopLogging",
  "eventTime": "2026-12-10T22:25:45Z",
  "errorCode": "AccessDenied",
  "errorMessage": "Access Denied: You do not have permission to operate on this resource",
  "requestParameters": null,
  "readOnly": false,
  "eventCategory": "Management"
}
```

The Logging tampering rule must match on `eventName` plus `errorCode` to
retain denied attempts as well as successful calls. It cannot require
`requestParameters` or rely on it to identify the target trail: this record
does not contain the target. The host's command establishes that it targeted
the organization trail.

The message does not mention a service control policy. CloudTrail also
refuses member-account changes to an organization trail, so SCP enforcement
and CloudTrail's organization-trail protection are indistinguishable from
this record. Preserve the denied outcome without attributing it to a
specific enforcement layer. Immediately afterwards, the host observed the
organization trail still had `IsLogging: true` and `StopLoggingTime: null`.

GuardDuty is not enabled yet (planned for week 3), so
`Stealth:IAMUser/CloudTrailLoggingDisabled` was not observed. This run supplies
CloudTrail evidence only for that correlation question.

**Delivery latency.** The host collected 69 records for the inclusive
22:25:00–22:26:00 UTC window from the raw bucket's organization-trail delivery
for sandbox, filtered to the runner's `stratus-*` sessions and matching
AssumeRole calls. Collection used delivered gzip log files, not CloudTrail
event history. Delay was S3 object `LastModified` minus record `eventTime`:

| Minimum | Median | Maximum |
| ---: | ---: | ---: |
| 102 s | 253 s | 298 s |

These host-reported measurements describe delivery for this capture. They do
not measure processing or alert latency, or establish a production latency
guarantee for plan 9.2. Object keys and per-record delivery evidence remain
in the private `delivery.json` outside the repository.

**Fixtures.** The host used
[`tools/capture/collect.py`](../tools/capture/collect.py) →
[`tools/capture/sanitize.py`](../tools/capture/sanitize.py) with a private
mapping file that is never committed. The unmodified records remain outside
the repository. The two case directories under
[`tests/fixtures/cloudtrail/stratus/`](../tests/fixtures/cloudtrail/stratus/README.md)
each contain `records.json` and `meta.json` with technique/version, role,
session, collection window, record count, expected key events and the
Logging tampering rule reference. The README documents the fake identities;
offline tests check fixture privacy and metadata consistency. The existing
sanitised records were left unchanged in this round.

**Cost, duration and leftovers.** The host described cost as negligible:
a temporary trail for about 30 seconds and a few S3/CloudTrail API calls;
no Athena was used. No billed amount was measured. The Stratus command took
31 seconds; the manual denied call occurred nine seconds after it completed.
After cleanup, the host found no Stratus trails or buckets left in sandbox,
and the technique status was `COLD`. The organization trail remained logging
after the denied attempt, as noted above.
