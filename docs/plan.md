# Project 1: Security event lake — build plan

> Implementation plan for `01-security-event-lake.md`, following the shared stack and rules in `00-overview-and-roadmap.md` and the sources in `05-data-sources.md`. Revision 3, 2026-12-06. It replaces revision 2's coordination machinery (object manifest, writer lease, batch cursors, outbox) with a simpler design. Detections are recomputed over a rolling window, DynamoDB holds all pipeline state, and every Iceberg table has exactly one writer. Section 14 maps both Codex reviews to this revision. **[decide]** marks a choice for you; **[verify]** marks a fact to confirm against current AWS docs or pricing.

## 1. What "done" means

1. A public repo with a documented bootstrap (section 4.1). Its proof is deploying a second, disposable copy of the stack (the `replay` environment) from a clean clone.
2. Eight detections, each a YAML + SQL pair with the fixture set in section 8.2, green on DuckDB in CI and on real Athena.
3. At least 7 days of live measurement, reported with sample sizes:
   - detection latency, both for all live alerts and for the subset that arrived on time, against the spec's 15-minute target (section 9.2)
   - alerts per rule per day
   - false-positive rate, or "N/A (n = …)" if there are too few reviewed alerts
   - monthly cost
4. A README in the overview's order. Its tradeoffs section names AWS Security Lake as the managed alternative and lists the deliberate limits in section 3. Also five ADRs, a data dictionary and `docs/data-sources.md`.
5. A `platform` Terraform module the F1 project can reuse unchanged.

A missed target is reported as measured, together with its breakdown. It is not hidden by changing the definition.

**Schedule honesty.** The plan fits five weeks of steady part-time work only because of the cuts in section 10. If week 4 slips, the last two rules and the measurement week move to a sixth week. The overview's gate, not the calendar, decides when this project ends.

## 2. Decisions

| # | Decision | Choice | Why |
| --- | --- | --- | --- |
| D1 | Accounts **[decide]** | Organization with `management` (organization administration, SCPs, billing), `security` (the lake) and `sandbox` (workloads, Stratus Red Team). Fallback: two accounts. | Keeps attacks away from the lake. Setup takes about one evening, budgeted in week 1. |
| D2 | Regions | **`us-east-1` only** (chosen at bootstrap, so home region and `us-east-1` coincide), enforced by a region-deny SCP with the standard global-service exemptions. | GuardDuty detectors and exports are regional, so two regions keep that work bounded. |
| D3 | Alert channel | SNS email only; each subscriber confirms once. | Slack is cut. |
| D4 | Compaction | Athena `OPTIMIZE`/`VACUUM`, run by each table's owning job (section 5.3). | Cheaper than a Glue job at this volume. The benefit is measured, not assumed. |
| D5 | GuardDuty start | Start of week 3. | The 30-day trial then covers the rule, replay and measurement weeks. The cost is no live GuardDuty history before week 3. |
| D6 | IPv6 | No geo enrichment in v1. Location rules skip IPv6 events and count how many they skipped. | Keeps the range join simple. |
| D7 | Detection horizon | Each cycle recomputes the last **24 hours** (`H`). Data arriving later than that is re-evaluated only by an explicit `make reevaluate START= END=`. | CloudTrail is usually minutes late, so 24 hours of headroom covers normal delays at a bounded scan cost. The late-beyond-horizon count is published as a metric. |

## 3. Design (the five ADRs)

1. **ADR-1: Detection by recomputation, not watermarks.** Every cycle, each rule re-evaluates every anchor whose event time falls inside the 24-hour horizon, using all data present. The pipeline then makes its stored results match the output:
   - new occurrences are added
   - changed ones are updated (evidence grows, severity escalates)
   - occurrences inside the horizon that are no longer produced are **retracted**

   This handles late data from either direction, escalation and invalidation (such as a late login breaking an impossible-travel pair) with no cursor to lose. Because every step can be rerun, recovery is just "run the cycle again". *Limit:* data later than 24 hours needs a manual re-evaluation.
2. **ADR-2: Staging by an idempotent time-window merge, without a manifest.** The normaliser writes landing files with deterministic names into arrival-hour partitions. Each cycle merges the landing partitions from `last_successful_merge - 2h` to now into staged tables, using `MERGE … WHEN NOT MATCHED INSERT` on the natural key. Re-merging an overlap is a no-op. A file is either written or its SQS message is retried, and finally lands in a DLQ with an alarm. There is no intermediate "processing" state to get stuck in.
3. **ADR-3: DynamoDB for pipeline state, Iceberg for analytics.** These live in one DynamoDB table:
   - occurrences
   - alerts and their notification state
   - pipeline markers

   Single-item writes and small transactions keep them consistent. Iceberg `detections` and `alerts` are projections rebuilt from DynamoDB by an idempotent `MERGE`, for Athena and Grafana. A crash can make a projection stale, but it cannot make the state wrong.
4. **ADR-4: Single writer per Iceberg table.** Section 5.3 lists which job owns which table. The 5-minute cycle cannot overlap itself (section 6.4), and the daily dbt job writes only its own tables. That removes the need for a lease. Athena's optimistic commit locking still protects against bugs.
5. **ADR-5: Environments, accounts and raw layout.**
   - Live runs as one deployment. Replay, imports and synthetic data run only in a **second deployment of the same Terraform module** (`env=replay`), with its own buckets, Glue databases, DynamoDB table and SNS topic. Its IAM roles can touch only `replay` resources, so isolation is enforced, not promised.
   - CI uses a database created and dropped for each run.
   - AWS-native raw paths keep AWS's `AWSLogs/…` layout. Everything else follows the overview's `<source>/<entity>/ingest_date=` convention.
   - The spec's Glue compaction job is replaced by Athena maintenance (D4), and its per-rule watermarks by recomputation (ADR-1).

**Deliberate limits to state in the README:**

- 24-hour detection horizon
- IPv6 not geolocated
- impossible travel ignores pairs under 500 km (GeoIP city error)
- GuardDuty correlation needs an exact access-key match
- novelty rules mean "new among facts known while the event was inside the horizon"
- notifications are at least once
- flaws.cloud backfill is a stretch goal, not core

## 4. Environment

### 4.1 Bootstrap

Manual, once, documented in `docs/bootstrap.md`:

1. Create the organization and accounts, IAM Identity Center admin and root MFA, and a manual Budgets alert.
2. **Turn on the organization trail by hand on day 1**, so live history starts building. Terraform imports it later.
3. Run `make bootstrap-state`, a tiny local-state module that creates the Terraform state bucket.

Ordered applies:

| Order | Root module | Creates |
| --- | --- | --- |
| 1 | `envs/management` | SCPs, delegated administrators (CloudTrail, GuardDuty) set to `security`, GitHub OIDC plan role |
| 2 | `envs/security-live` | `platform` module plus `sec_lake` module with `env=live` (and sandbox GuardDuty membership) |
| 3 | `envs/sandbox` | the `stratus-runner` role, a scheduled "normal activity" Lambda (GuardDuty membership is managed from `security-live`) |
| 4 | `envs/security-replay` | `sec_lake` module with `env=replay` (no trail; fed by capture copies) |

Destroying and re-applying `security-replay` is the bootstrap test. It never interrupts live measurement.

### 4.2 Settings

- **Organization trail:** management events (read and write), all regions, log file validation, SSE-KMS. No data events, no Insights.
- **GuardDuty:** a detector in each enabled region, with `security` as delegated admin. Per-region export to `s3://sec-<suffix>-raw/guardduty/` with KMS. New findings export in about 5 minutes; updates every 15 minutes.
- **Terraform state:** S3 backend with native locking (`use_lockfile = true`).
- **KMS:** one customer-managed key, shared by the trail, the GuardDuty export and the lake buckets (`infra/envs/security-live/policies/guardduty-kms.json.tftpl` grants `guardduty.amazonaws.com` `kms:GenerateDataKey` scoped by `aws:SourceAccount` and `aws:SourceArn`).

## 5. Repository and conventions

### 5.1 Layout

```text
security-event-lake/
├── infra/
│   ├── modules/platform/      # budgets, Athena workgroups, KMS, run_log, OIDC roles
│   ├── modules/sec_lake/      # parameterised by env: buckets, EventBridge, SQS, Lambdas, state machines, DynamoDB, SNS, Glue
│   └── envs/{bootstrap-state,management,security-live,security-replay,sandbox}/
├── ingestion/{normaliser,iam_snapshot,geoip_refresh,sandbox_activity}/
├── tools/{synthetic_logins,capture,replay}/      # write only to the replay env
├── transform/                 # dbt: geo_ranges, dim_principal, obs_* tables, enrichment views, metrics
├── detections/
│   ├── rules/<rule_id>.yml
│   ├── sql/<rule_id>.sql
│   └── fixtures/<rule_id>/<case>/{events.jsonl,expected.yml}
├── pipeline/                  # cycle steps: guard, merge, detect, reconcile, alerts, project, notify
├── orchestration/{stepfunctions,airflow}/
├── tests/
├── dashboards/grafana/
├── docs/                      # bootstrap, data-sources, data dictionary, fixture-inventory, spikes, adr/
├── docker-compose.yml
└── Makefile
```

### 5.2 Conventions

- **Provenance.** Staged rows carry `_ingested_at` (landing write time), `_staged_at` (merge time), `_source_file`, `_run_id`, `_record_hash` and `data_origin`. Derived tables carry `_run_id`, `_built_at` and the time or date range they were computed from.
- **Bounded runs.**

| Job | Bounds |
| --- | --- |
| Normaliser backfill | `--start/--end`: raw objects whose `LastModified` is in range |
| Merge step | `--start/--end`: landing arrival-hour partitions |
| Detection cycle | `--start/--end` override the horizon (`make reevaluate`) |
| IAM snapshot | single run; history rebuilt from archived snapshots in range |
| dbt daily models | `--vars '{start: …, end: …}'` |
| Replay | capture name; always the replay env |

### 5.3 Table ownership

| Owner job | Iceberg tables it writes (including their maintenance) |
| --- | --- |
| 5-minute cycle | `api_activity`, `authentication`, `detection_finding`, `detections` (projection), `alerts` (projection), `run_log` rows for cycles |
| Daily dbt job | `geo_ranges`, `dim_principal`, `obs_principal_operation_daily`, `obs_key_location_daily`, `mart_detection_metrics` |

Nothing else writes Iceberg tables. Alert status changes go to DynamoDB, and the projection carries them over.

## 6. Data flow

### 6.1 Collect

| Source | Raw path | Path to the normaliser |
| --- | --- | --- |
| CloudTrail | `…-raw/cloudtrail/AWSLogs/<org-id>/<account>/CloudTrail/<region>/YYYY/MM/DD/*.json.gz` | S3 → EventBridge rule with a wildcard on `object.key` matching `*/CloudTrail/*` (digests sit under `CloudTrail-Digest/`) → SQS |
| GuardDuty export | `…-raw/guardduty/AWSLogs/<account>/GuardDuty/<region>/…` | same |
| IAM inventory | `…-raw/iam/inventory/ingest_date=…/<run_id>.json.gz` | daily schedule |
| GeoLite2 City and ASN (CSV) | `…-raw/geoip/<edition>/ingest_date=…/` | weekly schedule |
| Captures, synthetic, imports | replay env raw bucket only | `make replay` / `make synth` |

The Firehose fast path is cut: the export path already delivers new findings in about 5 minutes. The normaliser also rejects any `CloudTrail-Digest` key as a defence in depth.

### 6.2 Normalise (Lambda, Python + `pyarrow`)

- SQS batches with partial-batch responses, three receives, then a DLQ with an alarm.
- Each raw object produces deterministic outputs at `…-landing/<table>/arrival_date=…/arrival_hour=…/<sha256(key+etag)>.parquet` for every table it feeds. It also writes a **receipt**, `…-landing/_receipts/…/<same hash>.json`, last. The receipt records source record count, rows per output table, and rejected rows with their reasons; the rejects themselves go to `…-landing/_rejects/`.
  - The receipt is written last, so its presence means the object is complete.
  - A partially written object, where the Lambda crashed between outputs, is simply finished on retry. Any outputs that were already merged are harmless, because merges are idempotent.
- Landing tables use partition projection, so no partition discovery is needed.
- **Mapping:**
  - `event_uid = eventID`, falling back to a record hash.
  - `principal_key` is the stable identity: the role ARN for assumed roles, the user ARN for IAM users, and `root:<account>` for root. `user_known = false` when the user name is `HIDDEN_DUE_TO_SECURITY_REASONS` or missing.
  - Service-name source IPs give a null `src_ip`, with the value kept in `src_endpoint_name`. `requestParameters` and `responseElements` stay as JSON strings. `outcome` and `mfa_used` come from `ConsoleLogin` fields.
  - GuardDuty rows keep `finding_id`, `updated_at`, `account_id`, `region`, `type`, `severity`, `resource_type`, `access_key_id`, `principal_id`, `user_name`, `activity_first_seen` and `activity_last_seen`.

### 6.3 Merge (first work step of the cycle)

For each staged table, the merge source is the landing rows in arrival-hour partitions from `merged_through - 2h` to now, deduplicated by natural key with `row_number()` in an inner query. The natural keys are `event_uid`, and `(finding_id, updated_at)` for GuardDuty.

`MERGE … ON natural key WHEN NOT MATCHED THEN INSERT` sets `_staged_at = <cycle start>`. After every table succeeds, DynamoDB `merged_through = cycle start` is written. A failure leaves the marker in place, so the next cycle repeats the window.

The two-hour overlap covers a landing file written slightly after the cycle that scanned its hour. Longer outages are covered too, because the window starts from the last *successful* merge, not from the clock.

Blocking quality checks run on the merged window, and a failure stops the cycle before detection with an ops alert:

- no null `event_uid` or `event_time`
- natural-key uniqueness in the target for the touched days
- receipt totals equal staged rows for the window's receipts

### 6.4 The cycle (Step Functions, every 5 minutes)

A thin state machine of Lambda steps, each of which drives its own Athena queries in the dedicated workgroup `sec-<env>-writer`:

```text
Guard → Merge → [skip?] → Detect → Reconcile → AssignAlerts → Project → Maintain(hourly) → Notify → MarkSuccess
```

- **Guard.** An EventBridge scheduled rule invokes the starter Lambda with the event's trigger time, which the starter floors to a UTC 5-minute slot and starts `slot-YYYYMMDDTHHMMZ`, so a duplicate schedule delivery cannot start a second run. Manual triggers use the same starter with `manual-YYYYMMDDTHHMMSSZ`. If another execution of the state machine is `RUNNING`, this one exits. If any query is still `QUEUED` or `RUNNING` in the writer workgroup (for example, one orphaned by a Lambda timeout), Guard waits for it or cancels it before continuing. Nothing writes Iceberg outside this workgroup, except the daily dbt job, which writes only its own tables.
- **Skip.** Detection is skipped only if *all* of these hold:
  - no staged row has `_staged_at > last_success_staged_at`
  - the previous cycle succeeded
  - the last full evaluation is less than 1 hour old

  Merge and Notify still run. A cycle that failed after merging therefore always re-runs detection.
- **MarkSuccess** writes `last_success_staged_at` and `last_success_at`.
- The state machine has no execution timeout. Each Lambda has a 5-minute timeout, and Guard's workgroup check fences any Athena query left behind by a timed-out Lambda.

### 6.5 Enrichment and models

**Views used by rules (no dbt run per cycle):**

| View | Definition |
| --- | --- |
| `v_authentication` | `authentication` joined to `geo_ranges`: equality on the IPv4 `/16` bucket plus a range predicate on the integer address. `geo_ranges` repeats each network in every `/16` bucket it spans, so the equality join is complete. |
| `v_api_activity` | the same, adding ASN and country |

**Daily and weekly dbt** (run from a Lambda container image by the daily Step Functions job; locally from the one Airflow DAG):

| Model | Notes |
| --- | --- |
| `geo_ranges` (weekly) | Records its `geo_version`. Rules record the `geo_version` they used on each occurrence. A refresh changes results only inside the 24-hour horizon, where retraction and re-creation handle it. |
| `dim_principal` | Built from all archived IAM snapshots (not a dbt snapshot), so backfills reproduce it: `valid_from`, `valid_to`, `is_deleted`, and `principal_state_known = false` before the first snapshot. Used for context and the dashboard, not for rule logic. |
| `obs_principal_operation_daily`, `obs_key_location_daily` | Rebuilt for **every day touched by rows staged since the last build**, not just yesterday. Sets `obs_built_through` in DynamoDB after tests pass. |
| `mart_detection_metrics` | latency components, alerts per rule per day, FP counts |

## 7. Detection

### 7.1 Rule file

```yaml
id: brute_force_burst
version: 1
severity: medium              # SQL may raise per occurrence
attack: [T1110]
sql: sql/brute_force_burst.sql
lookback: 10m                 # context needed before the earliest anchor (2 * window_minutes)
lookahead: 30m                # context needed after the latest anchor
suppression: 1h
dedup_fields: [account_id, group_type, group_value]
requires_baseline: false
params: {min_failures: 10, window_minutes: 5, success_followup_minutes: 30}
allow_list: {src_ip: [], principal_key: []}
```

A JSON Schema validates every rule file in CI.

### 7.2 Evaluation contract

- The runner renders SQL with `anchor_start = now - H`, `anchor_end = now`, and context `[anchor_start - lookback, anchor_end + lookahead]`. It passes the day bounds as literal partition filters.
- The SQL returns one row per occurrence:
  - `occurrence_key` (the rule's deterministic anchor, section 7.4)
  - `anchor_time`
  - the dedup field values, `severity` and `condition_event_time`
  - `condition_staged_at` (the `_staged_at` of the evidence that completed the condition)
  - `evidence_event_uids` (capped at 50), `event_count` and `geo_version`
- `occurrence_id = sha256(rule_id, rule_version, occurrence_key)`. `dedup_key = sha256(rule_id, dedup field values)`; the account is always among the dedup fields, and the rule version is deliberately excluded so a version bump continues the same alert.
- **Baseline gating.** Rules with `requires_baseline: true` run only if `obs_built_through >= current_date - 1`. Otherwise they are skipped with an ops alert, rather than turning missing history into "unusual" alerts.

### 7.3 Occurrences, alerts and notifications (DynamoDB, one table)

| Item | Key | Main attributes |
| --- | --- | --- |
| Occurrence | `PK=OCC#<rule_id>`, `SK=<anchor_time>#<occurrence_id>` | status (`active`/`retracted`), severity, dedup_key, evidence, `alert_id`, timestamps |
| Alert | `PK=ALERT#<alert_id>` | dedup_key, status (`open`/`acknowledged`/`closed`/`false_positive`/`withdrawn`), `first_seen`, `last_seen`, `event_count`, `max_severity`, `notified_severity`, `notify_pending` (sparse GSI), `assignee`, `created_at`, `updated_at` |
| Open-alert index | GSI on `dedup_key` for alerts with status `open` or `acknowledged` | |
| Markers | `PK=STATE` | `merged_through`, `last_success_staged_at`, `last_success_at`, `obs_built_through`, `projected_through` |

**Reconcile, per rule:**

1. Upsert every produced occurrence. A changed severity or evidence updates the item, and an escalation is a change.
2. Mark `retracted` every `active` occurrence with `anchor_time` inside `[anchor_start, anchor_end]` that was not produced this time.

**AssignAlerts:** a pure Python function with Dynamo I/O around it.

1. Take active occurrences without an `alert_id`, in order of (`anchor_time`, `occurrence_id`).
2. For each occurrence *O*, find open or acknowledged alerts with the same `dedup_key` where `first_seen - suppression <= O.anchor_time <= last_seen + suppression`. This window is two-sided and based on event time. If several match, pick the one with the nearest `last_seen`.
3. If none match, create an alert with `alert_id = sha256(dedup_key, O.occurrence_id)`.
4. Write the occurrence's `alert_id` and the alert's bounds in one `TransactWriteItems` call (2 items).

Closed, false-positive and withdrawn alerts never take new occurrences; a later occurrence starts a new alert. Assignment is sticky, so a re-run continues where it stopped.

**Recompute aggregates:** for every alert touched this cycle (or with any retracted occurrence), the runner recomputes the following from its active occurrences:

- `first_seen` and `last_seen`
- `event_count`: the number of distinct evidence events
- `max_severity`
- `notify_pending`: set when `max_severity > notified_severity`

All of these are written in **the same item write**. An alert with no active occurrences becomes `withdrawn`, and no notification is sent for it.

**Notify** (every cycle, skipped or not): query the `notify_pending` GSI, publish to SNS with `alert_id` and severity, then conditionally set `notified_severity` and clear the flag. The condition is that `max_severity` has not changed in the meantime. A crash after publishing re-sends: delivery is **at least once**, and duplicates carry the same `alert_id`. A notification cannot be lost, because the need to notify is part of the alert item itself, not a separate queue.

**Project:** dump alert and occurrence items with `updated_at > projected_through - 10 min` and `MERGE` them into the Iceberg `alerts` and `detections` tables, matching on id and updating all columns. The send time, `notified_at`, is recorded on the alert item when the conditional update succeeds.

**Status changes:** `make alert-close ID=… REASON=fp` does a conditional DynamoDB update.

### 7.4 Rules

| Rule | Logic | Occurrence key |
| --- | --- | --- |
| Impossible travel | Successful logins per `principal_key`, consecutive pairs within 24 h. Fires when distance ≥ 500 km and distance ÷ gap > 900 km/h (a zero gap counts as infinite speed). Skips pairs missing geo, and pairs where both IPs share an ASN on a VPN/cloud allow-list. A late intermediate login changes which pairs are consecutive, and recomputation retracts the old pair. | ordered pair of `event_uid`s |
| Brute-force burst | **IP grouping:** failures from one `src_ip`, all users including hidden ones. **User grouping:** failures against one known `account_id + user_name`, with `user_known = false` excluded. Count over `RANGE BETWEEN INTERVAL '5' MINUTE PRECEDING AND CURRENT ROW` (confirmed in a week-1 spike). A gap `> 5` minutes since the previous failure resets the prior count so subsequent bursts cross cleanly (known limitation: an isolated stray failure within 5 minutes of both a prior crossing and a second same-second burst keeps the prior count above threshold and suppresses the second crossing). Escalates to critical when a success follows within 30 minutes of the crossing event: same IP for the IP grouping, same user for the user grouping. | grouping + `event_uid` of the **threshold-crossing failure**: the failure whose window count reaches the threshold when the previous failure's window did not |
| Unusual API call | Candidate `(principal_key, service, operation)` with no prior use in exactly `[event_time - 30d, event_time)`. Full days inside the window come from `obs_principal_operation_daily`; the two partial boundary days come from staged rows with exact timestamps. Principals with under 30 days of history get `baseline_confidence = low` and one level lower severity, except for sensitive operations. | `event_uid` of the first such call in the horizon |
| Logging tampering | Spec list plus `DeleteDetector`, including denied attempts. | `event_uid` |
| Root account use | `principal_key` starts with `root:`, minus allow-listed operations. | `event_uid` |
| Discovery burst | Per `principal_key`, ≥ 30 distinct `List*/Describe*/Get*` operations, or ≥ 20 `AccessDenied`, within 10 minutes (preceding range frame). | `event_uid` of the threshold-crossing event |
| Key used from new place | Country and ASN checked **independently**, each over the same exact 30-day window as the unusual API rule. Fires on `new_country` or `new_asn`, and the alert says which. Keys under 30 days old are low-confidence. | `event_uid` + which dimension |
| GuardDuty correlation | Only findings with `resource_type = AccessKey` and a non-null `access_key_id`. A sensitive API call with the **same account and access key** fires when it falls within `[activity_first_seen - 1h, activity_last_seen + 1h]`. The findings table is tiny, so it is read without partition pruning using `activity_last_seen >= anchor_start - 1h`. Identity fallbacks are deferred. | `finding_id` + call `event_uid` |

## 8. Testing

### 8.1 Layers

| Layer | What | Where |
| --- | --- | --- |
| Normaliser | Golden files for every mapping case; mixed objects (API calls + logins + malformed records); receipts and rejects reconcile | pytest, CI |
| Alert logic | `AssignAlerts` and aggregate recomputation as pure functions with **property tests** (`hypothesis`): applying twice changes nothing, arrival order does not change the final alerts, closure starts a new alert, retraction withdraws, escalation sets `notify_pending` | pytest, CI |
| Rules (fast) | Fixtures in DuckDB with the staged schema; Trino SQL transpiled with pinned `sqlglot` | pytest, CI |
| Rules (truth) | The same fixtures on real Athena in a per-run database `ci_<run_id>`, created and dropped by the job; its IAM role can touch only `ci_*`. **Required to merge** for PRs touching rules, views or the pipeline; nightly for all | GitHub Actions with OIDC |
| Crash and recovery | **Generic harness:** run the cycle, kill it after step *k* (every *k*), run again, and compare with an uninterrupted run (same occurrences, alerts and aggregates; notifications may be duplicated, never missing). Runs against moto + DuckDB in CI, and as a small suite on real AWS in the replay env, including a Lambda killed while its Athena query keeps running (Guard must fence it) | CI + replay env |
| dbt | Spec tests + `dbt-expectations`; `dbt build` against `ci_<run_id>` on every PR | CI |
| Replay | `make replay CAPTURE=…` into the replay env; assert the expected rules fire and no others | on demand, weekly |
| Infra | `terraform fmt -check`, `validate`, `plan`, `tflint` | CI |
| Lint | `ruff`, `sqlfluff` (Trino), JSON Schema for rules | CI |

Versions of dbt-athena, sqlglot, DuckDB and the providers are pinned.

### 8.2 Fixtures

Every rule has these fixture cases:

- `fires` and `quiet`
- `threshold_minus_1`, `threshold_exact` and `threshold_plus_1` (one occurrence, not two)
- `window_boundary`
- `late_arrival`: the completing event is staged in a later cycle
- `retraction`: a later event invalidates an earlier occurrence (where the rule can retract)

Rule-specific cases:

- Impossible travel: equal timestamps, a late intermediate login.
- Brute-force burst: hidden users, a shared IP, a success arriving in a later cycle (medium → critical, one escalation notice).
- Key used from new place: a new combination of a known country and a known ASN stays quiet.
- GuardDuty correlation: finding first or call first, with matching key ids.

`docs/fixture-inventory.md` (week 1) lists, for each rule, the exact Splunk Attack Data file, Stratus technique or synthetic scenario that feeds it, and whether its events meet the thresholds. Synthetic scenarios fill any gap, and the README says where.

**Captures.** Stratus runs in `sandbox` under the `stratus-runner` role. Its live CloudTrail produces real alerts, which are true positives. `make capture NAME= START= END= MAPPING=/private/map.json` then copies that role's records in the window into `captures/<name>/`, along with the technique and expected rules, for replay.

## 9. Operations, metrics and cost

### 9.1 Alarms

- DLQ depth > 0
- cycle failure, or no successful cycle for 20 minutes
- quality-check stop
- baseline rules skipped by gating
- `notify_pending` older than 10 minutes
- no new CloudTrail object for 30 minutes
- Athena scan near the workgroup limit

Every cycle step appends to `run_log` with its time window, rows, bytes scanned, duration and status.
Merge completion uses `step='merge'`; a subsequent marker-update failure uses
`step='merge_marker'` under the same run ID, preserving the successful merge status.

### 9.2 Latency

| Measure | Definition |
| --- | --- |
| Source delay | raw object `LastModified` − `event_time`, per evidence event |
| Pipeline delay | `notified_at` − `condition_staged_at` |
| **End-to-end** | `notified_at` − `condition_event_time` |

The README reports p50/p95 for **all live alerts** and for the **on-time subset** (`condition_staged_at - condition_event_time < 15 min`), plus the late count and rate. The endpoint is SNS publish acceptance; inbox delivery is not measured. Replay is excluded because it is a separate environment.

### 9.3 Cost

Priced from published US-East rates as of writing **[verify all]**; to be replaced by measured figures in week 2 and week 5.

| Item | Basis | Per month |
| --- | --- | --- |
| Athena, cycle | Active cycle: 3 merges + 1 quality query + 8 rule queries + 2 projection merges ≈ 14 statements. Assume half of the 288 daily cycles are active, about 2,000 statements a day at the 10 MB minimum; real scans are probably 2–3× that | $3–9 |
| Athena, other | daily dbt, maintenance, CI per-run databases, Grafana | about $1–2 |
| Step Functions (standard) | About 10 transitions per active cycle, 4 per skipped one; under 70k a month after the 4k free | about $1–2 |
| KMS | one key plus requests | about $1 |
| Secrets Manager | one secret (MaxMind) | $0.40 |
| CloudWatch | about 8 alarms plus logs | about $1 |
| DynamoDB on-demand, Lambda, SQS, S3, SNS email | portfolio volume, mostly free tier | under $1 |
| GuardDuty (after trial) | management-event analysis volume | variable; measured; `make guardduty-off` |
| Replay env | idle except during replays | close to $0 |

The fixed and predictable total is about $8–17 plus GuardDuty, against the overview's $20 Budgets alert. If the measured cost is above about $15, the levers are:

1. Fold rules that share a source into one query.
2. Run a 10-minute cycle overnight.
3. Shorten H to 12 hours.

#### Week 2 measured (`security-live`, 24 h window: 2026-12-14 02:56 UTC -> 2026-12-15 02:56 UTC)

Collected with `make measure ENV=security-live HOURS=24 PROFILE=sec-security-admin` (`tools/measure.py`; raw report committed at `docs/measurements/week2-security-live-24h.json`). At measurement time `sec-live-cycle` was already deployed with the full 12-state ASL (13 states on hourly `Maintain` slots) and 1 of 8 detection rules active; the 1-row boundary difference between `merge`/`sec-live-cycle` (`288`) and `cycle` (`287`) occurs because `cycle.audit_once` stamps `started_at = event["slot"]` (floored to `:55`), whereas Step Functions `startDate` and `merge` stamp wall-clock `now()` (~`:58` after schedule jitter). Note that `run_log`'s `cycle.bytes_scanned` copies the `merge` step total (excluding `detect`, `reconcile`, and `project` queries), so full Athena writer usage is measured directly from the `sec-live-writer` workgroup below.

| `run_log` step | Runs (ok/skip/fail) | p50 duration | p95 duration | Max duration | Mean `bytes_scanned` | Notes |
| --- | --- | --- | --- | --- | --- | --- |
| `cycle` (active) | 287 (287/0/0) | 38.0 s (`38,041 ms`) | 49.0 s (`48,956 ms`) | 60.0 s (`59,950 ms`) | 18.9 MiB (merge-only) | 0 skipped cycles (`rows_out` = 364,323 across 24 h) |
| `merge` | 288 (288/0/0) | 28.4 s (`28,422 ms`) | 33.2 s (`33,152 ms`) | 41.0 s (`40,988 ms`) | 18.9 MiB | 10,968,855 rows in -> 365,460 staged rows out |
| `project` | 3 (3/0/0) | 5.7 s (`5,707 ms`) | 5.8 s (`5,822 ms`) | 5.8 s (`5,822 ms`) | 1.5 KiB | ran only on cycles with queued state changes |

| Item | Plan estimate (9.3) | Week 2 measured | Projected 30d & comparison |
| --- | --- | --- | --- |
| Athena writer (`sec-live-writer`) | ~14 stmts/active cycle, 50% active (~2,000 stmts/day); **$3–9/mo** cycle (+ $1–2 other) | **5,317 stmts/day** (~18.5/cycle, 100% active); **5.38 GiB/day** raw (1.04 MiB/query mean); **51.94 GiB/day** billed at 10 MiB floor | **$7.61/mo** (1.52 TiB/30d at $5/TiB) — covers all writer-workgroup statements (combining `Athena, cycle` and writer-side `Athena, other`); within estimate despite 2.66× more queries (0 skipped cycles; 6 quality checks + audit writes per cycle). Adding 7 more rule queries in Weeks 3–4 at 288 active cycles/day adds 2,016 queries/day × 10 MiB × 30 = **+$2.88/mo** (0.577 TiB × $5/TiB), motivating lever 1 or 2 |
| Step Functions (`sec-live-cycle`) | ~10 transitions active / 4 skipped, <70k/mo; **$1–2/mo** | **288 executions** in 24 h (100% `SUCCEEDED`, active share `1.0`); **12.08 mean** (p50 12, p95/max 13) over 50 sampled runs | **$2.51/mo** with 4,000/mo free tier (**$2.61/mo** without, since AWS's 4,000 free transitions are shared account-wide with `sec-replay-cycle`; 104,371 transitions/mo at 288/day) — ~$0.51–0.61/mo above estimate because 100% of cycles ran active (`Maintain?` + `Choice` states) |
| Cycle wall-clock latency | < 300 s (5 min slot) | p50 **38.0 s**, p95 **49.0 s**, max **60.0 s** | Safely ~5× below the 5-minute slot interval, with `merge` accounting for ~74% of active cycle time |

## 10. Week-by-week plan

**Cut from the specs up front:** Slack, the Firehose fast path, the flaws.cloud importer (becomes a stretch goal), the Glue compaction job, GuardDuty identity fallbacks, and any Grafana beyond five panels. `checkov` is dropped. There is one Airflow DAG.

### Week 1: foundations

- Bootstrap steps 1–3 (organization trail live on day 1), `envs/management`, the `platform` module, raw bucket, EventBridge → SQS, normaliser skeleton, CI with lint and Terraform checks.
- Two spikes, half a day each, written up in `docs/spikes.md`:
  - Athena Iceberg `MERGE` from a landing table plus a `RANGE` interval window
  - Stratus tampering events, and a denied attempt against the org trail, showing up in CloudTrail with error codes
- Fixture inventory.

Acceptance:

- CloudTrail objects from both member accounts reach the queue; digests do not.
- Both spikes are answered.
- The inventory covers all eight rules.

### Week 2: one rule end to end

- Normaliser complete (receipts, rejects), merge step with quality checks.
- Cycle state machine with Guard and skip, detect/reconcile/assign/notify/project.
- `AssignAlerts` property tests; **logging tampering** to email.
- Deploy `security-replay`, which doubles as the first bootstrap test.
- First cost and duration measurements.

Acceptance:

- A Stratus tampering run produces one alert and at least one email.
- Re-running cycles over the same window changes no occurrence or alert.
- The crash harness passes for every step on moto + DuckDB.
- A replay of the capture produces the alert in the replay env and nothing in live.

### Week 3: authentication rules and enrichment

- GuardDuty on (D5); IAM snapshot, `dim_principal`; GeoIP and `geo_ranges`, enrichment views.
- Synthetic logins (replay env only).
- Rules: root use, brute-force burst, impossible travel.
- Daily dbt job plus the Airflow DAG; `dbt build` in CI.

Acceptance:

- Full fixture sets for four rules are green on DuckDB and Athena.
- A late success escalates a brute-force alert with exactly one escalation notice in a crash-free run.
- A new IP is enriched in the cycle it appears.

### Week 4: baseline and correlation rules

- `obs_*` tables with touched-day rebuild and gating.
- Rules: unusual API call, discovery burst, key used from new place, GuardDuty correlation.
- Stratus capture set and replay assertions; real-AWS recovery suite in the replay env (including the orphaned-query fence); maintenance step with before and after numbers.
- **Live measurement starts at the end of the week.** Official `T0`: `2026-12-24T05:13:03.975131+00:00` (`docs/measurements/week4-live-readiness.json`, captured with `make readiness ENV=security-live`: all 8/8 rules active with 0 skipped, `obs_built_through=2026-12-23`, `daily_dbt` `SUCCEEDED`, 0 DLQ messages, 13/13 CloudWatch alarms `OK`, all live and sandbox schedules `ENABLED`, 36 `sec-sandbox-normal-activity` rows in `sec_live_staged.api_activity`).

Acceptance:

- All eight rules are green on both engines.
- The recovery suite passes.
- Gating skips baseline rules when `obs_built_through` is stale.
- All 8 rules enabled and evaluating in live (verified in `sec-live-cycle` `manual-20261224T050935Z`).

### Week 5: measure and document

- At least 7 days of live data: latency (9.2), alerts per rule per day, FP review of every alert, measured cost.
- Grafana (up to five panels).
- Destroy and re-apply `security-replay` from a clean clone.
- README, diagram, GIF, ADRs, data dictionary, data sources.

Acceptance: the gate checklist (section 12).

**If behind at the end of week 3:** move key used from new place and GuardDuty correlation to week 5, and shift measurement and documentation to week 6. Never cut fixtures, crash tests or the measurement period.

**Baselines on live data:** collection starts on day 1, so the 30-day rules have about 4 weeks of history at measurement. Their low-confidence share is reported.

## 11. Risks

| Risk | Mitigation |
| --- | --- |
| Too little live activity for honest FP numbers | "Normal activity" Lambda in `sandbox`; FP reported with counts, or N/A |
| Trino and DuckDB disagree | Athena run required to merge rule changes; documented SQL subset |
| Recompute cost grows with data | 24-hour horizon, partition bounds, skip-when-idle; levers in 9.3 |
| A cycle runs past 5 minutes | Guard skips the next slot; durations in `run_log`; fold rules |
| Orphaned Athena writes | Dedicated writer workgroup, fenced by Guard; tested in the replay env |
| Small files, metadata growth | Hourly or daily maintenance by the table owner (`cycle_maintain` for cycle tables, `dbt_maintain` for dbt curated tables; maintenance `bytes_scanned` recorded only on those rows, not double-counted in `cycle` or `daily_dbt`); `ALTER TABLE ... SET TBLPROPERTIES` with verified Athena Engine 3 properties (`vacuum_max_snapshot_age_seconds`, `vacuum_min_snapshots_to_keep`, `vacuum_max_metadata_files_to_keep`, `optimize_rewrite_data_file_threshold`, `optimize_rewrite_delete_file_threshold`), `OPTIMIZE ... REWRITE DATA USING BIN_PACK` and `VACUUM` with unquoted `db.table`. Measured in `docs/measurements/week4-maintenance-before-after.json` (steady-state `api_activity` vacuum ~162s means `run_log` vacuum occasionally defers cleanly to the next hour under the 300s Lambda timeout / 60s reserve). |
| Fixtures do not meet thresholds | Week-1 inventory; synthetic gaps disclosed |
| Stratus leftovers | `stratus cleanup`; sandbox only; SCPs; check Budgets after sessions |
| Licence terms | Commit only generated or licence-compatible fixtures; scripts download the rest |

## 12. Gate checklist

See the [gate evidence and resume bullet](gate-checklist.md) for prior runs and owner decisions.

- [x] Repo public; CI green, including the Athena rule job and `dbt build`
- [ ] Bootstrap documented. Clean-clone `security-replay` destroy and re-apply (#45) skipped by owner decision.
- [x] 8 rules with full fixture sets on both engines
- [x] Alert property tests and crash harness green (CI and replay env)
- [ ] Seven-day live evaluation (#43) skipped by owner decision. Partial latency and cost samples only. Full-week all-live and on-time latency, daily rule counts and false-positive review remain open.
- [x] README with deliberate limits and the Security Lake comparison; diagram, GIF, 5 ADRs, data dictionary, data sources
- [x] `platform` module reusable
- [x] GuardDuty budgeted or off; Budgets alert active
- [x] Resume bullet written with measured numbers

## 13. Requirement coverage

| Requirement (source) | Where | Checked by |
| --- | --- | --- |
| Deduplicated alerts within 15 min (spec) | 6.4, 7.3, 9.2 | measurement; property tests |
| Sources: CloudTrail, GuardDuty, IAM, GeoIP, Stratus, synthetic (spec) | 6.1, 6.2, 8.2 | weeks 1–3 acceptance |
| OCSF staged tables (spec) | 6.2, 6.3 | golden files, dbt tests |
| Rule registry YAML, 8 rules (spec) | 7.1, 7.4 | fixture suites |
| Watermarks and late data (spec) | ADR-1 (recompute replaces watermarks), D7 | `late_arrival`, `retraction` fixtures |
| Baselines (spec) | 6.5, 7.2, 7.4 | baseline fixtures, gating test |
| Alert hygiene and lifecycle (spec) | 7.3 | property tests |
| Tests, replay, metrics (spec) | 8, 9 | CI, replay env |
| Bronze/silver/gold, metadata columns (overview) | ADR-5, 5.2, 6 | data dictionary |
| Idempotent, bounded jobs (overview) | 5.2, 6.3, 7.3 | re-run and crash tests |
| Secrets Manager, least privilege per job (overview) | 4.2, 5.3, 8.1 | IAM review |
| Cost guardrails (overview) | 9.3 | Budgets, workgroup limits |
| CI with OIDC: ruff, pytest, sqlfluff, terraform, `dbt build` (overview) | 8.1 | CI |
| Airflow locally, Step Functions deployed (overview) | 6.4, 6.5 | DAG runs locally |
| README order, ADRs, layout (overview) | 1, 3, 5.1 | gate |
| Live-first sources; archives for tests; early collection; licences (data sources) | 4.1, 8.2; flaws.cloud deferred (deviation) | `docs/data-sources.md` |
| Security Lake named as the alternative (spec) | 1 | README |

## 14. Review findings and how revision 3 addresses them

Review 1's findings are carried forward through review 2's status table. Review 2's new findings:

| # | Review 2 finding | Revision 3 |
| --- | --- | --- |
| 1 | Manifest `processing` state can strand objects | Manifest removed. An object is written (with its receipt last) or retried, then sent to the DLQ (ADR-2, 6.2) |
| 2 | Batch ownership and recovery incomplete; skip blocks recovery; GSI and transaction limits | Batches removed. Time-window merge from the last successful marker; skip requires a successful previous cycle and no newly staged data; no GSI-driven claims; transactions are 2 items (6.3, 6.4) |
| 3 | Lease expiry allows overlapping writers | Lease removed. One execution per slot, skip if one is running, writer-workgroup fence for orphaned queries, one writer per table (ADR-4, 6.4) |
| 4 | Insert-only detections block escalation and invalidation | Occurrences are upserted and retracted on every recompute (ADR-1, 7.3) |
| 5 | Outbox gap between alert merge and enqueue | Outbox removed. `notify_pending` is set in the same item write as the alert aggregates (7.3) |
| 6 | Suppression one-sided; generation and order ambiguous; key scoping | Two-sided event-time window, deterministic order, alert id from its first occurrence, account in every dedup key, version policy (7.2, 7.3) |
| 7 | Affected-window coverage; GuardDuty interval lookup; sliding-window anchors | Whole-horizon recompute with per-rule lookback and lookahead; explicit GuardDuty interval predicate; threshold-crossing anchors (7.2, 7.4) |
| 8 | Baselines inexact and not updated for late data | Exact `[t - 30d, t)`; touched-day rebuild; freshness gating; novelty semantics stated (6.5, 7.4) |
| 9 | Manifest cannot represent multi-table outputs; self-referential counts | Per-object receipts with per-table counts and rejects, reconciled against staged rows (6.2, 6.3) |
| 10 | Namespace isolation not enforced | Replay is a separate deployment with IAM limited to its own resources; per-run CI databases; captures labelled by the Stratus role (ADR-5, 8) |
| 11 | Mutable enrichment; `/16` join; GuardDuty fallback | `geo_version` recorded; ranges replicated per `/16`; exact key match only, fallbacks deferred (6.5, 7.4) |
| 12 | Tests do not prove guarantees; exactly-once claims | At-least-once stated; generic kill-at-every-step harness; orphaned-query test on real AWS; `threshold_plus_1` added; bootstrap tested on the replay env (8, 10) |
| 13 | Cost omits work and fixed charges | Itemized, with fixed charges and an explicit statement count; measured in weeks 2 and 5 (9.3) |
| 14 | Over-engineered for five weeks | Coordination layer removed; cuts listed; explicit slip rule to a sixth week (1, 10) |
| 15 | Rule deviations and latency exclusions | 500 km limit stated as a limitation; zero-gap rule reconciled; latency reported for all live alerts and the on-time subset, with condition time and staged time recorded separately (7.4, 9.2) |
