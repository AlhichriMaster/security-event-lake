# Security event lake

A detection pipeline that turns AWS CloudTrail and GuardDuty data into deduplicated, tested alerts within about 15 minutes. The data is normalised to OCSF, stored in Apache Iceberg on S3, and queried with Athena.

> Work in progress (Weeks 1–4 complete, live in `security-live` and `security-replay`; 7-day live measurement running since `2026-12-24T05:13:03Z`). The full design is in [`docs/plan.md`](docs/plan.md); this README will expand to the full section 1 layout once Week 5 live measurements and docs are complete.

## Status

- [x] **Week 1 — Foundations**: multi-account bootstrap, `management` stack (SCPs, CloudTrail delegation, GitHub OIDC roles), `platform` module (KMS, Athena workgroups, `run_log`, Budgets), raw bucket + organization trail + EventBridge -> SQS landing, Athena/Stratus spikes, and fixture inventory
- [x] **Week 2 — One rule end to end**: normaliser receipts/rejects, staging `MERGE` + blocking checks, 5-minute Step Functions cycle with Guard + skip logic, `detect`/`reconcile` (`logging_tampering` rule on DuckDB + Athena), alert grouping/dedup + SNS email notifications, Iceberg `detections`/`alerts` projection, `security-replay` deployment + capture/replay harness, `moto` + DuckDB crash-and-recovery harness (`tests/test_crash_recovery.py`), and first live cost/duration measurements
- [x] **Week 3 — Authentication rules & enrichment**: GuardDuty delegation + S3 export, IAM inventory snapshot + SCD2 `dim_principal`, MaxMind GeoLite2 refresh + `/16` `geo_ranges` + `v_authentication`/`v_api_activity` enrichment views, replay-only synthetic logins generator, rules (`root_account_use`, `brute_force_burst` with late-success escalation, `impossible_travel`), daily `dbt` container Lambda + Step Functions job, local Airflow DAG, and `dbt-ci` workflow
- [x] **Week 4 — Baseline & correlation rules**: touched-day `obs_principal_operation_daily` and `obs_key_location_daily` baselines with staleness gating, remaining rules (`unusual_api_call`, `discovery_burst`, `key_used_from_new_place`, `guardduty_correlation`), Stratus capture set + replay assertions, real-AWS recovery suite (including orphaned-query fence), owner-scoped Iceberg `OPTIMIZE`/`VACUUM` maintenance + before/after measurements, `sandbox` normal-activity Lambda, `geo_ranges` partition pruning + `make readiness`, and live measurement started (`T0 = 2026-12-24T05:13:03Z`, 8/8 rules live)
- [ ] **Week 5 — Measure & document**: 7-day live evaluation, Grafana dashboards, clean `security-replay` rebuild test, ADRs, and final gate documentation

### Week 2 live snapshot (`security-live`, 24 h)

Measured with `make measure ENV=security-live HOURS=24` (raw report in [`docs/measurements/week2-security-live-24h.json`](docs/measurements/week2-security-live-24h.json), full breakdown and comparison in [`docs/plan.md`](docs/plan.md#93-cost)):

- **Active cycle latency**: p50 **38.0 s**, p95 **49.0 s**, max **60.0 s** across 287 active cycles (`merge` accounts for ~74% of cycle time; 0 failures).
- **Athena writer (`sec-live-writer`)**: 5,317 statements/day (1.04 MiB/query mean; 51.94 GiB/day billed at the 10 MiB minimum) -> **$7.61/mo** projected (within the $3–9/mo estimate).
- **Step Functions (`sec-live-cycle`)**: 288 executions/day at 12.08 mean transitions -> **$2.51/mo** with 4,000/mo free tier (**$2.61/mo** without, shared account-wide).

### Week 4 live readiness & maintenance (`security-live`)

- **Iceberg maintenance** ([`docs/measurements/week4-maintenance-before-after.json`](docs/measurements/week4-maintenance-before-after.json), `make maintain-measure ENV=security-live`):
  - `api_activity`: **2,939 -> 11** data files (**-99.6%**)
  - `run_log`: **5,902 -> 13** data files (**-99.8%**); `run_log_7d_summary`: **-94.1%** scan bytes (`650,878 -> 38,258`) and **-77.1%** engine time (`3,310 -> 758 ms`)
- **Live measurement start (`T0 = 2026-12-24T05:13:03Z`)** ([`docs/measurements/week4-live-readiness.json`](docs/measurements/week4-live-readiness.json), `make readiness ENV=security-live`):
  - **8/8 detection rules** actively evaluating (`skipped_rules: []`, `missing_rules: []`)
  - `obs_built_through = 2026-12-23` (`obs_build_status = ready`)
  - `daily_dbt` succeeded (`geo_ranges` partition-pruned to `ingest_date=2026-12-23`, **~805 MiB** dimensions scan vs >5 GiB pre-deploy failure)
  - **13/13** CloudWatch alarms `OK`, DLQ `0/0`, all live and `sandbox` normal-activity schedules `ENABLED` (36 `sec-sandbox-normal-activity` events observed in `sec_live_staged.api_activity`)

## Getting started

1. Follow [`docs/bootstrap.md`](docs/bootstrap.md): accounts, access, budget, day-1 trail, state bucket.
2. `uv sync` then `make check` runs everything CI runs.
3. `make plan ENV=<management|security-live|security-replay|sandbox>`, then `make apply ENV=…`.

Before deploying `security-live` or `security-replay`, the host must check
`aws lambda get-account-settings`: both `merge` and `project` reserve 1
concurrent execution per environment (4 reserved in total when both stacks
share the security account), so the account's Lambda concurrency quota must
be at least 14 to leave 10 unreserved. The cycle Guard provides the writer fence.

The five-minute standard Step Functions cycle is implemented for `security-live`
and `security-replay`, with a slot-naming starter, Guard, merge, skip logic and
forward-only success markers. Guard fences old writer queries and exits successfully
when busy. Retries preserve Guard's admission decision and do not duplicate cycle
audits. The 20-minute no-success alarm watches MarkSuccess's `CycleSucceeded` metric,
so busy exits cannot hide a stalled cycle.
Use `make cycle ENV=<security-live|security-replay>` for a manual cycle run, `make dbt-daily ENV=<security-live|security-replay>` for the daily dbt job (dimensions, enrichment views, touched-day baselines, and dbt-owned maintenance), `make maintain ENV=<security-live|security-replay>` / `make maintain-measure ENV=<security-live|security-replay>` for owner-scoped Iceberg maintenance, `make readiness ENV=security-live` to verify live measurement preconditions, `make recovery` for the real-AWS recovery suite in `security-replay`, and `make measure ENV=<security-live|security-replay> [HOURS=24]` to inspect `run_log` durations, Athena bytes scanned, and Step Functions transitions; the five-minute
schedule is enabled only in `security-live`, `make capture` reads `security-live`
raw CloudTrail logs (and `sandbox` outputs), `make replay` and `make synthetic-logins` write only to
`security-replay`, and `make iam-snapshot` / `make geoip-refresh` invoke the live enrichment refresh Lambdas.
In `sandbox`, a scheduled normal-activity Lambda (`sec-sandbox-normal-activity-schedule`, every 15 minutes) generates low-volume read-only API calls for realistic live baselines.
See the [cycle state and audit contract](docs/data-dictionary.md#cycle-state-and-audit-rows-17). The `moto` + DuckDB harness (`tests/test_crash_recovery.py`) verifies convergence and at-least-once notification bounds after kills at every cycle step.

Detect and Reconcile run every rule over the last 24 hours on each full cycle
and make the stored occurrences match: new ones are created, changed ones
updated, and ones no longer produced are retracted. To add a rule, put
`detections/rules/<id>.yaml` and `detections/sql/<id>.sql` side by side (see
[detections/README.md](detections/README.md)); CI validates the YAML against
`detections/rule.schema.json` and renders the SQL. See the
[occurrence contract](docs/data-dictionary.md#detection-occurrences-18).
Occurrences are grouped into alerts by dedup key and the rule's suppression
window, and alerts are emailed through SNS at least once per severity increase;
`make alert-close`/`make alert-ack` change an alert's status (see
[alerts](docs/data-dictionary.md#alerts-and-notifications-19)). Every change to
an occurrence or alert is projected into the Iceberg tables `detections` and
`alerts` by an idempotent `MERGE` each cycle, for Athena and Grafana (see
[projection](docs/data-dictionary.md#projection-iceberg-detections-and-alerts-20)).

## Layout

| Path | Contents |
| --- | --- |
| `infra/` | Terraform: `modules/platform` (reusable), `modules/sec_lake`, one root module per environment |
| `ingestion/` | normaliser, IAM snapshot, GeoIP refresh and `sandbox` normal-activity Lambdas |
| `pipeline/` | the 5-minute cycle, maintenance and daily dbt orchestration steps |
| `detections/` | rule YAML, SQL and fixtures (8 rules) |
| `transform/` | dbt models (`dim_principal`, `geo_ranges`, enrichment views, `obs_*` baselines) |
| `tools/` | host CLIs (`merge`, `cycle`, `alerts`, `project`, `measure`, `maintain`, `readiness`, `dbt_daily`, `iam_snapshot`, `geoip_refresh`), `capture`, `replay`, `recovery`, `synthetic_logins`, fixture and Athena harnesses |
| `orchestration/` | Step Functions definitions and the local Airflow DAG |
| `docs/` | plan, bootstrap, data dictionary, fixture inventory, measurements, ADRs, data sources, reviews |

## Test data

Rule fixtures combine Splunk Attack Data (referenced by pinned commit, not committed), our sanitised Stratus captures and synthetic scenarios. The [fixture inventory](docs/fixture-inventory.md) records source evidence and lists where synthetic data fills gaps. Synthetic scenarios run only in the replay environment or CI. Each rule's eight fixture cases run on DuckDB in `make check` and on real Athena with `make rules-athena` (see [detections/README.md](detections/README.md#harnesses)); `make dbt-ci` runs `dbt build` against a throwaway Glue database on Athena.
