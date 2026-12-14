# Security event lake

A detection pipeline that turns AWS CloudTrail and GuardDuty data into deduplicated, tested alerts within about 15 minutes. The data is normalised to OCSF, stored in Apache Iceberg on S3, and queried with Athena.

> Work in progress. The full design is in [`docs/plan.md`](docs/plan.md); this README will follow the structure in plan section 1 once there are results to show.

## Status

- [x] Repo skeleton, CI (lint, tests, Terraform validate and tflint)
- [x] Terraform state bootstrap (`infra/envs/bootstrap-state`)
- [x] Management stack code: region deny on both member accounts, trail/GuardDuty protections on sandbox only, CloudTrail delegation, GitHub OIDC plan role (not deployed)
- [x] GuardDuty delegation opt-in implemented; disabled by default until week 3 (D5)
- [x] Raw bucket and organization trail: code done, not deployed
- [x] Raw landing path S3 → EventBridge → SQS with DLQ and ops alarm: code done, not deployed
- [x] Normaliser mappings, receipts/rejects, golden proofs and projected Glue catalog: code complete, not deployed ([data dictionary](docs/data-dictionary.md))
- [x] Staging merge, blocking quality checks, state marker and offline proofs: code complete, not deployed; host live acceptance pending (`make merge ENV=security-live`)
- [x] Sandbox stratus-runner role: code done, not deployed
- [x] CI Terraform plan via per-account GitHub OIDC roles: code done; host deployment and PR acceptance pending
- [ ] Week 1: accounts, management deployment, platform module, raw landing, spikes, fixture inventory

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
Use `make cycle ENV=<security-live|security-replay>` for a manual run; the five-minute
schedule is enabled only in `security-live`, `make capture` reads `security-live`
raw CloudTrail logs (and `sandbox` outputs), and `make replay` writes only to
`security-replay`. See the [cycle state and audit contract](docs/data-dictionary.md#cycle-state-and-audit-rows-17).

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
| `ingestion/` | normaliser, IAM snapshot and GeoIP refresh Lambdas |
| `pipeline/` | the 5-minute cycle steps |
| `detections/` | rule YAML, SQL and fixtures |
| `transform/` | dbt models |
| `tools/` | synthetic logins, capture and replay (replay environment only) |
| `orchestration/` | Step Functions definitions and the local Airflow DAG |
| `docs/` | plan, bootstrap, ADRs, data sources, reviews |

## Test data

Rule fixtures combine Splunk Attack Data (referenced by pinned commit, not committed), our sanitised Stratus captures and synthetic scenarios. The [fixture inventory](docs/fixture-inventory.md) records source evidence and lists where synthetic data fills gaps. Synthetic scenarios run only in the replay environment or CI. Each rule's eight fixture cases run on DuckDB in `make check` and on real Athena with `make rules-athena` (see [detections/README.md](detections/README.md#harnesses)).
