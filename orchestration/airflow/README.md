# Local Airflow DAG (`daily_dbt`)

This directory contains the single local Airflow DAG required by `docs/plan.md` section 6.5 and issue #32: [`dags/daily_dbt.py`](dags/daily_dbt.py). It mirrors the success path of [`../stepfunctions/daily_dbt.asl.json.tftpl`](../stepfunctions/daily_dbt.asl.json.tftpl) (the `AuditFailure` catch state is Step Functions-only):

1. `build_dimensions` -> `BuildDimensions` (`dim_principal`, `geo_ranges`)
2. `build_enrichment_views` -> `BuildEnrichmentViews` (`v_authentication`, `v_api_activity`)
3. `build_observations` -> `BuildObservations` (`obs_principal_operation_daily`, `obs_key_location_daily`)
4. `audit_run` -> `AuditRun` (`ops.run_log` row)

## Running locally without Docker (`make dbt-local`)

Defaults to `security-replay` (never `security-live` unless `ENV=security-live` is explicitly passed):

```bash
uv sync --locked --group dbt
AWS_PROFILE=sec-security-admin AWS_REGION=us-east-1 make dbt-local ENV=security-replay
```

## Running inside Airflow Standalone

Export the target stack's Terraform outputs once (gitignored and dockerignored; no `terraform` binary is needed inside the Airflow container):

```bash
make dbt-airflow-config ENV=security-replay
AWS_PROFILE=sec-security-admin docker compose -f orchestration/airflow/docker-compose.yml up
```

Then open `http://127.0.0.1:8080` (`admin` / `${AIRFLOW_ADMIN_PASSWORD:-admin}`) and trigger `security_event_lake_daily_dbt`.

Notes:
- The UI port is bound to loopback (`127.0.0.1:8080`) so local Airflow credentials are not exposed on the network; set `AIRFLOW_ADMIN_PASSWORD` in your environment to override the default `admin` password.
- The stock `apache/airflow:2.10.5-python3.12` image runs Python 3.12 while the repository `pyproject.toml` targets `>=3.13`; `tools.dbt_daily`, `transform.handler`, `pipeline.dbt_job`, `pipeline.merge`, and `pipeline.merge_sql` avoid 3.13-only syntax so the DAG runs cleanly under Airflow 2.10.5.
- `${HOME}/.aws` is mounted read-write (`:rw`) so `aws sso` token cache refreshes persist cleanly.
- `build_dimensions` and `build_enrichment_views` hand their summaries (`rows_out`, `bytes_scanned`, `passed`) to `audit_run` via `/tmp/sec-lake-dbt/<run_id>/`, and the DAG uses `{{ data_interval_end | ds }}` so `run_date` matches the Step Functions schedule timestamp.
