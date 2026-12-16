# Local Airflow DAG (`daily_dbt`)

This directory contains the single local Airflow DAG required by `docs/plan.md` section 6.5 and issue #32: [`dags/daily_dbt.py`](dags/daily_dbt.py). It mirrors [`../stepfunctions/daily_dbt.asl.json.tftpl`](../stepfunctions/daily_dbt.asl.json.tftpl) 1-to-1:

1. `build_dimensions` -> `BuildDimensions` (`dim_principal`, `geo_ranges`)
2. `build_enrichment_views` -> `BuildEnrichmentViews` (`v_authentication`, `v_api_activity`)
3. `audit_run` -> `AuditRun` (`ops.run_log` row)

## Running locally without Docker (`make dbt-local`)

Defaults to `security-replay` (never `security-live` unless `ENV=security-live` is explicitly passed):

```bash
uv sync --locked --group dbt
AWS_PROFILE=sec-security-admin AWS_REGION=us-east-1 make dbt-local ENV=security-replay
```

## Running inside Airflow Standalone

```bash
AWS_PROFILE=sec-security-admin docker compose -f orchestration/airflow/docker-compose.yml up
```

Then open `http://localhost:8080` (`admin` / `admin`) and trigger `security_event_lake_daily_dbt`.
