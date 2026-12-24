"""Local Airflow DAG mirroring the success path of daily_dbt.asl.json.tftpl (#32).

Defaults to security-replay via SEC_LAKE_DBT_ENV (never touches security-live unprompted).
Pure step specifications (`DAILY_DBT_STEPS`, `build_dbt_command`) import without Airflow
installed so CI can verify parity with the Step Functions success-path states.
"""

from __future__ import annotations

import os
from datetime import datetime, timedelta
from typing import Any

DAG_ID = "security_event_lake_daily_dbt"
SCHEDULE = "0 5 * * *"
START_DATE = datetime(2026, 12, 1)
VALID_ENVS = frozenset({"security-replay", "security-live"})

# Mirrors the success-path states of orchestration/stepfunctions/daily_dbt.asl.json.tftpl.
# (Failure auditing via AuditFailure is Step Functions-only.)
DAILY_DBT_STEPS: tuple[dict[str, Any], ...] = (
    {
        "task_id": "build_dimensions",
        "asl_state": "BuildDimensions",
        "step": "build",
        "select": ("dim_principal", "geo_ranges"),
    },
    {
        "task_id": "build_enrichment_views",
        "asl_state": "BuildEnrichmentViews",
        "step": "build",
        "select": ("v_authentication", "v_api_activity"),
    },
    {
        "task_id": "build_observations",
        "asl_state": "BuildObservations",
        "step": "build",
        "select": ("obs_principal_operation_daily", "obs_key_location_daily"),
    },
    {
        "task_id": "maintain_curated",
        "asl_state": "MaintainCurated",
        "step": "maintain",
        "select": (),
    },
    {
        "task_id": "audit_run",
        "asl_state": "AuditRun",
        "step": "audit",
        "select": (),
    },
)


def resolve_env(raw_env: str | None = None) -> str:
    env = raw_env or os.environ.get("SEC_LAKE_DBT_ENV", "security-replay")
    if env not in VALID_ENVS:
        raise ValueError(f"SEC_LAKE_DBT_ENV must be one of {sorted(VALID_ENVS)}, got {env!r}")
    return env


def build_dbt_command(
    step_spec: dict[str, Any],
    *,
    env: str | None = None,
    ds: str = "{{ data_interval_end | ds }}",
    run_id: str = "airflow-{{ run_id | replace('+', '_') }}",
    started_at: str = (
        "{{ dag_run.start_date.isoformat() "
        "if dag_run and dag_run.start_date else data_interval_end.isoformat() }}"
    ),
    state_dir: str = (
        "/tmp/sec-lake-dbt/{{ run_id | replace('+', '_') }}"  # noqa: S108 -- Airflow scratch path
    ),
) -> list[str]:
    """Return the argv list for tools.dbt_daily for one mirroring DAG task."""
    target_env = resolve_env(env)
    step = step_spec["step"]
    common = [
        "python3",
        "-m",
        "tools.dbt_daily",
        "--env",
        target_env,
        "--step",
        step,
        "--run-date",
        ds,
        "--run-id",
        run_id,
        "--started-at",
        started_at,
        "--state-dir",
        state_dir,
    ]
    if step != "build":
        return common
    return [*common, "--select", *step_spec["select"]]


try:  # Optional local orchestrator; repo CI runs without apache-airflow installed.
    from airflow import DAG
    from airflow.operators.bash import BashOperator
except ImportError:  # pragma: no cover -- exercised in local Airflow container only
    DAG = None  # type: ignore[assignment,misc]
    BashOperator = None  # type: ignore[assignment,misc]


if DAG is not None and BashOperator is not None:
    import shlex  # pragma: no cover

    default_args = {
        "owner": "security-event-lake",
        "depends_on_past": False,
        "retries": 2,
        "retry_delay": timedelta(minutes=2),
    }

    with DAG(
        dag_id=DAG_ID,
        description="Local Airflow mirror of the daily Step Functions dbt state machine.",
        schedule=SCHEDULE,
        start_date=START_DATE,
        catchup=False,
        max_active_runs=1,
        default_args=default_args,
        tags=["security-event-lake", "dbt", "daily"],
    ) as dag:
        repo_dir = os.environ.get("SEC_LAKE_REPO_DIR", "/opt/security-event-lake")
        tasks = []
        for spec in DAILY_DBT_STEPS:
            cmd = " ".join(shlex.quote(part) for part in build_dbt_command(spec))
            tasks.append(
                BashOperator(
                    task_id=spec["task_id"],
                    bash_command=f"cd {shlex.quote(repo_dir)} && {cmd}",
                )
            )
        for upstream, downstream in zip(tasks, tasks[1:], strict=False):
            upstream >> downstream
