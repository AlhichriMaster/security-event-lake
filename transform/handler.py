"""Container Lambda handler and shared dbt runner helpers for the daily dbt job (#32)."""

from __future__ import annotations

import json
import logging
import multiprocessing
import multiprocessing.context as mp_context
import os
import re
import shutil
import threading
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import yaml

from pipeline import merge
from pipeline.dbt_job import _validate_vars
from pipeline.merge_sql import run_log_sql

LOG = logging.getLogger(__name__)
LOG.setLevel(logging.INFO)

DEFAULT_PROJECT_DIR = Path(__file__).resolve().parent
PROFILES_DIR = Path("/tmp/dbt-profiles")  # noqa: S108 -- AWS Lambda writable path
TARGET_DIR = Path("/tmp/dbt-target")  # noqa: S108 -- AWS Lambda writable path
LOG_DIR = Path("/tmp/dbt-logs")  # noqa: S108 -- AWS Lambda writable path

SELECTOR_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}$")
ALLOWED_STEPS = frozenset({"build", "test", "audit"})


class DbtJobError(RuntimeError):
    """Raised when dbt CLI execution or argument validation fails."""


@dataclass(frozen=True)
class Config:
    workgroup: str
    platform_bucket: str
    landing_db: str
    staged_db: str
    curated_db: str
    run_log_table: str
    env_name: str = "replay"
    region_name: str = "us-east-1"
    project_dir: Path = DEFAULT_PROJECT_DIR
    profiles_dir: Path = PROFILES_DIR
    target_path: Path = TARGET_DIR
    log_path: Path = LOG_DIR

    @property
    def target_name(self) -> str:
        return "live" if self.env_name == "live" else "replay"


def validate_select(select: Any) -> list[str]:
    if not isinstance(select, list) or not select:
        raise ValueError("select must be a non-empty list of model names")
    cleaned: list[str] = []
    for item in select:
        if not isinstance(item, str) or not SELECTOR_RE.fullmatch(item):
            raise ValueError(f"invalid dbt selector: {item!r}")
        cleaned.append(item)
    return cleaned


def build_profile_dict(
    *,
    target_name: str,
    schema: str,
    workgroup: str,
    s3_staging_dir: str,
    s3_data_dir: str,
    region_name: str = "us-east-1",
    aws_profile_name: str | None = None,
    threads: int = 2,
    s3_tmp_table_dir: str | None = None,
) -> dict[str, Any]:
    """Build a dbt-athena profiles.yml payload for local, CI, or Lambda targets."""
    output: dict[str, Any] = {
        "type": "athena",
        "database": "awsdatacatalog",
        "schema": schema,
        "work_group": workgroup,
        "s3_staging_dir": s3_staging_dir,
        "s3_data_dir": s3_data_dir,
        "s3_data_naming": "schema_table_unique",
        "region_name": region_name,
        "threads": threads,
        "num_retries": 5,
    }
    if s3_tmp_table_dir:
        output["s3_tmp_table_dir"] = s3_tmp_table_dir
    if aws_profile_name:
        output["aws_profile_name"] = aws_profile_name
    return {
        "security_event_lake": {
            "target": target_name,
            "outputs": {target_name: output},
        }
    }


def write_profiles(profiles_dir: Path, payload: dict[str, Any]) -> Path:
    profiles_dir.mkdir(parents=True, exist_ok=True)
    path = profiles_dir / "profiles.yml"
    path.write_text(yaml.safe_dump(payload, sort_keys=False), encoding="utf-8")
    return path


def _clean_dirs(*dirs: Path) -> None:
    for directory in dirs:
        shutil.rmtree(directory, ignore_errors=True)
        directory.mkdir(parents=True, exist_ok=True)


def _summarize_run_results(target_path: Path) -> dict[str, Any]:
    results_file = target_path / "run_results.json"
    if not results_file.is_file():
        return {"nodes": 0, "passed": 0, "failed": 0, "elapsed_s": 0.0, "statuses": {}}
    raw = json.loads(results_file.read_text(encoding="utf-8"))
    results = raw.get("results", [])
    statuses: dict[str, str] = {}
    passed = 0
    failed = 0
    for item in results:
        uid = item.get("unique_id", "unknown")
        status = item.get("status", "unknown")
        statuses[uid] = status
        if status in {"success", "pass"}:
            passed += 1
        elif status not in {"skipped"}:
            failed += 1
    return {
        "nodes": len(results),
        "passed": passed,
        "failed": failed,
        "elapsed_s": round(float(raw.get("elapsed_time", 0.0)), 3),
        "statuses": statuses,
    }


def _ensure_lambda_mp_locks() -> None:
    """Fall back to thread locks when /dev/shm POSIX semaphores are unavailable (AWS Lambda)."""
    try:
        probe = multiprocessing.get_context("spawn").Lock()
    except OSError:
        mp_context.BaseContext.Lock = lambda self: threading.Lock()  # type: ignore[method-assign]
        mp_context.BaseContext.RLock = lambda self: threading.RLock()  # type: ignore[method-assign]
    else:
        del probe


def _default_dbt_invoke(args: list[str]) -> tuple[bool, Any]:
    _ensure_lambda_mp_locks()
    from dbt.cli.main import dbtRunner  # noqa: PLC0415

    res = dbtRunner().invoke(args)
    return bool(res.success), res.exception


def run_dbt_step(
    event: dict[str, Any],
    *,
    config: Config,
    invoke: Any = None,
) -> dict[str, Any]:
    step = event.get("step")
    if step not in {"build", "test"}:
        raise ValueError(f"unsupported dbt execution step: {step!r}")
    select = validate_select(event.get("select"))
    dbt_vars = _validate_vars(event.get("vars"))
    merged_vars = {
        "landing_database": config.landing_db,
        "staged_database": config.staged_db,
        "curated_database": config.curated_db,
        **dbt_vars,
    }

    _clean_dirs(config.target_path, config.log_path)
    profile = build_profile_dict(
        target_name=config.target_name,
        schema=config.curated_db,
        workgroup=config.workgroup,
        s3_staging_dir=f"s3://{config.platform_bucket}/athena-results/dbt/",
        s3_data_dir=f"s3://{config.platform_bucket}/warehouse/",
        region_name=config.region_name,
        s3_tmp_table_dir=f"s3://{config.platform_bucket}/athena-results/dbt/tmp/",
    )
    write_profiles(config.profiles_dir, profile)

    args = [
        step,
        "--project-dir",
        str(config.project_dir),
        "--profiles-dir",
        str(config.profiles_dir),
        "--target-path",
        str(config.target_path),
        "--log-path",
        str(config.log_path),
        "--target",
        config.target_name,
        "--no-partial-parse",
        "--no-use-colors",
        "--select",
        *select,
        "--vars",
        json.dumps(merged_vars, sort_keys=True),
    ]
    runner = invoke or _default_dbt_invoke
    LOG.info("invoking dbt %s for select=%s", step, select)
    ok, exc = runner(args)
    summary = _summarize_run_results(config.target_path)
    if not ok or summary["failed"] > 0:
        detail = f" ({type(exc).__name__}: {exc})" if exc else ""
        raise DbtJobError(f"dbt {step} failed for {select}: failed={summary['failed']}{detail}")
    return {
        "step": step,
        "select": select,
        "status": "succeeded",
        **summary,
    }


def _extract_run_id(execution_arn: str | None) -> str:
    if not execution_arn:
        return "manual"
    return execution_arn.rsplit(":", 1)[-1]


def audit_run(
    event: dict[str, Any],
    *,
    config: Config,
    athena: merge.Athena,
    now: Any = None,
) -> dict[str, Any]:
    clock = now or (lambda: datetime.now(UTC))
    finished = clock().astimezone(UTC)
    started_raw = event.get("started_at")
    started = merge.parse_time(started_raw) if isinstance(started_raw, str) else finished
    run_date = event.get("run_date") or started.strftime("%Y-%m-%d")
    if not isinstance(run_date, str) or not re.fullmatch(r"^\d{4}-\d{2}-\d{2}$", run_date):
        raise ValueError(f"invalid run_date: {run_date!r}")
    day_start = datetime.strptime(run_date, "%Y-%m-%d").replace(tzinfo=UTC)
    window = merge.Window(start=day_start, end=day_start + timedelta(days=1), bounded=True)

    dim_res = event.get("dimensions_result") or {}
    view_res = event.get("views_result") or {}
    total_passed = int(dim_res.get("passed", 0)) + int(view_res.get("passed", 0))
    duration_ms = max(0, int((finished - started).total_seconds() * 1000))

    run_id = _extract_run_id(event.get("execution_arn"))
    counts = {
        "rows_in": total_passed,
        "rows_out": total_passed,
        "bytes_scanned": 0,
        "duration_ms": duration_ms,
    }
    sql = run_log_sql(
        config,
        run_id,
        started,
        finished,
        window,
        "succeeded",
        counts,
        None,
        step="daily_dbt",
        job="daily_dbt",
    )
    athena.execute(sql, table="run_log", check="audit", audit=True, fetch_results=False)
    return {
        "status": "succeeded",
        "run_id": run_id,
        "run_date": run_date,
        "passed": total_passed,
        "duration_ms": duration_ms,
    }


def _config_from_env() -> Config:
    return Config(
        workgroup=os.environ["WORKGROUP"],
        platform_bucket=os.environ["PLATFORM_BUCKET"],
        landing_db=os.environ["LANDING_DB"],
        staged_db=os.environ["STAGED_DB"],
        curated_db=os.environ["CURATED_DB"],
        run_log_table=os.environ["RUN_LOG_TABLE"],
        env_name=os.environ.get("ENV_NAME", "replay"),
        region_name=os.environ.get("AWS_REGION", "us-east-1"),
    )


def lambda_handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    if not isinstance(event, dict) or event.get("step") not in ALLOWED_STEPS:
        raise ValueError(f"step must be one of {sorted(ALLOWED_STEPS)}")

    config = _config_from_env()
    step = event["step"]
    if step in {"build", "test"}:
        return run_dbt_step(event, config=config)

    import boto3  # noqa: PLC0415 -- container runtime only

    athena_client = boto3.client("athena", region_name=config.region_name)
    remaining = getattr(context, "get_remaining_time_in_millis", lambda: 120_000)
    athena = merge.Athena(athena_client, config.workgroup, remaining)
    return audit_run(event, config=config, athena=athena)
