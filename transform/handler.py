"""Container Lambda handler and shared dbt runner helpers for the daily dbt job (#32)."""

from __future__ import annotations

import contextlib
import json
import logging
import multiprocessing
import multiprocessing.context as mp_context
import os
import re
import shutil
import threading
import uuid
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import yaml

from pipeline import maintain, merge
from pipeline.dbt_job import _validate_vars
from pipeline.merge_sql import ident, literal, run_log_sql

LOG = logging.getLogger(__name__)
LOG.setLevel(logging.INFO)

DEFAULT_PROJECT_DIR = Path(__file__).resolve().parent
PROFILES_DIR = Path("/tmp/dbt-profiles")  # noqa: S108 -- AWS Lambda writable path
TARGET_DIR = Path("/tmp/dbt-target")  # noqa: S108 -- AWS Lambda writable path
LOG_DIR = Path("/tmp/dbt-logs")  # noqa: S108 -- AWS Lambda writable path

SELECTOR_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}$")
RUN_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
ERROR_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
ALLOWED_STEPS = frozenset({"build", "test", "maintain", "audit"})
STAGED_DIMENSIONS = frozenset({"dim_principal", "geo_ranges"})
OBSERVATION_MODELS = ("obs_principal_operation_daily", "obs_key_location_daily")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
GEOIP_TABLES = ("geoip_city_blocks_ipv4", "geoip_city_locations_en", "geoip_asn_blocks_ipv4")
GEOIP_FILE_RE = re.compile(r"^(?:seed\.)?(?P<run>[A-Za-z0-9_-]+?)(?:-part\d+)?\.jsonl\.gz$")
PREVIOUS_LOCATION_PARAM = "sec_lake:previous_location"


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
    state_table: str | None = None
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
    s3_data_naming: str = "schema_table_unique",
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
        "s3_data_naming": s3_data_naming,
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
        return {
            "nodes": 0,
            "passed": 0,
            "failed": 0,
            "elapsed_s": 0.0,
            "bytes_scanned": 0,
            "statuses": {},
        }
    raw = json.loads(results_file.read_text(encoding="utf-8"))
    results = raw.get("results", [])
    statuses: dict[str, str] = {}
    passed = 0
    failed = 0
    bytes_scanned = 0
    for item in results:
        uid = item.get("unique_id", "unknown")
        status = item.get("status", "unknown")
        statuses[uid] = status
        if status in {"success", "pass"}:
            passed += 1
        elif status not in {"skipped"}:
            failed += 1
        adapter_resp = item.get("adapter_response") or {}
        scanned = adapter_resp.get("data_scanned_in_bytes")
        if isinstance(scanned, int | float) and scanned > 0:
            bytes_scanned += int(scanned)
    return {
        "nodes": len(results),
        "passed": passed,
        "failed": failed,
        "elapsed_s": round(float(raw.get("elapsed_time", 0.0)), 3),
        "bytes_scanned": bytes_scanned,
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
    os.environ.setdefault("DBT_SEND_ANONYMOUS_USAGE_STATS", "false")
    _ensure_lambda_mp_locks()
    from dbt.cli.main import dbtRunner  # noqa: PLC0415

    res = dbtRunner().invoke(args)
    return bool(res.success), res.exception


def _build_glue_table_input(
    target_table: str,
    staging_meta: dict[str, Any],
    existing_meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Assemble Glue TableInput pointing atomically to the validated Iceberg snapshot."""
    base = existing_meta or staging_meta
    table_input: dict[str, Any] = {
        "Name": target_table,
        "StorageDescriptor": staging_meta["StorageDescriptor"],
        "PartitionKeys": staging_meta.get("PartitionKeys", []),
        "TableType": base.get("TableType", "EXTERNAL_TABLE"),
        "Parameters": dict(staging_meta.get("Parameters", {})),
    }
    for optional_key in ("Description", "Owner", "Retention"):
        if optional_key in base and base[optional_key] is not None:
            table_input[optional_key] = base[optional_key]
    return table_input


def _allowed_location_roots(platform_bucket: str, curated_db: str, model: str) -> tuple[str, str]:
    base = f"s3://{platform_bucket}/warehouse/{curated_db}/{model}"
    return (f"{base}_data/", f"{base}/")


def _is_reclaimable_location(
    location: str,
    platform_bucket: str,
    curated_db: str,
    model: str,
) -> bool:
    if not location:
        return False
    roots = _allowed_location_roots(platform_bucket, curated_db, model)
    return any(location.startswith(root) and len(location) > len(root) for root in roots)


def _delete_s3_prefix(s3: Any, bucket: str, location: str) -> None:
    prefix = location.removeprefix(f"s3://{bucket}/").rstrip("/") + "/"
    paginator = s3.get_paginator("list_objects_v2")
    for page in paginator.paginate(Bucket=bucket, Prefix=prefix):
        keys = [{"Key": obj["Key"]} for obj in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})


def _is_entity_not_found(exc: Exception) -> bool:
    response = getattr(exc, "response", None)
    if isinstance(response, dict):
        return response.get("Error", {}).get("Code") == "EntityNotFoundException"
    return type(exc).__name__ == "EntityNotFoundException"


def _is_conditional_check_failed(exc: Exception) -> bool:
    response = getattr(exc, "response", None)
    if isinstance(response, dict):
        return response.get("Error", {}).get("Code") == "ConditionalCheckFailedException"
    return type(exc).__name__ == "ConditionalCheckFailedException"


def _advance_marker_forward(state: Any, attribute: str, new_value: str) -> bool:
    try:
        state.update_item(
            Key=merge.STATE_KEY,
            UpdateExpression="SET #attr = :new",
            ConditionExpression="attribute_not_exists(#attr) OR #attr < :new",
            ExpressionAttributeNames={"#attr": attribute},
            ExpressionAttributeValues={":new": new_value},
        )
    except Exception as exc:
        if _is_conditional_check_failed(exc):
            LOG.info("marker %s already at or beyond %s; unchanged", attribute, new_value)
            return False
        raise
    return True


def _set_marker(state: Any, attribute: str, value: str) -> None:
    state.update_item(
        Key=merge.STATE_KEY,
        UpdateExpression="SET #attr = :val",
        ExpressionAttributeNames={"#attr": attribute},
        ExpressionAttributeValues={":val": value},
    )


def _validate_touched_dates(rows: list[Any]) -> list[str]:
    dates: set[str] = set()
    for row in rows:
        if not row or row[0] is None:
            continue
        raw = str(row[0]).strip()
        if not DATE_RE.fullmatch(raw):
            raise DbtJobError(f"invalid touched obs_date returned by Athena: {raw!r}")
        dates.add(raw)
    return sorted(dates)


def _invoke_dbt(
    step: str,
    select: list[str],
    merged_vars: dict[str, Any],
    *,
    config: Config,
    runner: Any,
    s3_data_dir: str | None = None,
    s3_data_naming: str = "schema_table_unique",
) -> dict[str, Any]:
    _clean_dirs(config.target_path, config.log_path)
    profile = build_profile_dict(
        target_name=config.target_name,
        schema=config.curated_db,
        workgroup=config.workgroup,
        s3_staging_dir=f"s3://{config.platform_bucket}/athena-results/dbt/",
        s3_data_dir=s3_data_dir or f"s3://{config.platform_bucket}/warehouse/",
        s3_data_naming=s3_data_naming,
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
    LOG.info("invoking dbt %s for select=%s", step, select)
    ok, exc = runner(args)
    summary = _summarize_run_results(config.target_path)
    if not ok or summary["failed"] > 0:
        detail = f" ({type(exc).__name__}: {exc})" if exc else ""
        raise DbtJobError(f"dbt {step} failed for {select}: failed={summary['failed']}{detail}")
    return summary


def _resolve_latest_geoip_ingest_date(
    glue, s3, landing_db: str, *, refresh_run_id: str | None = None
) -> str | None:
    """Resolve a shared run, allowing legacy filenames only when no run is specified."""
    sources = []
    for name in GEOIP_TABLES:
        try:
            table = glue.get_table(DatabaseName=landing_db, Name=name)["Table"]
        except Exception as exc:
            if _is_entity_not_found(exc):
                return None
            raise
        if table.get("Parameters", {}).get("table_type", "").upper() == "ICEBERG":
            return None
        location = table.get("StorageDescriptor", {}).get("Location")
        match = re.fullmatch(r"s3://([^/]+)/([^/].*)", location or "")
        if not match:
            return None
        sources.append((match[1], match[2].rstrip("/") + "/"))

    listing = s3.get_paginator("list_objects_v2")
    partitions = []
    for bucket, prefix in sources:
        dates = set()
        for page in listing.paginate(Bucket=bucket, Prefix=prefix, Delimiter="/"):
            for entry in page.get("CommonPrefixes", []):
                part = entry["Prefix"].removeprefix(prefix)
                match = re.fullmatch(r"ingest_date=(\d{4}-\d{2}-\d{2})/", part)
                if match:
                    with contextlib.suppress(ValueError):
                        dates.add(date.fromisoformat(match[1]).isoformat())
        partitions.append(dates)

    fallback_date = None
    for candidate in sorted(set.intersection(*partitions), reverse=True):
        runs = []
        for bucket, prefix in sources:
            path = f"{prefix}ingest_date={candidate}/"
            files = [
                obj["Key"].rsplit("/", 1)[-1]
                for page in listing.paginate(Bucket=bucket, Prefix=path)
                for obj in page.get("Contents", [])
                if obj["Key"].endswith(".jsonl.gz")
            ]
            if not files:
                break
            runs.append({m["run"] for file in files if (m := GEOIP_FILE_RE.fullmatch(file))})
        else:
            shared_runs = set.intersection(*runs)
            if refresh_run_id is not None:
                if refresh_run_id in shared_runs:
                    return candidate
                continue
            if shared_runs:
                return candidate
            fallback_date = fallback_date or candidate
    return fallback_date


def _build_and_promote_dimension(
    model: str,
    base_vars: dict[str, Any],
    *,
    config: Config,
    runner: Any,
    glue: Any,
    s3: Any,
    athena: merge.Athena,
    now: Any,
) -> tuple[dict[str, Any], int]:
    """Build a canonical dimension into a staging table, test via dbt, then swap via Glue."""
    stamp = now().astimezone(UTC)
    run_token = f"{stamp:%Y%m%dT%H%M%SZ}_{uuid.uuid4().hex[:8]}"
    stage_suffix = f"__stage_{run_token.lower()}"
    staging_table = f"{model}{stage_suffix}"
    data_root = f"s3://{config.platform_bucket}/warehouse/{config.curated_db}/{model}_data/"
    staging_run_dir = f"{data_root}{run_token}"
    staged_vars = {
        **base_vars,
        "stage_suffix": stage_suffix,
    }

    if model == "geo_ranges" and base_vars.get("ingest_date") is None:
        resolved_date = _resolve_latest_geoip_ingest_date(
            glue, s3, config.landing_db, refresh_run_id=base_vars.get("refresh_run_id")
        )
        if resolved_date:
            staged_vars["ingest_date"] = resolved_date
            LOG.info("resolved geoip ingest_date=%s", resolved_date)

    promoted = False
    try:
        summary = _invoke_dbt(
            "build",
            [model],
            staged_vars,
            config=config,
            runner=runner,
            s3_data_dir=staging_run_dir,
            s3_data_naming="unique",
        )
        count_sql = f"SELECT count(*) FROM {ident(config.curated_db)}.{ident(staging_table)}"  # noqa: S608
        count_res = athena.execute(count_sql, table=staging_table, check="row_count")
        rows_out = int(count_res.rows[0][0]) if count_res.rows else 0
        if rows_out == 0 and (model == "geo_ranges" or config.env_name == "live"):
            raise DbtJobError(f"refusing to promote empty {model} staging table")

        staging_meta = glue.get_table(DatabaseName=config.curated_db, Name=staging_table)["Table"]
        staging_location = staging_meta.get("StorageDescriptor", {}).get("Location", "")
        try:
            existing_meta = glue.get_table(DatabaseName=config.curated_db, Name=model)["Table"]
        except Exception as exc:
            if not _is_entity_not_found(exc):
                raise
            existing_meta = None

        table_input = _build_glue_table_input(model, staging_meta, existing_meta)
        old_location = (
            existing_meta.get("StorageDescriptor", {}).get("Location", "")
            if existing_meta is not None
            else ""
        )
        superseded_location = (
            existing_meta.get("Parameters", {}).get(PREVIOUS_LOCATION_PARAM, "")
            if existing_meta is not None
            else ""
        )
        if (
            _is_reclaimable_location(old_location, config.platform_bucket, config.curated_db, model)
            and old_location != staging_location
        ):
            table_input["Parameters"][PREVIOUS_LOCATION_PARAM] = old_location
        else:
            table_input["Parameters"].pop(PREVIOUS_LOCATION_PARAM, None)

        try:
            if existing_meta is None:
                glue.create_table(DatabaseName=config.curated_db, TableInput=table_input)
            else:
                glue.update_table(DatabaseName=config.curated_db, TableInput=table_input)
            promoted = True
        except Exception:
            # Fail safe: retain staging_run_dir unless Glue positively shows it was not promoted.
            promoted = True
            try:
                canon = glue.get_table(DatabaseName=config.curated_db, Name=model)["Table"]
                canon_loc = canon.get("StorageDescriptor", {}).get("Location", "")
                canon_meta_loc = canon.get("Parameters", {}).get("metadata_location", "")
                prefix = staging_run_dir.rstrip("/") + "/"
                if not any(
                    loc == staging_run_dir or loc.startswith(prefix)
                    for loc in (canon_loc, canon_meta_loc)
                    if loc
                ):
                    promoted = False
                else:
                    LOG.warning(
                        "ambiguous Glue write committed for %s; retaining %s",
                        model,
                        staging_run_dir,
                    )
            except Exception as verify_exc:
                if existing_meta is None and _is_entity_not_found(verify_exc):
                    promoted = False
                else:
                    LOG.warning(
                        "could not verify Glue state for %s after write error (%s); retaining %s",
                        model,
                        type(verify_exc).__name__,
                        staging_run_dir,
                    )
            raise

        # Keep old_location intact for concurrent 5-minute Detect queries; reclaim only
        # the two-generations-old snapshot recorded in sec_lake:previous_location.
        if (
            superseded_location
            and superseded_location != old_location
            and superseded_location != staging_location
            and _is_reclaimable_location(
                superseded_location, config.platform_bucket, config.curated_db, model
            )
        ):
            with contextlib.suppress(Exception):
                _delete_s3_prefix(s3, config.platform_bucket, superseded_location)
        return summary, rows_out
    finally:
        # Remove only the staging Glue alias; never DROP TABLE over promoted data.
        with contextlib.suppress(Exception):
            glue.delete_table(DatabaseName=config.curated_db, Name=staging_table)
        if not promoted:
            with contextlib.suppress(Exception):
                _delete_s3_prefix(s3, config.platform_bucket, staging_run_dir)


def _should_stage_model(model: str, dbt_vars: dict[str, Any]) -> bool:
    if model not in STAGED_DIMENSIONS:
        return False
    return not (model == "dim_principal" and (dbt_vars.get("start") or dbt_vars.get("end")))


def _default_aws_clients(config: Config) -> tuple[Any, Any, merge.Athena]:
    import boto3  # noqa: PLC0415 -- container/local runtime only

    session = boto3.Session(region_name=config.region_name)
    glue = session.client("glue", region_name=config.region_name)
    s3 = session.client("s3", region_name=config.region_name)
    athena = merge.Athena(
        session.client("athena", region_name=config.region_name),
        config.workgroup,
        lambda: 300_000,
    )
    return glue, s3, athena


def _build_observations(
    models: list[str],
    base_vars: dict[str, Any],
    *,
    config: Config,
    runner: Any,
    glue: Any,
    athena: merge.Athena,
    state: Any,
    run_date: str | None,
    now: Any,
) -> tuple[dict[str, Any], int, list[str] | None, str | None, str | None]:
    """Build daily obs_* tables incrementally by touched day, then advance baseline markers."""
    is_bounded = bool(base_vars.get("start") or base_vars.get("end"))
    is_full_obs_set = set(models) == set(OBSERVATION_MODELS)
    can_manage_gate = state is not None and is_full_obs_set

    if is_bounded:
        prior_status: str | None = None
        if can_manage_gate:
            prior_item = state.get_item(Key=merge.STATE_KEY, ConsistentRead=True).get("Item", {})
            prior_status = prior_item.get("obs_build_status")
            _set_marker(state, "obs_build_status", "building")
        try:
            summary = _invoke_dbt("build", models, base_vars, config=config, runner=runner)
            rows_out = 0
            for model in models:
                count_sql = f"SELECT count(*) FROM {ident(config.curated_db)}.{ident(model)}"  # noqa: S608
                res = athena.execute(count_sql, table=model, check="row_count")
                rows_out += int(res.rows[0][0]) if res.rows else 0
        except Exception:
            if can_manage_gate:
                with contextlib.suppress(Exception):
                    _set_marker(state, "obs_build_status", "failed")
            raise
        if can_manage_gate:
            # Never reopen a gate left 'building' or 'failed' by another run.
            restored = prior_status if prior_status not in (None, "ready") else "ready"
            _set_marker(state, "obs_build_status", restored)
        return summary, rows_out, None, None, None

    markers: dict[str, Any] = {}
    if state is not None:
        markers = state.get_item(Key=merge.STATE_KEY, ConsistentRead=True).get("Item", {})
    merged_through = markers.get("merged_through")
    prev_obs_staged = markers.get("obs_staged_through")
    prev_obs_status = markers.get("obs_build_status")
    cutoff_dt = merge.parse_time(merged_through) if isinstance(merged_through, str) else None

    all_exist = True
    for model in models:
        try:
            glue.get_table(DatabaseName=config.curated_db, Name=model)
        except Exception as exc:
            if not _is_entity_not_found(exc):
                raise
            all_exist = False

    obs_vars = dict(base_vars)
    if cutoff_dt is not None:
        obs_vars["obs_staged_cutoff"] = cutoff_dt.strftime("%Y-%m-%d %H:%M:%S.%f")

    # Force a full idempotent rebuild (DELETE FROM {{ this }} + append) if the prior run
    # left obs_build_status 'building' or 'failed', so any deleted range is repaired.
    clean_prior = prev_obs_status in (None, "ready")
    touched_dates: list[str] | None = None
    if all_exist and clean_prior and isinstance(prev_obs_staged, str) and cutoff_dt is not None:
        prev_dt = merge.parse_time(prev_obs_staged)
        if prev_dt > cutoff_dt:
            touched_dates = []
        else:
            prev_lit = prev_dt.strftime("%Y-%m-%d %H:%M:%S.%f")
            cutoff_lit = cutoff_dt.strftime("%Y-%m-%d %H:%M:%S.%f")
            touched_sql = (
                "SELECT DISTINCT CAST(event_time AS DATE) AS obs_date "  # noqa: S608
                f"FROM {ident(config.staged_db)}.{ident('api_activity')} "
                f"WHERE _staged_at >= CAST(TIMESTAMP '{prev_lit}' AS timestamp(6)) "
                f"AND _staged_at <= CAST(TIMESTAMP '{cutoff_lit}' AS timestamp(6)) "
                "AND event_time IS NOT NULL "
                "ORDER BY 1"
            )
            touched_res = athena.execute(
                touched_sql, table="api_activity", check="obs_touched_dates"
            )
            touched_dates = _validate_touched_dates(touched_res.rows)
        obs_vars["obs_touched_dates"] = touched_dates

    if can_manage_gate:
        _set_marker(state, "obs_build_status", "building")
    try:
        summary = _invoke_dbt("build", models, obs_vars, config=config, runner=runner)
        rows_out = 0
        for model in models:
            count_sql = f"SELECT count(*) FROM {ident(config.curated_db)}.{ident(model)}"  # noqa: S608
            res = athena.execute(count_sql, table=model, check="row_count")
            rows_out += int(res.rows[0][0]) if res.rows else 0
    except Exception:
        if can_manage_gate:
            with contextlib.suppress(Exception):
                _set_marker(state, "obs_build_status", "failed")
        raise

    obs_built_out: str | None = None
    obs_staged_out: str | None = None
    if can_manage_gate and cutoff_dt is not None:
        if run_date is not None:
            if not isinstance(run_date, str) or not DATE_RE.fullmatch(run_date):
                raise ValueError(f"invalid run_date: {run_date!r}")
            effective_run_date = date.fromisoformat(run_date)
        else:
            effective_run_date = now().astimezone(UTC).date()
        obs_built_out = min(
            effective_run_date - timedelta(days=1),
            cutoff_dt.date() - timedelta(days=1),
        ).isoformat()
        obs_staged_out = merge.iso(cutoff_dt)
        _advance_marker_forward(state, "obs_built_through", obs_built_out)
        _advance_marker_forward(state, "obs_staged_through", obs_staged_out)
    if can_manage_gate:
        _set_marker(state, "obs_build_status", "ready")

    return summary, rows_out, touched_dates, obs_built_out, obs_staged_out


def run_dbt_step(
    event: dict[str, Any],
    *,
    config: Config,
    invoke: Any = None,
    glue: Any = None,
    s3: Any = None,
    athena: merge.Athena | None = None,
    state: Any = None,
    now: Any = None,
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
    runner = invoke or _default_dbt_invoke
    clock = now or (lambda: datetime.now(UTC))

    staged = [model for model in select if step == "build" and _should_stage_model(model, dbt_vars)]
    obs = [model for model in select if step == "build" and model in OBSERVATION_MODELS]
    direct = [model for model in select if model not in staged and model not in obs]

    total_nodes = 0
    total_passed = 0
    total_failed = 0
    total_elapsed = 0.0
    total_bytes = 0
    total_rows_out = 0
    statuses: dict[str, str] = {}
    touched_dates: list[str] | None = None
    obs_built_through: str | None = None
    obs_staged_through: str | None = None

    if staged or obs:
        if glue is None or s3 is None or athena is None:
            default_glue, default_s3, default_athena = _default_aws_clients(config)
            glue = glue if glue is not None else default_glue
            s3 = s3 if s3 is not None else default_s3
            athena = athena if athena is not None else default_athena
        if state is None and obs and config.state_table:
            import boto3  # noqa: PLC0415 -- container/local runtime only

            state = boto3.resource("dynamodb", region_name=config.region_name).Table(
                config.state_table
            )

    for model in staged:
        summary, rows_out = _build_and_promote_dimension(
            model,
            merged_vars,
            config=config,
            runner=runner,
            glue=glue,
            s3=s3,
            athena=athena,
            now=clock,
        )
        total_nodes += summary["nodes"]
        total_passed += summary["passed"]
        total_failed += summary["failed"]
        total_elapsed += summary["elapsed_s"]
        total_bytes += summary["bytes_scanned"]
        total_rows_out += rows_out
        statuses.update(summary["statuses"])

    if obs:
        summary, rows_out, touched_dates, obs_built_through, obs_staged_through = (
            _build_observations(
                obs,
                merged_vars,
                config=config,
                runner=runner,
                glue=glue,
                athena=athena,
                state=state,
                run_date=event.get("run_date"),
                now=clock,
            )
        )
        total_nodes += summary["nodes"]
        total_passed += summary["passed"]
        total_failed += summary["failed"]
        total_elapsed += summary["elapsed_s"]
        total_bytes += summary["bytes_scanned"]
        total_rows_out += rows_out
        statuses.update(summary["statuses"])

    if direct:
        summary = _invoke_dbt(step, direct, merged_vars, config=config, runner=runner)
        total_nodes += summary["nodes"]
        total_passed += summary["passed"]
        total_failed += summary["failed"]
        total_elapsed += summary["elapsed_s"]
        total_bytes += summary["bytes_scanned"]
        statuses.update(summary["statuses"])

    result: dict[str, Any] = {
        "step": step,
        "select": select,
        "status": "succeeded",
        "nodes": total_nodes,
        "passed": total_passed,
        "failed": total_failed,
        "elapsed_s": round(total_elapsed, 3),
        "bytes_scanned": total_bytes,
        "rows_out": total_rows_out,
        "statuses": statuses,
    }
    if obs:
        result["touched_dates"] = touched_dates
        result["obs_built_through"] = obs_built_through
        result["obs_staged_through"] = obs_staged_through
    return result


def _extract_run_id(execution_arn: str | None) -> str:
    if not execution_arn:
        return f"manual-{datetime.now(UTC):%Y%m%dT%H%M%SZ}"
    return execution_arn.rsplit(":", 1)[-1]


def _sanitize_error(raw_error: Any) -> str | None:
    if raw_error is None:
        return None
    if isinstance(raw_error, dict):
        name = raw_error.get("Error") or "DbtJobError"
    else:
        name = str(raw_error)
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(name)).strip("_")[:64]
    return cleaned if cleaned and ERROR_NAME_RE.fullmatch(cleaned) else "DbtJobError"


def _audit_id(event):
    explicit_run_id = event.get("run_id")
    if explicit_run_id is not None:
        if not isinstance(explicit_run_id, str) or not RUN_ID_RE.fullmatch(explicit_run_id):
            raise ValueError(f"invalid run_id: {explicit_run_id!r}")
        return explicit_run_id
    return _extract_run_id(event.get("execution_arn"))


def maintain_curated(event, *, config, athena, glue=None, remaining_ms=None, now=None) -> dict:
    run_id = _audit_id(event)
    if "run_date" in event:
        datetime.strptime(event["run_date"], "%Y-%m-%d")
    clock = now or (lambda: datetime.now(UTC))
    started = clock()
    if glue is None:
        import boto3

        glue = boto3.client("glue", region_name=config.region_name)
    tables = maintain.dbt_tables(config.curated_db)
    existing = set()
    for name in tables:
        db, model = name.split(".")
        try:
            glue.get_table(DatabaseName=db, Name=model)
        except Exception as exc:
            if not _is_entity_not_found(exc):
                raise
        else:
            existing.add(name)
    result = maintain.maintain_tables(
        tables,
        athena=athena,
        policy=maintain.policy_from_env(maintain.DEFAULT_DBT_POLICY),
        remaining_ms=remaining_ms or (lambda: 300_000),
        existing_tables=existing,
        force_optimize=event.get("force_optimize") is True,
    )
    audit = _audit_run(
        {
            "run_id": run_id,
            "run_date": event.get("run_date"),
            "started_at": started.isoformat(),
            "maintain_result": result,
        },
        config=config,
        athena=athena,
        now=clock,
        audit_step="dbt_maintain",
    )
    return result | {key: audit[key] for key in ("status", "run_id", "deduplicated")}


def audit_run(event, *, config, athena, now=None, maintain_result=None):
    if maintain_result is not None:
        event = event | {"maintain_result": maintain_result}
    return _audit_run(event, config=config, athena=athena, now=now, audit_step="daily_dbt")


def _audit_run(
    event: dict[str, Any],
    *,
    audit_step: str,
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

    status = event.get("status", "succeeded")
    if status not in {"succeeded", "failed"}:
        raise ValueError(f"invalid audit status: {status!r}")
    error_code = _sanitize_error(event.get("error")) if status == "failed" else None

    run_id = _audit_id(event)

    dim_res = event.get("dimensions_result") or {}
    view_res = event.get("views_result") or {}
    obs_res = event.get("observations_result") or {}
    maintain_res = event.get("maintain_result") or {}
    total_passed = (
        int(dim_res.get("passed", 0))
        + int(view_res.get("passed", 0))
        + int(obs_res.get("passed", 0))
    )
    rows_out = int(dim_res.get("rows_out", 0)) + int(obs_res.get("rows_out", 0))
    # The dedicated maintenance row owns its scans, even when the daily audit sees the result.
    scan_results = (maintain_res,) if audit_step == "dbt_maintain" else (dim_res, view_res, obs_res)
    bytes_scanned = sum(int(result.get("bytes_scanned", 0)) for result in scan_results)
    duration_ms = max(0, int((finished - started).total_seconds() * 1000))

    counts = {
        "rows_in": 0,
        "rows_out": rows_out,
        "bytes_scanned": bytes_scanned,
        "duration_ms": duration_ms,
    }
    check_sql = (
        f"SELECT count(*) FROM {config.run_log_table} "  # noqa: S608 -- validated config table
        f"WHERE run_id = {literal(run_id)} AND job = 'daily_dbt' "
        f"AND step = {literal(audit_step)} AND status = {literal(status)}"
    )
    existing = athena.execute(check_sql, table="run_log", check="audit_exists")
    already = int(existing.rows[0][0]) if getattr(existing, "rows", None) else 0
    if already == 0:
        sql = run_log_sql(
            config,
            run_id,
            started,
            finished,
            window,
            status,
            counts,
            error_code,
            step=audit_step,
            job="daily_dbt",
        )
        athena.execute(sql, table="run_log", check="audit", audit=True, fetch_results=False)
    return {
        "status": status,
        "error": error_code,
        "run_id": run_id,
        "run_date": run_date,
        "passed": total_passed,
        "rows_out": rows_out,
        "bytes_scanned": bytes_scanned,
        "duration_ms": duration_ms,
        "deduplicated": already > 0,
    }


def _config_from_env() -> Config:
    return Config(
        workgroup=os.environ["WORKGROUP"],
        platform_bucket=os.environ["PLATFORM_BUCKET"],
        landing_db=os.environ["LANDING_DB"],
        staged_db=os.environ["STAGED_DB"],
        curated_db=os.environ["CURATED_DB"],
        run_log_table=os.environ["RUN_LOG_TABLE"],
        state_table=os.environ.get("STATE_TABLE") or None,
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
    if step == "maintain":
        return maintain_curated(event, config=config, athena=athena, remaining_ms=remaining)
    return audit_run(event, config=config, athena=athena)
