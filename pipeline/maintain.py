"""Shared maintenance runner and the fenced cycle owner."""

import json
import logging
import os
import time
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from functools import partial

from pipeline import maintain_sql as sql
from pipeline.maintain_sql import RetentionPolicy
from pipeline.merge import Athena, MergeFailure

DEFAULT_CYCLE_POLICY = RetentionPolicy(259200, 5, 50, 5, 2)
DEFAULT_DBT_POLICY = RetentionPolicy(604800, 3, 50, 5, 2)


@dataclass(frozen=True)
class Config:
    staged_db: str
    curated_db: str
    run_log_table: str
    ops_topic_arn: str


def cycle_tables(staged_db, curated_db, run_log_table) -> tuple[str, ...]:
    return (
        f"{staged_db}.api_activity",
        f"{staged_db}.authentication",
        f"{staged_db}.detection_finding",
        f"{curated_db}.detections",
        f"{curated_db}.alerts",
        run_log_table,
    )


def dbt_tables(curated_db) -> tuple[str, ...]:
    return tuple(
        f"{curated_db}.{name}"
        for name in (
            "obs_principal_operation_daily",
            "obs_key_location_daily",
            "dim_principal",
            "geo_ranges",
        )
    )


def policy_from_env(defaults: RetentionPolicy) -> RetentionPolicy:
    return RetentionPolicy(
        **{
            key: int(os.getenv(key.upper().replace("OPTIMIZE_REWRITE_", "OPTIMIZE_"), value))
            for key, value in asdict(defaults).items()
        }
    )


def _execute(athena, name, statement, check, *, read=False):
    before = getattr(athena, "bytes_scanned", 0)
    result = athena.execute(statement, table=name, check=check, fetch_results=read)
    return result, getattr(athena, "bytes_scanned", 0) - before


def inspect_table(athena, qualified_table) -> dict:
    return _inspect_table(qualified_table, partial(_execute, athena, qualified_table))


def _inspect_table(name, execute):
    files, scanned = execute(sql.files_stats_sql(name), "files", read=True)
    snapshots, extra = execute(sql.snapshots_stats_sql(name), "snapshots", read=True)
    keys = (
        "data_file_count",
        "delete_file_count",
        "total_file_bytes",
        "avg_file_bytes",
        "min_file_bytes",
        "max_file_bytes",
        "small_file_count",
        "record_count",
    )
    stats = {
        key: (float if key == "avg_file_bytes" else int)(value or 0)
        for key, value in zip(keys, files.rows[0], strict=True)
    }
    count, oldest, newest = snapshots.rows[0]
    return stats | {
        "snapshot_count": int(count),
        "oldest_snapshot": oldest,
        "newest_snapshot": newest,
        "bytes_scanned": scanned + extra,
    }


def maintain_tables(
    tables,
    *,
    athena,
    policy,
    remaining_ms,
    min_remaining_ms=60_000,
    existing_tables=None,
    force_optimize=False,
) -> dict:
    def execute(name, statement, check, *, read=False):
        if remaining_ms() < min_remaining_ms:
            raise MergeFailure("query_timeout", name)
        return _execute(athena, name, statement, check, read=read)

    results = {}
    deferred = False
    for name in tables:
        if deferred:
            results[name] = {"status": "deferred_budget"}
            continue
        if existing_tables is not None and name not in existing_tables:
            results[name] = {"status": "skipped_missing"}
            continue
        started = time.monotonic()
        initial_bytes = getattr(athena, "bytes_scanned", 0)
        completed = []
        row = {}
        run = partial(execute, name)
        try:
            before = row["before"] = _inspect_table(name, run)
            completed.append("inspect_before")
            run(sql.set_properties_sql(name, policy), "properties")
            completed.append("properties")
            if (
                before["data_file_count"] >= policy.optimize_rewrite_data_file_threshold
                or before["delete_file_count"] >= policy.optimize_rewrite_delete_file_threshold
                or (force_optimize and before["data_file_count"] > 0)
            ):
                run(sql.optimize_sql(name), "optimize")
                completed.append("optimize")
            if before["snapshot_count"] > 0:
                run(sql.vacuum_sql(name), "vacuum")
                completed.append("vacuum")
            row["after"] = _inspect_table(name, run)
            row["status"] = "maintained"
        except MergeFailure as exc:
            if exc.check != "query_timeout":
                raise
            deferred = True
            row.update(status="deferred_budget", completed_steps=completed)
        results[name] = row | {
            "optimized": "optimize" in completed,
            "vacuumed": "vacuum" in completed,
            "bytes_scanned": getattr(athena, "bytes_scanned", 0) - initial_bytes,
            "duration_ms": int((time.monotonic() - started) * 1000),
        }
    rows = results.values()
    return {
        "tables": results,
        "policy": asdict(policy),
        "bytes_scanned": sum(r.get("bytes_scanned", 0) for r in rows),
        "tables_maintained": sum(r["status"] == "maintained" for r in rows),
        "tables_deferred": sum(r["status"] == "deferred_budget" for r in rows),
        "tables_optimized": sum(r.get("optimized", False) for r in rows),
        "tables_vacuumed": sum(r.get("vacuumed", False) for r in rows),
    }


def maintain_cycle(event, *, config, athena, state, sns, now, remaining_ms) -> dict:
    # Keep the shared dbt runner independent of cycle-only dependencies.
    from pipeline.alerts import check_claim
    from pipeline.cycle import audit_once, read_audit

    try:
        if event.get("step") != "maintain":
            raise ValueError("expected maintain step")
        if not isinstance(event.get("execution_arn"), str) or not event["execution_arn"]:
            raise ValueError("missing execution ARN")
        check_claim(state, event["execution_arn"])
        receipt = read_audit(state, event, "cycle_maintain")
        if receipt:
            return json.loads(receipt["guard_result"])
        started = now()
        result = maintain_tables(
            cycle_tables(config.staged_db, config.curated_db, config.run_log_table),
            athena=athena,
            policy=policy_from_env(DEFAULT_CYCLE_POLICY),
            remaining_ms=remaining_ms,
            force_optimize=event.get("options", {}).get("force_optimize") is True,
        )
        summary = {k: v for k, v in result.items() if k != "tables"}
        audit_once(
            athena,
            config,
            event | {"started_at": started.isoformat()},
            now,
            "succeeded",
            summary,
            state=state,
            step="cycle_maintain",
            merge=result,
            result=json.dumps(result, separators=(",", ":")),
        )
        return result
    except Exception as exc:
        try:
            sns.publish(
                TopicArn=config.ops_topic_arn,
                Message=f"Cycle maintenance failed ({type(exc).__name__})",
            )
        except Exception:
            logging.getLogger(__name__).error("Maintenance alert delivery failed")
        raise


def lambda_handler(event, context):
    import boto3

    from pipeline.cycle import sdk_config

    remaining = context.get_remaining_time_in_millis
    sdk = sdk_config()
    return maintain_cycle(
        event,
        config=Config(
            os.environ["STAGED_DB"],
            os.environ["CURATED_DB"],
            os.environ["RUN_LOG_TABLE"],
            os.environ["OPS_TOPIC_ARN"],
        ),
        athena=Athena(boto3.client("athena", config=sdk), os.environ["WORKGROUP"], remaining),
        state=boto3.resource("dynamodb", config=sdk).Table(os.environ["STATE_TABLE"]),
        sns=boto3.client("sns", config=sdk),
        now=lambda: datetime.now(UTC),
        remaining_ms=remaining,
    )
