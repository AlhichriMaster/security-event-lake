"""Merge projected landing hours into staged Iceberg tables, then gate the marker."""

import json
import logging
import os
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from pipeline import merge_sql as sql

LOG = logging.getLogger(__name__)
LOG.setLevel(logging.INFO)
STATE_KEY = {"PK": "STATE", "SK": "STATE"}


def parse_time(value):
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        raise ValueError("timestamps must include a timezone")
    return parsed.astimezone(UTC)


def iso(value):
    return value.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def floor_hour(value):
    return value.replace(minute=0, second=0, microsecond=0)


@dataclass(frozen=True)
class Config:
    workgroup: str
    landing_db: str
    staged_db: str
    run_log_table: str
    ops_topic_arn: str
    read_settle_seconds: int
    initial_start: str = "2026-12-13T00:00:00Z"


@dataclass(frozen=True)
class Window:
    start: datetime
    end: datetime
    bounded: bool


def window_for(event, marker, cycle, initial_start):
    if not isinstance(event, dict) or set(event) not in (set(), {"start", "end"}):
        raise ValueError("event must be {} or contain exactly start and end")
    bounded = bool(event)
    start = (
        parse_time(event["start"])
        if bounded
        else parse_time(marker) - timedelta(hours=2)
        if marker
        else parse_time(initial_start)
    )
    end = parse_time(event["end"]) if bounded else cycle
    if start > end:
        raise ValueError("window start must not be after end")
    # Bounded runs select precisely the inclusive arrival hours containing the
    # endpoints; no overlap is added and the state marker is never consulted.
    return Window(floor_hour(start), end, bounded)


class MergeFailure(RuntimeError):
    """Safe operational error: never embeds SQL, SDK error text or record values."""

    def __init__(self, check, table, counts=None):
        self.check = check
        self.table = table
        self.counts = counts or {}
        super().__init__(f"merge failed: check={check}, table={table}, counts={self.counts}")


@dataclass
class QueryResult:
    rows: list
    updated: int | None
    engine_ms: int = 0
    total_ms: int = 0


class Athena:
    def __init__(self, client, workgroup, remaining_ms, sleep=time.sleep):
        self.client = client
        self.workgroup = workgroup
        self.remaining_ms = remaining_ms
        self.sleep = sleep
        self.bytes_scanned = 0

    def execute(self, statement, *, table, check, audit=False, fetch_results=True):
        query_id = None
        try:
            reserve = 2000 if audit else 30000
            if self.remaining_ms() <= reserve:
                raise MergeFailure("query_timeout", table)
            query_id = self.client.start_query_execution(
                QueryString=statement,
                WorkGroup=self.workgroup,
                ResultReuseConfiguration={"ResultReuseByAgeConfiguration": {"Enabled": False}},
            )["QueryExecutionId"]
            while True:
                execution = self.client.get_query_execution(QueryExecutionId=query_id)[
                    "QueryExecution"
                ]
                state = execution["Status"]["State"]
                if state in {"SUCCEEDED", "FAILED", "CANCELLED"}:
                    self.bytes_scanned += execution.get("Statistics", {}).get(
                        "DataScannedInBytes", 0
                    )
                    if state != "SUCCEEDED":
                        raise MergeFailure(f"{check}:athena_{state.lower()}", table)
                    break
                if self.remaining_ms() <= reserve:
                    raise MergeFailure("query_timeout", table)
                self.sleep(0.25)
            if not fetch_results:
                return QueryResult([], None)
            rows, updated = [], None
            first = True
            for page in self.client.get_paginator("get_query_results").paginate(
                QueryExecutionId=query_id
            ):
                if "UpdateCount" in page:
                    updated = int(page["UpdateCount"])
                for row in page.get("ResultSet", {}).get("Rows", []):
                    if first:
                        first = False  # Athena's column-name header, only on the first page.
                        continue
                    rows.append([cell.get("VarCharValue") for cell in row["Data"]])
            stats = execution.get("Statistics", {})
            return QueryResult(
                rows,
                updated,
                stats.get("EngineExecutionTimeInMillis", 0),
                stats.get("TotalExecutionTimeInMillis", 0),
            )
        except Exception as exc:
            # An interrupted client or deadline must not leave a writer running.
            if query_id is not None:
                try:
                    self.client.stop_query_execution(QueryExecutionId=query_id)
                except Exception:
                    LOG.error("merge query cancellation failed; writer fence required")
            if isinstance(exc, MergeFailure):
                raise
            raise MergeFailure(f"{check}:athena_client", table) from None


def run_merge(event, *, config, athena, state, sns, now, run_id, monotonic=time.monotonic):
    cycle = now().astimezone(UTC).replace(microsecond=0)
    cutoff = cycle - timedelta(seconds=config.read_settle_seconds)
    started = monotonic()
    # Validate bounded events before doing any state IO.
    if not isinstance(event, dict) or set(event) not in (set(), {"start", "end"}):
        raise ValueError("event must be {} or contain exactly start and end")
    if event:
        window = window_for(event, None, cycle, config.initial_start)
        # Bounded runs have no overlap to pick up rows the read cutoff excludes,
        # so every requested arrival hour must have settled before the run.
        settled_at = floor_hour(window.end) + timedelta(hours=1)
        if settled_at > cutoff:
            retry_after = settled_at + timedelta(seconds=config.read_settle_seconds)
            raise ValueError(
                "bounded window includes arrival hours that have not settled; "
                f"retry after {iso(retry_after)}"
            )
    else:
        # Invocation-time placeholder for audit/alert if state cannot yield a window.
        window = Window(cycle, cycle, False)
    counts = {"rows_in": 0, "rows_out": 0, "bytes_scanned": 0, "duration_ms": 0}
    current_table, current_check = "state", "marker_read"
    bounds = {}

    def refresh_counts():
        counts["bytes_scanned"] = athena.bytes_scanned
        counts["duration_ms"] = int((monotonic() - started) * 1000)

    def audit(status, error=None, *, step="merge"):
        athena.execute(
            sql.run_log_sql(config, run_id, cycle, now(), window, status, counts, error, step=step),
            table="run_log",
            check="run_log",
            audit=True,
        )

    try:
        if not window.bounded:
            marker = (
                state.get_item(Key=STATE_KEY, ConsistentRead=True)
                .get("Item", {})
                .get("merged_through")
            )
            current_check = "window"
            window = window_for(event, marker, cycle, config.initial_start)
        predicate = sql.window_predicate(window.start, window.end)
        for current_table in sql.SCHEMAS:
            current_check = "source_bounds"
            result = athena.execute(
                sql.bounds_sql(config.landing_db, current_table, predicate, cutoff),
                table=current_table,
                check=current_check,
            )
            count, minimum, maximum = result.rows[0]
            bounds[current_table] = (minimum, maximum)
            counts["rows_in"] += int(count)
            if int(count) == 0:
                continue
            current_check = "merge"
            result = athena.execute(
                sql.merge_sql(
                    config.landing_db,
                    config.staged_db,
                    current_table,
                    predicate,
                    minimum,
                    maximum,
                    cycle,
                    cutoff,
                ),
                table=current_table,
                check=current_check,
            )
            if result.updated is None:
                result = athena.execute(
                    sql.inserted_sql(config.staged_db, current_table, cycle),
                    table=current_table,
                    check="inserted_count",
                )
                inserted = int(result.rows[0][0])
            else:
                inserted = result.updated
            counts["rows_out"] += inserted

        # Always reconcile receipts, including tables whose source window is empty.
        for current_table in sql.SCHEMAS:
            for current_check, statement in sql.checks_sql(
                config.landing_db,
                config.staged_db,
                current_table,
                predicate,
                *bounds[current_table],
                cycle,
                cutoff,
            ).items():
                result = athena.execute(statement, table=current_table, check=current_check)
                violations = int(result.rows[0][0])
                if violations:
                    details = {"violations": violations}
                    if current_check == "receipts":
                        details.update(
                            expected=int(result.rows[0][1]), actual=int(result.rows[0][2])
                        )
                    raise MergeFailure(current_check, current_table, details)
        current_table, current_check = "run_log", "run_log"
        refresh_counts()
        audit("succeeded")
        marker_updated = False
        if not window.bounded:
            current_table, current_check = "state", "marker"
            try:
                state.update_item(
                    Key=STATE_KEY,
                    UpdateExpression="SET merged_through = :new",
                    ConditionExpression=(
                        "attribute_not_exists(merged_through) OR merged_through < :new"
                    ),
                    ExpressionAttributeValues={":new": iso(cycle)},
                )
                marker_updated = True
            except state.meta.client.exceptions.ConditionalCheckFailedException:
                LOG.info("merge marker already at or beyond this cycle; unchanged")
        return {
            "status": "succeeded",
            "window_start": iso(window.start),
            "window_end": iso(window.end),
            **counts,
            "marker_updated": marker_updated,
        }
    except Exception as exc:
        failure = (
            exc if isinstance(exc, MergeFailure) else MergeFailure(current_check, current_table)
        )
        # Freeze the same completed-work totals into both the audit and alert.
        refresh_counts()
        summary = {
            "check": failure.check,
            "table": failure.table,
            "counts": {**counts, **failure.counts},
            "window_start": iso(window.start),
            "window_end": iso(window.end),
        }
        try:
            audit(
                "failed",
                json.dumps(summary, sort_keys=True),
                step="merge_marker" if current_check == "marker" else "merge",
            )
        except Exception:
            LOG.error("merge failed run_log write failed")
        try:
            sns.publish(TopicArn=config.ops_topic_arn, Message=json.dumps(summary, sort_keys=True))
        except Exception:
            LOG.error("merge failure notification failed")
        raise failure from None


def lambda_handler(event, context):
    import boto3
    from botocore.config import Config as SDKConfig

    client_config = SDKConfig(
        connect_timeout=2, read_timeout=5, retries={"total_max_attempts": 2, "mode": "standard"}
    )
    config = Config(
        workgroup=os.environ["WORKGROUP"],
        landing_db=os.environ["LANDING_DB"],
        staged_db=os.environ["STAGED_DB"],
        run_log_table=os.environ["RUN_LOG_TABLE"],
        ops_topic_arn=os.environ["OPS_TOPIC_ARN"],
        read_settle_seconds=int(os.environ["READ_SETTLE_SECONDS"]),
        initial_start=os.environ["MERGE_INITIAL_START"],
    )
    return run_merge(
        event,
        config=config,
        athena=Athena(
            boto3.client("athena", config=client_config),
            config.workgroup,
            context.get_remaining_time_in_millis,
        ),
        state=boto3.resource("dynamodb", config=client_config).Table(os.environ["STATE_TABLE"]),
        sns=boto3.client("sns", config=client_config),
        now=lambda: datetime.now(UTC),
        run_id=context.aws_request_id,
    )
