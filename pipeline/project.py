"""Project changed occurrences and alerts into Iceberg (docs/plan.md 5.3, 7.3).

Every state-table write that moves an occurrence's or alert's `updated_at`
forward also sets `project_pending`. Project reads that work queue, re-reads
each item consistently, stages the rows as NDJSON in the platform bucket and
runs one Athena MERGE per table that lets only a later `updated_at` win. It then
clears each flag, conditional on the `updated_at` it read, so a change made
meanwhile stays queued. A re-run therefore changes nothing, and nothing changed
is ever left out.
"""

# Identifiers are configuration and the batch id is validated hex; no item value
# is ever part of the SQL (it is staged as NDJSON and read by the batch table).
# ruff: noqa: S608

import json
import logging
import os
import re
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from pipeline.alerts import check_claim, index_keys, read, update
from pipeline.detect import DetectionError, digest, fenced_write, iso, sdk_config
from pipeline.merge import STATE_KEY, Athena, MergeFailure, Window
from pipeline.merge_sql import ident, literal, run_log_sql, table

LOG = logging.getLogger(__name__)
LOG.setLevel(logging.INFO)

TABLES = json.loads((Path(__file__).resolve().parent / "projection.json").read_text())
PROJECT_BATCH = 1000
INDEX = "project_pending"
FLAG = {"project_pending": "1"}
OCCURRENCE_PK = re.compile(r"OCC#[a-z][a-z0-9_]{1,62}")
ALERT_PK = re.compile(r"ALERT#[0-9a-f]{64}")
BATCH_ID = re.compile(r"[0-9a-f]{32}")
TIMESTAMP = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z")
OCCURRENCE_SK = re.compile(TIMESTAMP.pattern + r"#[0-9a-f]{64}")


@dataclass(frozen=True)
class Config:
    workgroup: str
    curated_db: str
    run_log_table: str
    ops_topic_arn: str
    bucket: str
    kms_key_arn: str


class ProjectionError(DetectionError):
    """An item that cannot be projected; never embeds item values."""


# ---------------------------------------------------------------- pure layer


def kind_of(key):
    """detections for an occurrence, alerts for an alert; nothing else is queued."""
    if OCCURRENCE_PK.fullmatch(key["PK"]) and OCCURRENCE_SK.fullmatch(key["SK"]):
        return "detections"
    if ALERT_PK.fullmatch(key["PK"]) and key["SK"] == "ALERT":
        return "alerts"
    raise ProjectionError("an item that is neither an occurrence nor an alert is queued")


def cell(kind, column, value):
    """One NDJSON value, typed as the batch table reads it."""
    name, kind_type = column["name"], column["type"]
    if value is None:
        return None
    if kind_type == "timestamp":
        if not isinstance(value, str) or not TIMESTAMP.fullmatch(value):
            raise ProjectionError(f"{kind}.{name} is not a fixed-width UTC timestamp")
        return value
    if kind_type == "int":
        if isinstance(value, bool) or not isinstance(value, int):
            raise ProjectionError(f"{kind}.{name} is not an integer")
        return value
    if kind_type == "json":
        return json.dumps(value, sort_keys=True, separators=(",", ":"))
    if kind_type == "array<string>":
        if not isinstance(value, list) or not all(isinstance(uid, str) for uid in value):
            raise ProjectionError(f"{kind}.{name} is not a list of strings")
        return value
    if not isinstance(value, str):
        raise ProjectionError(f"{kind}.{name} is not a string")
    return value


def row(kind, item):
    """`revision` is the item's updated_at text: fixed-width, so it orders exactly
    as updated_at does, to the microsecond. Athena keeps Iceberg timestamps only
    to the millisecond, so the MERGE guard compares revision, never updated_at."""
    spec = TABLES[kind]
    values = {
        column["name"]: cell(kind, column, item.get(column.get("source", column["name"])))
        for column in spec["columns"]
    }
    for required in (spec["id"], "updated_at", "created_at", "revision"):
        if values[required] is None:
            raise ProjectionError(f"{kind}.{required} is missing")
    return values


def ndjson(rows):
    return "".join(json.dumps(item, sort_keys=True, separators=(",", ":")) + "\n" for item in rows)


def batch_id(execution_arn, cycle, kind):
    return digest(execution_arn, cycle, kind)[:32]


def source_column(column):
    name = ident(column["name"])
    if column["type"] == "timestamp":
        # For analytics; Athena may keep only milliseconds, so ordering uses revision.
        return f"CAST(replace(replace({name}, 'T', ' '), 'Z', '') AS timestamp(6)) AS {name}"
    return name


def merge_sql(database, kind, batch):
    """Values never enter the SQL: only configured identifiers and a hex batch id."""
    if not BATCH_ID.fullmatch(batch):
        raise ProjectionError("batch id must be 32 lowercase hex characters")
    spec = TABLES[kind]
    names = [ident(column["name"]) for column in spec["columns"]]
    key, revision = ident(spec["id"]), ident("revision")
    select = ", ".join(source_column(column) for column in spec["columns"])
    return (
        f"MERGE INTO {table(database, kind)} t "
        f"USING (SELECT {select} FROM {table(database, kind + '_batch')} "
        f"WHERE batch = {literal(batch)}) s "
        f"ON t.{key} = s.{key} "
        f"WHEN MATCHED AND s.{revision} > t.{revision} THEN UPDATE SET "
        + ", ".join(f"{name} = s.{name}" for name in names)
        + f" WHEN NOT MATCHED THEN INSERT ({', '.join(names)}) "
        f"VALUES ({', '.join('s.' + name for name in names)})"
    )


# ---------------------------------------------------------------- step


def pending(state, counts):
    keys = index_keys(state, INDEX, "1", limit=PROJECT_BATCH + 1)
    counts["deferred"] = len(keys) > PROJECT_BATCH
    items = []
    for key in keys[:PROJECT_BATCH]:
        kind = kind_of(key)
        item = read(state, key)
        if item is None or not item.get("project_pending"):
            continue  # index lag: already projected and cleared
        items.append((kind, item))
    return items


def project(event, *, config, state, athena, s3, sns, now, run_id, monotonic=time.monotonic):
    execution_arn = event["execution_arn"]
    check_claim(state, execution_arn)
    started, cycle = monotonic(), now()
    counts = {
        "detections": 0,
        "alerts": 0,
        "rows_updated": 0,
        "cleared": 0,
        "requeued": 0,
        "deferred": False,
    }
    current = "queue"

    def audit(status, error=None):
        totals = {
            "rows_in": counts["detections"] + counts["alerts"],
            "rows_out": counts["rows_updated"],
            "bytes_scanned": athena.bytes_scanned,
            "duration_ms": int((monotonic() - started) * 1000),
        }
        athena.execute(
            run_log_sql(
                config,
                run_id,
                cycle,
                now(),
                Window(cycle, cycle, False),
                status,
                totals,
                error,
                step="project",
            ),
            table="run_log",
            check="run_log",
            audit=True,
        )

    try:
        items = pending(state, counts)
        rows = {kind: [] for kind in TABLES}
        for kind, item in items:
            rows[kind].append(row(kind, item))
        for kind in TABLES:
            if not rows[kind]:
                continue
            current = kind
            batch = batch_id(execution_arn, iso(cycle), kind)
            s3.put_object(
                Bucket=config.bucket,
                Key=f"projection/{kind}/batch={batch}/rows.json",
                Body=ndjson(rows[kind]).encode(),
                ContentType="application/x-ndjson",
                ServerSideEncryption="aws:kms",
                SSEKMSKeyId=config.kms_key_arn,
            )
            check_claim(state, execution_arn)  # the MERGE itself cannot be fenced
            result = athena.execute(
                merge_sql(config.curated_db, kind, batch), table=kind, check="merge"
            )
            counts[kind] = len(rows[kind])
            counts["rows_updated"] += result.updated or 0
        current = "clear"
        client = state.meta.client
        for _kind, item in items:
            try:
                fenced_write(state, execution_arn, [update(item, removes=["project_pending"])])
                counts["cleared"] += 1
            except client.exceptions.TransactionCanceledException:
                counts["requeued"] += 1  # changed since it was read: projected next cycle
        if items:
            current = "run_log"
            check_claim(state, execution_arn)  # no writer-workgroup query after a takeover
            audit("succeeded")
        # Advance only when this run left nothing behind and the queue looks empty
        # (an index read, so eventually consistent: a change committed in the last
        # moment may not show yet; it is projected next cycle all the same).
        current = "marker"
        if (
            not counts["deferred"]
            and not counts["requeued"]
            and not index_keys(state, INDEX, "1", limit=1)
        ):
            try:
                state.update_item(
                    Key=STATE_KEY,
                    UpdateExpression="SET projected_through = :at",
                    ConditionExpression="active_execution = :owner",
                    ExpressionAttributeValues={":at": iso(cycle), ":owner": execution_arn},
                )
            except client.exceptions.ConditionalCheckFailedException:
                raise DetectionError(
                    "superseded: this execution no longer holds the cycle claim"
                ) from None
    except DetectionError as error:
        if superseded(error):
            raise  # the new owner projects; a superseded run writes nothing more
        report_failure(state, execution_arn, config, sns, current, counts, audit, error)
        raise
    except Exception as error:
        report_failure(state, execution_arn, config, sns, current, counts, audit, error)
        if isinstance(error, MergeFailure):
            raise
        raise MergeFailure(f"project:{current}", current) from None
    LOG.info("projected: %s", counts)
    return counts


def superseded(error):
    return isinstance(error, DetectionError) and str(error).startswith("superseded")


def report_failure(state, execution_arn, config, sns, current, counts, audit, error):
    """Audit and alert a failure, but only while this execution still holds the
    claim: after a takeover (the new Guard has already inspected the writer
    workgroup) it raises superseded and writes nothing. If ownership cannot be
    checked, nothing is written either; the failed cycle still raises its alarm."""
    try:
        check_claim(state, execution_arn)
    except DetectionError:
        raise DetectionError("superseded: this execution no longer holds the cycle claim") from None
    except Exception:
        LOG.error("project failure not reported: cycle claim could not be checked")
        return
    check = error.check if isinstance(error, MergeFailure) else type(error).__name__
    summary = json.dumps(
        {"step": "project", "stage": current, "check": check, "counts": counts}, sort_keys=True
    )
    try:
        audit("failed", summary)
    except Exception:  # a failed audit query; ownership was checked just before
        LOG.error("project failure run_log write failed")
    try:
        sns.publish(TopicArn=config.ops_topic_arn, Message=summary)
    except Exception:
        LOG.error("project failure notification failed")


# ---------------------------------------------------------------- handler


def lambda_handler(event, context):
    if not isinstance(event, dict) or event.get("step") != "project":
        raise ValueError("step must be project")
    import boto3

    sdk = sdk_config()
    config = Config(
        workgroup=os.environ["WORKGROUP"],
        curated_db=os.environ["CURATED_DB"],
        run_log_table=os.environ["RUN_LOG_TABLE"],
        ops_topic_arn=os.environ["OPS_TOPIC_ARN"],
        bucket=os.environ["PLATFORM_BUCKET"],
        kms_key_arn=os.environ["LAKE_KEY_ARN"],
    )
    return project(
        event,
        config=config,
        state=boto3.resource("dynamodb", config=sdk).Table(os.environ["STATE_TABLE"]),
        athena=Athena(
            boto3.client("athena", config=sdk),
            config.workgroup,
            context.get_remaining_time_in_millis,
        ),
        s3=boto3.client("s3", config=sdk),
        sns=boto3.client("sns", config=sdk),
        now=lambda: datetime.now(UTC),
        run_id=context.aws_request_id,
    )
