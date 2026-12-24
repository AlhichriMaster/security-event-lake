"""Slot starter and the Guard / Decide / MarkSuccess cycle tasks."""

import json
import logging
import os
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal

from pipeline.merge import STATE_KEY, Athena, Window, iso, parse_time
from pipeline.merge_sql import run_log_sql

LOG = logging.getLogger(__name__)
LOG.setLevel(logging.INFO)
TERMINAL = {"SUCCEEDED", "FAILED", "CANCELLED"}


@dataclass(frozen=True)
class Config:
    state_machine_arn: str
    workgroup: str
    run_log_table: str
    orphan_age_seconds: int = 360
    fence_lookback_seconds: int = 7200
    metric_namespace: str = ""


def start_input(event, now):
    if (
        isinstance(event, dict)
        and event.get("manual") is True
        and event.keys() <= {"manual", "maintain", "force_optimize"}
        and isinstance(event.get("maintain", False), bool)
        and (
            "force_optimize" not in event
            or (event.get("maintain") is True and isinstance(event["force_optimize"], bool))
        )
    ):
        slot = now().astimezone(UTC).replace(microsecond=0)
        return f"manual-{slot:%Y%m%dT%H%M%SZ}", {
            "slot": iso(slot),
            "trigger": "manual",
            **{k: v for k, v in event.items() if k != "manual"},
        }
    if (
        isinstance(event, dict)
        and set(event) == {"scheduled_time"}
        and isinstance(event["scheduled_time"], str)
    ):
        slot = parse_time(event["scheduled_time"])
        slot = slot.replace(minute=slot.minute // 5 * 5, second=0, microsecond=0)
        return f"slot-{slot:%Y%m%dT%H%MZ}", {"slot": iso(slot), "trigger": "schedule"}
    raise ValueError(
        "expected scheduled_time or manual=true with optional boolean maintenance flags"
    )


DUPLICATE_TOLERANCE = timedelta(seconds=1)


def start(event, *, states, state_machine_arn, now):
    name, payload = start_input(event, now)
    called = now()
    try:
        response = states.start_execution(
            stateMachineArn=state_machine_arn,
            name=name,
            input=json.dumps(payload, sort_keys=True),
        )
    except states.exceptions.ExecutionAlreadyExists:
        return {"started": False, "reason": "duplicate", "name": name}
    # STANDARD returns the existing execution, without error, for an identical
    # name and input while it still runs. Its startDate then predates this call.
    if response["startDate"] < called - DUPLICATE_TOLERANCE:
        return {"started": False, "reason": "duplicate", "name": name}
    return {"started": True, "name": name}


def forward(state, attribute, slot):
    """Match the merge marker's forward-only conditional update convention."""
    try:
        state.update_item(
            Key=STATE_KEY,
            UpdateExpression=f"SET {attribute} = :new",
            ConditionExpression=f"attribute_not_exists({attribute}) OR {attribute} < :new",
            ExpressionAttributeValues={":new": slot},
        )
        return True
    except state.meta.client.exceptions.ConditionalCheckFailedException:
        LOG.info("cycle marker %s already at or beyond slot; unchanged", attribute)
        return False


def claim(event, *, states, state):
    """Atomically admit one execution, reclaiming a finished execution's claim."""
    markers = state.get_item(Key=STATE_KEY, ConsistentRead=True).get("Item", {})
    owner = markers.get("active_execution")
    # A missing execution is a finished owner; all other errors fail closed.
    # An eventually consistent RUNNING result only postpones takeover.
    if owner and owner != event["execution_arn"]:
        try:
            if states.describe_execution(executionArn=owner)["status"] == "RUNNING":
                return False
        except states.exceptions.ExecutionDoesNotExist:
            pass  # Reclaim below, only if the observed owner is still current.
    values = {":owner": event["execution_arn"], ":since": iso(parse_time(event["slot"]))}
    condition = "attribute_not_exists(active_execution)"
    if owner is not None:
        condition = "active_execution = :observed"
        values[":observed"] = owner
    try:
        state.update_item(
            Key=STATE_KEY,
            UpdateExpression="SET active_execution = :owner, active_since = :since",
            ConditionExpression=condition,
            ExpressionAttributeValues=values,
        )
        return True
    except state.meta.client.exceptions.ConditionalCheckFailedException:
        return False


def release(event, state):
    try:
        state.update_item(
            Key=STATE_KEY,
            UpdateExpression="REMOVE active_execution, active_since",
            ConditionExpression="active_execution = :owner",
            ExpressionAttributeValues={":owner": event["execution_arn"]},
        )
    except state.meta.client.exceptions.ConditionalCheckFailedException:
        LOG.info("cycle claim no longer owned by this execution; unchanged")


def audit(athena, config, event, finished, status, details, *, step, merge=None):
    slot = parse_time(event["slot"])
    started = parse_time(event.get("started_at", event["slot"]))
    merge = merge or {}
    counts = {key: merge.get(key, 0) for key in ("rows_in", "rows_out", "bytes_scanned")}
    counts["duration_ms"] = max(0, int((finished - started).total_seconds() * 1000))
    window = Window(
        parse_time(merge.get("window_start", event["slot"])),
        parse_time(merge.get("window_end", event["slot"])),
        False,
    )
    athena.execute(
        run_log_sql(
            config,
            event["execution_arn"],
            slot,
            finished,
            window,
            status,
            counts,
            json.dumps(details, sort_keys=True) if details is not None else None,
            step=step,
        ),
        table="run_log",
        check="run_log",
        audit=True,
        fetch_results=False,
    )


def audit_key(event, step):
    # Keep the existing IAM LeadingKeys=STATE boundary. Separate receipts prevent
    # overlapping busy executions from overwriting each other's deduplication.
    return {"PK": "STATE", "SK": f"AUDIT#{event['execution_arn']}#{step}"}


def plain(value):
    """Undo boto3's Decimal numbers so stored results can be returned as JSON."""
    if isinstance(value, Decimal):
        return int(value) if value == value.to_integral_value() else float(value)
    if isinstance(value, dict):
        return {key: plain(item) for key, item in value.items()}
    if isinstance(value, list):
        return [plain(item) for item in value]
    return value


def read_audit(state, event, step):
    receipt = state.get_item(Key=audit_key(event, step), ConsistentRead=True).get("Item", {})
    if receipt and not receipt.get("completed_at"):
        LOG.error(
            "%s audit incomplete for %s; INSERT will not be repeated", step, event["execution_arn"]
        )
        raise RuntimeError(f"{step} audit incomplete; inspect run_log before recovery")
    return receipt


def audit_once(
    athena, config, event, now, status, details, *, state, step, merge=None, result=None
):
    key = audit_key(event, step)
    try:
        state.update_item(
            Key=key,
            UpdateExpression="SET audit_reserved = :reserved, guard_result = :result",
            ConditionExpression="attribute_not_exists(audit_reserved)",
            ExpressionAttributeValues={":reserved": True, ":result": result},
        )
    except state.meta.client.exceptions.ConditionalCheckFailedException:
        return read_audit(state, event, step)["completed_at"]
    try:
        audit(athena, config, event, now(), status, details, step=step, merge=merge)
        completed_at = iso(now())
        state.update_item(
            Key=key,
            UpdateExpression="SET completed_at = :completed",
            ConditionExpression="audit_reserved = :reserved",
            ExpressionAttributeValues={":completed": completed_at, ":reserved": True},
        )
    except Exception:
        LOG.exception(
            "%s audit failed or completion uncertain for %s; INSERT will not be repeated",
            step,
            event["execution_arn"],
        )
        raise
    return completed_at


def guard(event, *, config, states, athena, state, now, remaining_ms, sleep=time.sleep):
    fenced = 0

    def busy(reason):
        result = {"proceed": False, "reason": reason}
        audit_once(
            athena,
            config,
            event,
            now,
            "skipped",
            {"reason": reason, "fenced": fenced},
            step="guard",
            state=state,
            result=result,
        )
        return result

    def proceed(result):
        if result["fenced"]:
            audit_once(
                athena,
                config,
                event,
                now,
                "succeeded",
                {"fenced": result["fenced"]},
                state=state,
                step="guard",
                result=result,
            )
        return result

    receipt = read_audit(state, event, "guard")
    if receipt:
        return plain(receipt["guard_result"])
    markers = state.get_item(Key=STATE_KEY, ConsistentRead=True).get("Item", {})
    slot = iso(parse_time(event["slot"]))
    if (
        markers.get("last_started_at") == slot
        and markers.get("last_started_by") == event["execution_arn"]
    ):
        return proceed(plain(markers["guard_result"]))

    def check_time():
        # SDK calls have short timeouts; leave room for an in-flight call and audit.
        if remaining_ms() <= 15000:
            raise TimeoutError("guard could not finish writer fence before deadline")

    for page in states.get_paginator("list_executions").paginate(
        stateMachineArn=config.state_machine_arn,
        statusFilter="RUNNING",
    ):
        check_time()
        if any(row["executionArn"] != event["execution_arn"] for row in page["executions"]):
            return busy("busy_execution")

    if not claim(event, states=states, state=state):
        return busy("busy_execution")

    observed_at = now()
    cutoff = observed_at - timedelta(seconds=config.fence_lookback_seconds)
    done = False
    for page in athena.client.get_paginator("list_query_executions").paginate(
        WorkGroup=config.workgroup,
        PaginationConfig={"PageSize": 50},
    ):
        check_time()
        ids = page["QueryExecutionIds"]
        if not ids:
            continue
        result = athena.client.batch_get_query_execution(QueryExecutionIds=ids)
        if result.get("UnprocessedQueryExecutionIds"):
            raise RuntimeError("guard could not inspect every writer query")
        queries = {row["QueryExecutionId"]: row for row in result["QueryExecutions"]}
        # BatchGet is unordered. Preserve ListQueryExecutions' newest-first order.
        for query_id in ids:
            query = queries[query_id]
            status = query["Status"]
            submitted = status["SubmissionDateTime"]
            if submitted < cutoff:
                done = True
                break
            if status["State"] not in {"QUEUED", "RUNNING"}:
                continue
            if (observed_at - submitted).total_seconds() <= config.orphan_age_seconds:
                return busy("busy_query")
            check_time()
            athena.client.stop_query_execution(QueryExecutionId=query_id)
            while True:
                check_time()
                status = athena.client.get_query_execution(QueryExecutionId=query_id)[
                    "QueryExecution"
                ]["Status"]
                if status["State"] in TERMINAL:
                    break
                sleep(0.25)
            fenced += 1
        if done:
            break

    markers = state.get_item(Key=STATE_KEY, ConsistentRead=True).get("Item", {})
    previous_succeeded = not markers.get("last_started_at") or bool(
        markers.get("last_success_at")
        and parse_time(markers["last_success_at"]) >= parse_time(markers["last_started_at"])
    )
    result = {
        "proceed": True,
        "previous_succeeded": previous_succeeded,
        "last_full_eval_at": markers.get("last_full_eval_at"),
        "fenced": fenced,
    }
    try:
        state.update_item(
            Key=STATE_KEY,
            UpdateExpression=(
                "SET last_started_at = :slot, last_started_by = :owner, "
                "previous_succeeded = :previous, guard_result = :result"
            ),
            ConditionExpression="attribute_not_exists(last_started_at) OR last_started_at < :slot",
            ExpressionAttributeValues={
                ":slot": slot,
                ":owner": event["execution_arn"],
                ":previous": previous_succeeded,
                ":result": result,
            },
        )
    except state.meta.client.exceptions.ConditionalCheckFailedException:
        LOG.info("cycle marker last_started_at already at or beyond slot; unchanged")
    return proceed(result)


def decide(event):
    slot = parse_time(event["slot"])
    last_full = event["guard"]["last_full_eval_at"]
    recent = bool(last_full and timedelta(0) <= slot - parse_time(last_full) < timedelta(hours=1))
    skip = event["merge"]["rows_out"] == 0 and event["guard"]["previous_succeeded"] and recent
    return {"skip": bool(skip), "detection_ran": not skip, "maintain": slot.minute == 0}


def mark_success(event, *, config, athena, state, cloudwatch, now):
    slot = iso(parse_time(event["slot"]))
    attributes = {
        "last_success_at": slot,
        "last_success_staged_at": iso(parse_time(event["merge"]["window_end"])),
    }
    if event["decision"]["detection_ran"]:
        attributes["last_full_eval_at"] = slot
    for attribute, value in attributes.items():
        forward(state, attribute, value)
    completed_at = audit_once(
        athena,
        config,
        event,
        now,
        "succeeded",
        None,
        step="cycle" if event["decision"]["detection_ran"] else "cycle_detection_skipped",
        merge=event["merge"],
        state=state,
    )
    cloudwatch.put_metric_data(
        Namespace=config.metric_namespace,
        MetricData=[
            {
                "MetricName": "CycleSucceeded",
                "Value": 1,
                "Unit": "Count",
                "Timestamp": parse_time(completed_at),
            }
        ],
    )
    release(event, state)
    return {"status": "succeeded"}


def sdk_config(*, guard_athena=False):
    from botocore.config import Config as SDKConfig

    return SDKConfig(
        connect_timeout=2,
        read_timeout=5,
        retries={"total_max_attempts": 10, "mode": "adaptive"}
        if guard_athena
        else {"total_max_attempts": 2, "mode": "standard"},
    )


def start_handler(event, context):
    # Reject malformed events before creating any AWS clients.
    start_input(event, lambda: datetime.now(UTC))
    import boto3

    return start(
        event,
        states=boto3.client("stepfunctions", config=sdk_config()),
        state_machine_arn=os.environ["STATE_MACHINE_ARN"],
        now=lambda: datetime.now(UTC),
    )


def lambda_handler(event, context):
    if not isinstance(event, dict) or event.get("step") not in {"guard", "decide", "mark_success"}:
        raise ValueError("step must be guard, decide or mark_success")
    if event["step"] == "decide":
        return decide(event)
    import boto3

    sdk = sdk_config()
    config = Config(
        state_machine_arn=os.environ["STATE_MACHINE_ARN"],
        workgroup=os.environ["WORKGROUP"],
        run_log_table=os.environ["RUN_LOG_TABLE"],
        orphan_age_seconds=int(os.environ.get("ORPHAN_AGE_SECONDS", "360")),
        fence_lookback_seconds=int(os.environ.get("FENCE_LOOKBACK_SECONDS", "7200")),
        metric_namespace=os.environ["METRIC_NAMESPACE"],
    )
    athena = Athena(
        boto3.client("athena", config=sdk_config(guard_athena=event["step"] == "guard")),
        config.workgroup,
        context.get_remaining_time_in_millis,
    )
    args = {
        "config": config,
        "athena": athena,
        "state": boto3.resource("dynamodb", config=sdk).Table(os.environ["STATE_TABLE"]),
        "now": lambda: datetime.now(UTC),
    }
    if event["step"] == "guard":
        return guard(
            event,
            **args,
            states=boto3.client("stepfunctions", config=sdk),
            remaining_ms=context.get_remaining_time_in_millis,
        )
    return mark_success(event, **args, cloudwatch=boto3.client("cloudwatch", config=sdk))
