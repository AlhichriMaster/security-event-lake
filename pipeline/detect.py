"""Detect and Reconcile cycle tasks: evaluate rules over the horizon, then make
the stored occurrences match what the rules produced (plan 7.2, 7.3; ADR-1)."""

import hashlib
import json
import logging
import os
import re
import time
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from string import Template

from pipeline.cycle import plain
from pipeline.merge import STATE_KEY, parse_time
from pipeline.merge_sql import literal, table, timestamp

LOG = logging.getLogger(__name__)
LOG.setLevel(logging.INFO)

RULES_PATH = Path(__file__).resolve().parents[1] / "detections/rules.json"
STAGED_TABLES = ("api_activity", "authentication", "detection_finding")
CURATED_VIEWS = ("v_authentication", "v_api_activity")
CURATED_OBS_TABLES = ("obs_principal_operation_daily", "obs_key_location_daily")
ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
TERMINAL = {"SUCCEEDED", "FAILED", "CANCELLED"}
EVIDENCE_CAP = 50
DURATION_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}
# Result columns every rule returns, around its dedup fields (plan 7.2).
LEADING_COLUMNS = ("occurrence_key", "anchor_time")
TRAILING_COLUMNS = (
    "severity",
    "condition_event_time",
    "condition_staged_at",
    "evidence_event_uids",
    "event_count",
    "geo_version",
)
OPTIONAL_TRAILING_COLUMNS = ("baseline_confidence",)
BASELINE_CONFIDENCES = ("low", "high")
RESERVED_COLUMNS = set(LEADING_COLUMNS) | set(TRAILING_COLUMNS) | set(OPTIONAL_TRAILING_COLUMNS)
SEVERITIES = ("low", "medium", "high", "critical")
# Set on every occurrence write so AssignAlerts (#19) and Project (#20) find
# exactly what changed; each clears its own flag once its work is done.
PENDING = {"assign_pending": "1", "project_pending": "1"}

# Stored attributes that make up an occurrence's content; a change to any of
# them (and only them) is a write, so an unchanged re-run writes nothing.
# anchor_time, dedup_key and dedup_values are not content: they must be functions
# of occurrence_key (the anchor is in the sort key; the dedup values decide the
# occurrence's alert, #19), so a change is a contract violation instead.
CONTENT = (
    "status",
    "rule_version",
    "occurrence_key",
    "severity",
    "condition_event_time",
    "condition_staged_at",
    "evidence_event_uids",
    "event_count",
    "geo_version",
    "baseline_confidence",
)


class DetectionError(RuntimeError):
    """A rule, query or contract failure: fails the step, and so the cycle."""


@dataclass(frozen=True)
class Config:
    workgroup: str
    staged_db: str
    ops_topic_arn: str
    horizon_hours: int = 24
    curated_db: str | None = None


# ---------------------------------------------------------------- rules


def duration(value):
    if not (isinstance(value, str) and len(value) >= 2 and value[-1] in DURATION_UNITS):
        raise DetectionError(f"bad duration {value!r}")
    return timedelta(seconds=int(value[:-1]) * DURATION_UNITS[value[-1]])


def evaluation_digest(rules, config):
    """Identifies everything that decides what Detect evaluated: the rule set (ids,
    versions, SQL, params), the horizon and the staged database."""
    evaluated = {
        "rules": rules,
        "horizon_hours": config.horizon_hours,
        "staged_db": config.staged_db,
        "curated_db": config.curated_db or config.staged_db,
    }
    text = json.dumps(evaluated, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode()).hexdigest()


# Fields whose type decides behaviour; checked again at load because YAML parsers
# disagree on scalars such as `no` (a string to Terraform's YAML 1.2 decoder).
FIELD_TYPES = {
    "id": str,
    "version": int,
    "severity": str,
    "sql_text": str,
    "lookback": str,
    "lookahead": str,
    "requires_baseline": bool,
    "dedup_fields": list,
}


def load_rules(path=RULES_PATH):
    """rules.json is built by Terraform from detections/rules/*.yaml (schema-checked in CI)."""
    rules = json.loads(Path(path).read_text())
    for rule in rules:
        for field, kind in FIELD_TYPES.items():
            value = rule.get(field)
            if not isinstance(value, kind) or (kind is int and isinstance(value, bool)):
                raise DetectionError(f"{rule.get('id')}: {field} must be a {kind.__name__}")
        if not all(isinstance(field, str) for field in rule["dedup_fields"]):
            raise DetectionError(f"{rule['id']}: dedup_fields must be strings")
    ids = [rule["id"] for rule in rules]
    if len(ids) != len(set(ids)):
        raise DetectionError("duplicate rule ids")
    for rule in rules:
        if set(rule["dedup_fields"]) & RESERVED_COLUMNS:
            raise DetectionError(f"{rule['id']}: dedup field collides with a result column")
    return {rule["id"]: rule for rule in rules}


# ---------------------------------------------------------------- rendering


def iso(value):
    """Fixed-width UTC timestamps, so sort keys order lexically by time."""
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def later(previous, now):
    """The next updated_at of an item last stamped `previous`: `now`, or one
    microsecond after `previous` if a writer's clock lags or two changes share a
    step. Every change therefore moves updated_at strictly forward, which the
    Iceberg projection relies on to let only newer content win (#20)."""
    if previous is None or now > previous:
        return now
    stamp = datetime.strptime(previous, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=UTC)
    return iso(stamp + timedelta(microseconds=1))


def horizon(slot, config):
    anchor_end = parse_time(slot)
    return anchor_end - timedelta(hours=config.horizon_hours), anchor_end


def sql_value(value):
    if isinstance(value, bool):
        return "TRUE" if value else "FALSE"
    if isinstance(value, int | float):
        return repr(value)
    if isinstance(value, str):
        return literal(value)
    if isinstance(value, list) and value:
        return "ARRAY[" + ", ".join(sql_value(item) for item in value) + "]"
    raise DetectionError(f"unsupported parameter value {value!r}")


def string_array(values):
    if not values:
        return "CAST(ARRAY[] AS array(varchar))"
    return "ARRAY[" + ", ".join(literal(value) for value in values) + "]"


def render(rule, slot, config):
    """Deterministic SQL for one rule: the same slot renders identical text."""
    anchor_start, anchor_end = horizon(slot, config)
    context_start = anchor_start - duration(rule["lookback"])
    context_end = anchor_end + duration(rule["lookahead"])
    day_start = datetime(context_start.year, context_start.month, context_start.day, tzinfo=UTC)
    day_end = datetime(context_end.year, context_end.month, context_end.day, tzinfo=UTC)
    values = {
        "anchor_start": timestamp(anchor_start),
        "anchor_end": timestamp(anchor_end),
        "context_start": timestamp(context_start),
        "context_end": timestamp(context_end),
        "day_start": timestamp(day_start),
        "day_end": timestamp(day_end + timedelta(days=1)),
        "rule_id": literal(rule["id"]),
        "rule_version": literal(rule["version"]),
        **{name: table(config.staged_db, name) for name in STAGED_TABLES},
        **{name: table(config.curated_db or config.staged_db, name) for name in CURATED_VIEWS},
        **{name: table(config.curated_db or config.staged_db, name) for name in CURATED_OBS_TABLES},
        **{f"param_{name}": sql_value(value) for name, value in rule.get("params", {}).items()},
        **{
            f"allow_{name}": string_array(values)
            for name, values in rule.get("allow_list", {}).items()
        },
    }
    try:
        return Template(rule["sql_text"]).substitute(values)
    except (KeyError, ValueError) as exc:
        raise DetectionError(f"{rule['id']}: bad SQL placeholder ({exc})") from None


def baseline_ready(markers, slot):
    if markers.get("obs_build_status") not in (None, "ready"):
        return False
    built = markers.get("obs_built_through")
    if not isinstance(built, str) or not ISO_DATE_RE.fullmatch(built):
        return False
    try:
        built_date = date.fromisoformat(built)
    except ValueError:
        return False
    required_through = parse_time(slot).date() - timedelta(days=1)
    return built_date >= required_through


# ---------------------------------------------------------------- Detect


def detect(event, *, config, rules, athena, state, sns, remaining_ms, sleep=time.sleep):
    slot = event["slot"]
    gated = [rule_id for rule_id, rule in sorted(rules.items()) if rule["requires_baseline"]]
    skipped = []
    if gated:
        markers = state.get_item(Key=STATE_KEY, ConsistentRead=True).get("Item", {})
        if not baseline_ready(markers, slot):
            skipped = gated
            # Rule ids and a reason only: no data values leave the lake.
            sns.publish(
                TopicArn=config.ops_topic_arn,
                Subject="Detection rules skipped: baseline not ready",
                Message=json.dumps(
                    {"type": "baseline_gated", "slot": slot, "rules": skipped}, sort_keys=True
                ),
            )
            LOG.warning(
                "baseline not ready (obs_built_through=%r, required_through=%s); skipped %s",
                markers.get("obs_built_through"),
                (parse_time(slot).date() - timedelta(days=1)).isoformat(),
                skipped,
            )
    queries = {}
    try:
        for rule_id in sorted(rules):
            if rule_id in skipped:
                continue
            check_time(remaining_ms)
            queries[rule_id] = athena.start_query_execution(
                QueryString=render(rules[rule_id], slot, config),
                WorkGroup=config.workgroup,
                ResultReuseConfiguration={"ResultReuseByAgeConfiguration": {"Enabled": False}},
            )["QueryExecutionId"]
        pending = dict(queries)
        while pending:
            for rule_id, query_id in list(pending.items()):
                status = athena.get_query_execution(QueryExecutionId=query_id)["QueryExecution"][
                    "Status"
                ]
                if status["State"] == "SUCCEEDED":
                    del pending[rule_id]
                elif status["State"] in TERMINAL:
                    raise DetectionError(f"{rule_id}: query {status['State'].lower()}")
            if pending:
                check_time(remaining_ms)
                sleep(0.5)
    except Exception:
        # A failed or interrupted Detect must not leave writer-workgroup queries
        # behind; Guard fences any that this cleanup misses.
        for query_id in queries.values():
            try:
                athena.stop_query_execution(QueryExecutionId=query_id)
            except Exception:
                LOG.error("rule query cancellation failed; writer fence required")
        raise
    # Reconcile checks this: a deploy between the two tasks must not interpret
    # one rule set's results with another's versions or contract.
    return {
        "queries": queries,
        "skipped": skipped,
        "evaluation_digest": evaluation_digest(rules, config),
    }


def check_time(remaining_ms):
    if remaining_ms() <= 30000:
        raise DetectionError("detect could not finish before the Lambda deadline")


# ---------------------------------------------------------------- Reconcile


def digest(*parts):
    """sha256 over a compact JSON array: unambiguous for any field values."""
    text = json.dumps(list(parts), separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode()).hexdigest()


def parse_timestamp(value, column):
    if not value:
        raise DetectionError(f"{column} is null")
    text = value.removesuffix(" UTC").replace(" ", "T", 1)
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def result_rows(athena, query_id):
    header, rows = None, []
    for page in athena.get_paginator("get_query_results").paginate(QueryExecutionId=query_id):
        result = page.get("ResultSet", {})
        if header is None:
            header = [column["Name"] for column in result["ResultSetMetadata"]["ColumnInfo"]]
            page_rows = result.get("Rows", [])[1:]  # The first row repeats the header.
        else:
            page_rows = result.get("Rows", [])
        rows.extend([cell.get("VarCharValue") for cell in row["Data"]] for row in page_rows)
    return header or [], rows


def expected_columns(rule):
    return [*LEADING_COLUMNS, *rule["dedup_fields"], *TRAILING_COLUMNS]


def accepted_headers(rule):
    base = expected_columns(rule)
    if rule.get("requires_baseline"):
        return (base, [*base, *OPTIONAL_TRAILING_COLUMNS])
    return (base,)


def occurrence(rule, header, row, anchor_start, anchor_end):
    values = dict(zip(header, row, strict=True))
    rule_id = rule["id"]
    anchor = parse_timestamp(values["anchor_time"], "anchor_time")
    if not anchor_start <= anchor <= anchor_end:
        raise DetectionError(f"{rule_id}: anchor_time outside the horizon")
    if not values["occurrence_key"]:
        raise DetectionError(f"{rule_id}: occurrence_key is null")
    if not values["account_id"]:
        raise DetectionError(f"{rule_id}: account_id is null or empty")
    if values["severity"] not in SEVERITIES:
        raise DetectionError(f"{rule_id}: bad severity")
    try:
        evidence = json.loads(values["evidence_event_uids"] or "[]")
        event_count = int(values["event_count"])
    except (TypeError, ValueError):
        raise DetectionError(f"{rule_id}: bad evidence or event_count encoding") from None
    if not isinstance(evidence, list) or not all(isinstance(uid, str) for uid in evidence):
        raise DetectionError(f"{rule_id}: evidence_event_uids must be a JSON string array")
    dedup_values = {field: values[field] for field in rule["dedup_fields"]}
    occurrence_id = digest(rule_id, rule["version"], values["occurrence_key"])
    item = {
        "PK": f"OCC#{rule_id}",
        "SK": f"{iso(anchor)}#{occurrence_id}",
        "rule_id": rule_id,
        "occurrence_id": occurrence_id,
        "status": "active",
        "rule_version": rule["version"],
        "occurrence_key": values["occurrence_key"],
        "dedup_key": digest(rule_id, [dedup_values[field] for field in rule["dedup_fields"]]),
        "dedup_values": dedup_values,
        "severity": values["severity"],
        "anchor_time": iso(anchor),
        "condition_event_time": iso(
            parse_timestamp(values["condition_event_time"], "condition_event_time")
        ),
        "condition_staged_at": iso(
            parse_timestamp(values["condition_staged_at"], "condition_staged_at")
        ),
        "evidence_event_uids": evidence[:EVIDENCE_CAP],
        "event_count": event_count,
        "geo_version": values["geo_version"],
    }
    if "baseline_confidence" in values:
        confidence = values["baseline_confidence"]
        if confidence not in BASELINE_CONFIDENCES:
            raise DetectionError(f"{rule_id}: bad baseline_confidence")
        item["baseline_confidence"] = confidence
    return item


def stored(state, rule_id, anchor_start, anchor_end):
    """Every stored occurrence of a rule whose anchor is inside the horizon."""
    items, start_key = [], None
    while True:
        query = {
            "KeyConditionExpression": "PK = :pk AND SK BETWEEN :start AND :end",
            "ExpressionAttributeValues": {
                ":pk": f"OCC#{rule_id}",
                ":start": iso(anchor_start),
                # '~' sorts after the '#<hex id>' suffix of an anchor at anchor_end.
                ":end": iso(anchor_end) + "~",
            },
            "ConsistentRead": True,
        }
        if start_key:
            query["ExclusiveStartKey"] = start_key
        page = state.query(**query)
        items.extend(plain(item) for item in page.get("Items", []))
        start_key = page.get("LastEvaluatedKey")
        if not start_key:
            return items


def anchor_key(rule_id, occurrence_id):
    """The occurrence's anchor record: one per occurrence_id, whatever its anchor,
    so an anchor change is caught even when the old anchor is outside the horizon."""
    return {"PK": f"OCC#{rule_id}#ID", "SK": occurrence_id}


def create_operations(rule_id, item):
    record = anchor_key(rule_id, item["occurrence_id"]) | {"anchor_time": item["anchor_time"]}
    return [
        # Absent or the same anchor, so a repeat of an interrupted create is harmless.
        (
            "Put",
            {
                "Item": record,
                "ConditionExpression": "attribute_not_exists(PK) OR anchor_time = :anchor",
                "ExpressionAttributeValues": {":anchor": item["anchor_time"]},
            },
        ),
        ("Put", {"Item": item, "ConditionExpression": "attribute_not_exists(PK)"}),
    ]


def update_operations(item, changes, now):
    """Conditional on the read updated_at: a concurrent writer fails this step."""
    names = {f"#a{index}": name for index, name in enumerate(changes)}
    values = {f":v{index}": value for index, value in enumerate(changes.values())}
    assignments = [f"#a{index} = :v{index}" for index in range(len(changes))]
    return [
        (
            "Update",
            {
                "Key": {"PK": item["PK"], "SK": item["SK"]},
                "UpdateExpression": "SET " + ", ".join([*assignments, "updated_at = :now"]),
                "ConditionExpression": "updated_at = :read",
                "ExpressionAttributeNames": names,
                "ExpressionAttributeValues": values
                | {":now": later(item["updated_at"], now), ":read": item["updated_at"]},
            },
        )
    ]


def fenced_write(state, execution_arn, operations):
    """One transaction that applies only while this execution holds the cycle claim,
    so an execution that lost the claim mid-step (aborted while its Lambda still
    runs) can never write after a newer cycle has taken over."""
    table = state.name
    fence = {
        "ConditionCheck": {
            "TableName": table,
            "Key": STATE_KEY,
            "ConditionExpression": "active_execution = :owner",
            "ExpressionAttributeValues": {":owner": execution_arn},
        }
    }
    items = [fence] + [{kind: {"TableName": table} | body} for kind, body in operations]
    # The resource client serializes native Python values to AttributeValues.
    client = state.meta.client
    try:
        client.transact_write_items(TransactItems=items)
    except client.exceptions.TransactionCanceledException as error:
        reasons = error.response.get("CancellationReasons") or []
        if reasons and reasons[0].get("Code") == "ConditionalCheckFailed":
            raise DetectionError(
                "superseded: this execution no longer holds the cycle claim"
            ) from error
        raise


def reconcile_rule(rule, header, rows, *, slot, execution_arn, config, state, now):
    rule_id = rule["id"]
    if header not in accepted_headers(rule):
        raise DetectionError(f"{rule_id}: result columns do not match the contract")
    anchor_start, anchor_end = horizon(slot, config)
    produced = {}
    for row in rows:
        item = occurrence(rule, header, row, anchor_start, anchor_end)
        if item["occurrence_id"] in produced:
            raise DetectionError(f"{rule_id}: duplicate occurrence_key")
        produced[item["occurrence_id"]] = item
    existing = {
        item["occurrence_id"]: item for item in stored(state, rule_id, anchor_start, anchor_end)
    }
    # Plan every write before making any, so a contract violation writes nothing.
    creates, updates = [], []
    counts = {"created": 0, "updated": 0, "retracted": 0, "unchanged": 0}
    for occurrence_id, item in produced.items():
        old = existing.get(occurrence_id)
        if old is None:
            record = state.get_item(
                Key=anchor_key(rule_id, occurrence_id), ConsistentRead=True
            ).get("Item")
            if record and record["anchor_time"] != item["anchor_time"]:
                raise DetectionError(f"{rule_id}: anchor_time changed for an existing occurrence")
            creates.append(item)
            continue
        if old["anchor_time"] != item["anchor_time"]:
            raise DetectionError(f"{rule_id}: anchor_time changed for an existing occurrence")
        if (old["dedup_key"], old["dedup_values"]) != (item["dedup_key"], item["dedup_values"]):
            raise DetectionError(f"{rule_id}: dedup values changed for an existing occurrence")
        changes = {
            field: item[field]
            for field in CONTENT
            if field in item and old.get(field) != item[field]
        }
        if changes:
            # alert_id (#19) and created_at are never in CONTENT, so they are preserved.
            updates.append((old, changes | {"last_produced_slot": slot}))
        else:
            counts["unchanged"] += 1
    retractions = [
        old
        for occurrence_id, old in existing.items()
        if occurrence_id not in produced and old.get("status") == "active"
    ]
    written_at = iso(now())
    for item in creates:
        created = (
            item
            | PENDING
            | {
                "created_at": written_at,
                "updated_at": written_at,
                "last_produced_slot": slot,
            }
        )
        fenced_write(state, execution_arn, create_operations(rule_id, created))
        counts["created"] += 1
    for old, changes in updates:
        fenced_write(state, execution_arn, update_operations(old, changes | PENDING, written_at))
        counts["updated"] += 1
    for old in retractions:
        fenced_write(
            state,
            execution_arn,
            update_operations(old, {"status": "retracted"} | PENDING, written_at),
        )
        counts["retracted"] += 1
    LOG.info("reconciled %s: %s", rule_id, counts)
    return counts


def reconcile(event, *, config, rules, athena, state, now):
    if event["detect"].get("evaluation_digest") != evaluation_digest(rules, config):
        raise DetectionError(
            "rules or horizon changed between Detect and Reconcile; the next cycle re-evaluates"
        )
    # Fence: only the execution holding the cycle claim may write occurrences.
    # This early check saves the reads; every write repeats it atomically.
    markers = state.get_item(Key=STATE_KEY, ConsistentRead=True).get("Item", {})
    if markers.get("active_execution") != event["execution_arn"]:
        raise DetectionError("superseded: this execution no longer holds the cycle claim")
    queries = event["detect"]["queries"]
    unknown = set(queries) - set(rules)
    if unknown:
        raise DetectionError(f"query results for unknown rules {sorted(unknown)}")
    totals = {}
    for rule_id in sorted(queries):
        header, rows = result_rows(athena, queries[rule_id])
        totals[rule_id] = reconcile_rule(
            rules[rule_id],
            header,
            rows,
            slot=event["slot"],
            execution_arn=event["execution_arn"],
            config=config,
            state=state,
            now=now,
        )
    return {"rules": totals}


# ---------------------------------------------------------------- handler


def sdk_config():
    from botocore.config import Config as SDKConfig

    return SDKConfig(
        connect_timeout=2, read_timeout=10, retries={"total_max_attempts": 5, "mode": "adaptive"}
    )


def lambda_handler(event, context):
    if not isinstance(event, dict) or event.get("step") not in {"detect", "reconcile"}:
        raise ValueError("step must be detect or reconcile")
    import boto3

    sdk = sdk_config()
    config = Config(
        workgroup=os.environ["WORKGROUP"],
        staged_db=os.environ["STAGED_DB"],
        ops_topic_arn=os.environ["OPS_TOPIC_ARN"],
        horizon_hours=int(os.environ["DETECTION_HORIZON_HOURS"]),
        curated_db=os.environ["CURATED_DB"],
    )
    rules = load_rules()
    athena = boto3.client("athena", config=sdk)
    state = boto3.resource("dynamodb", config=sdk).Table(os.environ["STATE_TABLE"])
    if event["step"] == "detect":
        return detect(
            event,
            config=config,
            rules=rules,
            athena=athena,
            state=state,
            sns=boto3.client("sns", config=sdk),
            remaining_ms=context.get_remaining_time_in_millis,
        )
    return reconcile(
        event,
        config=config,
        rules=rules,
        athena=athena,
        state=state,
        now=lambda: datetime.now(UTC),
    )
