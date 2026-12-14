"""AssignAlerts, aggregate recomputation and Notify (docs/plan.md 7.3).

The decisions are pure functions (`choose`, `assign_batch`, `recompute`); the
step functions around them only read and write the state table. Every write is
a transaction fenced on the cycle claim, conditional on the `updated_at` it read.
"""

import json
import logging
import os
from datetime import UTC, datetime
from itertools import chain

from pipeline.cycle import plain
from pipeline.detect import (
    SEVERITIES,
    DetectionError,
    digest,
    duration,
    fenced_write,
    iso,
    load_rules,
    sdk_config,
)
from pipeline.merge import STATE_KEY, parse_time

LOG = logging.getLogger(__name__)
LOG.setLevel(logging.INFO)

SEVERITY_RANK = {severity: rank for rank, severity in enumerate(SEVERITIES, start=1)}
OPEN = ("open", "acknowledged")
ASSIGN_BATCH = 1000
MESSAGE_EVIDENCE = 10
METRIC = "NotifyPendingOldestSeconds"


def rank(severity):
    """None (never notified) ranks below low."""
    return SEVERITY_RANK.get(severity, 0)


# ---------------------------------------------------------------- pure layer


def matches(alert, anchor, suppression):
    """Two-sided, event-time suppression window (plan 7.3)."""
    first, last = parse_time(alert["first_seen"]), parse_time(alert["last_seen"])
    return first - suppression <= anchor <= last + suppression


def choose(candidates, anchor, suppression):
    """The open alert with the nearest last_seen; ties go to the smallest alert_id."""
    found = [
        alert
        for alert in candidates
        if alert["status"] in OPEN and matches(alert, anchor, suppression)
    ]
    if not found:
        return None
    return min(
        found, key=lambda alert: (abs(parse_time(alert["last_seen"]) - anchor), alert["alert_id"])
    )


def order(occurrence):
    return occurrence["anchor_time"], occurrence["occurrence_id"]


def new_alert(occurrence):
    alert_id = digest(occurrence["dedup_key"], occurrence["occurrence_id"])
    return {
        "PK": f"ALERT#{alert_id}",
        "SK": "ALERT",
        "alert_id": alert_id,
        "rule_id": occurrence["rule_id"],
        "dedup_key": occurrence["dedup_key"],
        "dedup_values": occurrence["dedup_values"],
        "status": "open",
        "open_dedup_key": occurrence["dedup_key"],
        "first_seen": occurrence["anchor_time"],
        "last_seen": occurrence["anchor_time"],
    }


def assign_batch(occurrences, open_alerts, suppression_of):
    """Assign every unassigned active occurrence, in (anchor_time, occurrence_id)
    order whatever the input order, so one batch always yields the same alerts.

    `open_alerts` maps dedup_key to its open or acknowledged alerts. Returns
    (occurrence, alert_id, created, first_seen, last_seen) per assignment, with
    each alert's bounds widened as the batch goes, so later occurrences in the
    same batch can join an alert created or extended earlier in it.
    """
    alerts = {key: [dict(alert) for alert in group] for key, group in open_alerts.items()}
    plan = []
    for occurrence in sorted(occurrences, key=order):
        if occurrence["status"] != "active" or occurrence.get("alert_id"):
            continue
        anchor = parse_time(occurrence["anchor_time"])
        candidates = alerts.setdefault(occurrence["dedup_key"], [])
        alert = choose(candidates, anchor, suppression_of(occurrence["rule_id"]))
        created = alert is None
        if created:
            alert = new_alert(occurrence)
            candidates.append(alert)
        else:
            # Fixed-width ISO timestamps compare correctly as strings.
            alert["first_seen"] = min(alert["first_seen"], occurrence["anchor_time"])
            alert["last_seen"] = max(alert["last_seen"], occurrence["anchor_time"])
        plan.append(
            (occurrence, alert["alert_id"], created, alert["first_seen"], alert["last_seen"])
        )
    return plan


def recompute(alert, occurrences, now):
    """The alert after recomputing its aggregates from its occurrences (plan 7.3).

    Returns the alert unchanged (same dict contents) when nothing differs, so a
    re-run writes nothing. `now` stamps updated_at and a new notify_since only.
    """
    new = dict(alert)
    active = [item for item in occurrences if item["status"] == "active"]
    if active:
        new["first_seen"] = min(item["anchor_time"] for item in active)
        new["last_seen"] = max(item["anchor_time"] for item in active)
        uids = chain.from_iterable(item["evidence_event_uids"] for item in active)
        new["event_count"] = len(set(uids))
        new["max_severity"] = max((item["severity"] for item in active), key=rank)
        if new["status"] == "withdrawn":
            new["status"] = "open"  # withdrawal was the system's call, not a person's
    else:
        new["event_count"] = 0
        if new["status"] in OPEN:
            new["status"] = "withdrawn"
    if new["status"] in OPEN:
        new["open_dedup_key"] = new["dedup_key"]
    else:
        new.pop("open_dedup_key", None)
    due = (
        bool(active)
        and new["status"] in OPEN
        and rank(new.get("max_severity")) > rank(new.get("notified_severity"))
    )
    if due:
        new["notify_pending"] = "1"
        new.setdefault("notify_since", now)
    else:
        new.pop("notify_pending", None)
        new.pop("notify_since", None)
    if new != alert:
        new["updated_at"] = now
    return new


# ---------------------------------------------------------------- state I/O


def check_claim(state, execution_arn):
    """Saves the reads when superseded; every write repeats the check atomically."""
    markers = state.get_item(Key=STATE_KEY, ConsistentRead=True).get("Item", {})
    if markers.get("active_execution") != execution_arn:
        raise DetectionError("superseded: this execution no longer holds the cycle claim")


def read(state, key):
    item = state.get_item(Key={"PK": key["PK"], "SK": key["SK"]}, ConsistentRead=True).get("Item")
    return plain(item) if item is not None else None


def index_keys(state, index, attribute, value, limit=None):
    """Table keys from a KEYS_ONLY index. Index reads are eventually consistent,
    so callers re-read every item before deciding anything."""
    keys, start_key = [], None
    while True:
        query = {
            "IndexName": index,
            "KeyConditionExpression": "#k = :v",
            "ExpressionAttributeNames": {"#k": attribute},
            "ExpressionAttributeValues": {":v": value},
        }
        if start_key:
            query["ExclusiveStartKey"] = start_key
        page = state.query(**query)
        keys.extend({"PK": item["PK"], "SK": item["SK"]} for item in page.get("Items", []))
        if limit is not None and len(keys) >= limit:
            return keys[:limit]
        start_key = page.get("LastEvaluatedKey")
        if not start_key:
            return keys


def update(item, sets=None, removes=(), condition="updated_at = :read", values=None):
    """One transactional Update of `item`; the condition sees the read updated_at."""
    names, expression_values, assignments, removals = {}, dict(values or {}), [], []
    for index, (name, value) in enumerate((sets or {}).items()):
        names[f"#s{index}"] = name
        expression_values[f":s{index}"] = value
        assignments.append(f"#s{index} = :s{index}")
    for index, name in enumerate(removes):
        names[f"#r{index}"] = name
        removals.append(f"#r{index}")
    clauses = []
    if assignments:
        clauses.append("SET " + ", ".join(assignments))
    if removals:
        clauses.append("REMOVE " + ", ".join(removals))
    if ":read" in condition:
        expression_values[":read"] = item["updated_at"]
    body = {
        "Key": {"PK": item["PK"], "SK": item["SK"]},
        "UpdateExpression": " ".join(clauses),
        "ConditionExpression": condition,
        "ExpressionAttributeNames": names,
    }
    if expression_values:
        body["ExpressionAttributeValues"] = expression_values
    return "Update", body


def changes(old, new):
    keys = ("PK", "SK")
    sets = {
        key: value for key, value in new.items() if key not in keys and old.get(key, ...) != value
    }
    removes = [key for key in old if key not in new]
    return sets, removes


def occurrences_of(state, alert_id, known):
    """Every occurrence of an alert, consistently read. Index lag can only hide
    occurrences assigned moments ago, and those are all in `known` (this batch)."""
    keys = {
        (key["PK"], key["SK"]): key
        for key in index_keys(state, "by_alert", "alert_id", alert_id)
        if key["SK"] != "ALERT"
    }
    for item in known:
        if item.get("alert_id") == alert_id:
            keys.setdefault((item["PK"], item["SK"]), item)
    found = [read(state, key) for key in keys.values()]
    return [item for item in found if item is not None and item.get("alert_id") == alert_id]


def assign_alerts(event, *, rules, state, now):
    execution_arn = event["execution_arn"]
    check_claim(state, execution_arn)
    suppression = {rule_id: duration(rule["suppression"]) for rule_id, rule in rules.items()}
    keys = index_keys(state, "assign_pending", "assign_pending", "1", limit=ASSIGN_BATCH)
    counts = {
        "assigned": 0,
        "created_alerts": 0,
        "recomputed": 0,
        "cleared": 0,
        "unknown_rule": 0,
        "deferred": len(keys) == ASSIGN_BATCH,
    }
    pending = []
    for key in keys:
        item = read(state, key)
        if item is None or not item.get("assign_pending"):
            continue
        if item["rule_id"] not in suppression:
            counts["unknown_rule"] += 1  # left pending until its rule is deployed again
            LOG.warning("occurrence of undeployed rule %s left pending", item["rule_id"])
            continue
        pending.append(item)

    unassigned = [
        item for item in pending if item["status"] == "active" and not item.get("alert_id")
    ]
    open_alerts = {}
    for dedup_key in sorted({item["dedup_key"] for item in unassigned}):
        found = (
            read(state, key)
            for key in index_keys(state, "open_by_dedup", "open_dedup_key", dedup_key)
        )
        open_alerts[dedup_key] = [
            alert
            for alert in found
            if alert is not None and alert["status"] in OPEN and alert["dedup_key"] == dedup_key
        ]
    stored = {alert["alert_id"]: alert for group in open_alerts.values() for alert in group}

    written_at = iso(now())
    for occurrence, alert_id, _created, first_seen, last_seen in assign_batch(
        unassigned, open_alerts, suppression.__getitem__
    ):
        operations = [
            update(
                occurrence,
                {"alert_id": alert_id, "updated_at": written_at},
                condition="updated_at = :read AND attribute_not_exists(alert_id)",
            )
        ]
        alert = stored.get(alert_id)
        if alert is None:
            alert = new_alert(occurrence) | {"created_at": written_at, "updated_at": written_at}
            operations.append(
                ("Put", {"Item": alert, "ConditionExpression": "attribute_not_exists(PK)"})
            )
            counts["created_alerts"] += 1
        else:
            bounds = {"first_seen": first_seen, "last_seen": last_seen, "updated_at": written_at}
            if {key: alert[key] for key in ("first_seen", "last_seen")} != {
                "first_seen": first_seen,
                "last_seen": last_seen,
            }:
                operations.append(update(alert, bounds))
                alert = alert | bounds
        fenced_write(state, execution_arn, operations)
        stored[alert_id] = alert
        occurrence["alert_id"] = alert_id
        occurrence["updated_at"] = written_at
        counts["assigned"] += 1

    for alert_id in sorted({item["alert_id"] for item in pending if item.get("alert_id")}):
        alert = read(state, {"PK": f"ALERT#{alert_id}", "SK": "ALERT"})
        if alert is None:
            raise DetectionError(f"occurrence refers to missing alert {alert_id}")
        new = recompute(alert, occurrences_of(state, alert_id, pending), written_at)
        if new != alert:
            sets, removes = changes(alert, new)
            fenced_write(state, execution_arn, [update(alert, sets, removes)])
            counts["recomputed"] += 1

    for occurrence in pending:
        # Bookkeeping only: updated_at stays, so the projection (#20) sees no change.
        fenced_write(state, execution_arn, [update(occurrence, removes=["assign_pending"])])
        counts["cleared"] += 1
    LOG.info("assigned alerts: %s", counts)
    return counts


def message(alert):
    body = {
        "alert_id": alert["alert_id"],
        "rule_id": alert["rule_id"],
        "severity": alert["max_severity"],
        "status": alert["status"],
        "dedup_values": alert["dedup_values"],
        "first_seen": alert["first_seen"],
        "last_seen": alert["last_seen"],
        "event_count": alert["event_count"],
    }
    return body


def notify(event, *, state, sns, topic_arn, cloudwatch, namespace, now, evidence_of):
    """At-least-once: publish, then mark sent only if max_severity is unchanged."""
    execution_arn = event["execution_arn"]
    check_claim(state, execution_arn)
    counts = {"sent": 0, "cleared": 0, "changed": 0}
    still_pending = []
    for key in index_keys(state, "notify_pending", "notify_pending", "1"):
        alert = read(state, key)
        if alert is None or not alert.get("notify_pending"):
            continue
        if alert["status"] not in OPEN:
            fenced_write(
                state, execution_arn, [update(alert, removes=["notify_pending", "notify_since"])]
            )
            counts["cleared"] += 1
            continue
        body = message(alert) | {"evidence_event_uids": evidence_of(alert)[:MESSAGE_EVIDENCE]}
        sns.publish(
            TopicArn=topic_arn,
            Subject=f"[{alert['max_severity'].upper()}] {alert['rule_id']} alert",
            Message=json.dumps(body, sort_keys=True),
            MessageAttributes={
                "alert_id": {"DataType": "String", "StringValue": alert["alert_id"]}
            },
        )
        written_at = iso(now())
        mark = update(
            alert,
            {
                "notified_severity": alert["max_severity"],
                "notified_at": written_at,
                "updated_at": written_at,
            },
            ["notify_pending", "notify_since"],
            condition="max_severity = :sent AND attribute_exists(notify_pending)",
            values={":sent": alert["max_severity"]},
        )
        client = state.meta.client
        try:
            fenced_write(state, execution_arn, [mark])
            counts["sent"] += 1
        except client.exceptions.TransactionCanceledException:
            # Escalated since it was read: still pending, so the next cycle sends again.
            counts["changed"] += 1
            still_pending.append(alert)
    current = now()
    oldest = max(
        ((current - parse_time(alert["notify_since"])).total_seconds() for alert in still_pending),
        default=0,
    )
    cloudwatch.put_metric_data(
        Namespace=namespace,
        MetricData=[{"MetricName": METRIC, "Value": max(oldest, 0), "Unit": "Seconds"}],
    )
    LOG.info("notified: %s", counts)
    return counts


def evidence_reader(state):
    """Distinct evidence of an alert's active occurrences, in anchor order."""

    def evidence_of(alert):
        occurrences = sorted(occurrences_of(state, alert["alert_id"], []), key=order)
        seen = {}
        for item in occurrences:
            if item["status"] == "active":
                for uid in item["evidence_event_uids"]:
                    seen.setdefault(uid, None)
        return list(seen)

    return evidence_of


# ---------------------------------------------------------------- handler


def lambda_handler(event, context):
    if not isinstance(event, dict) or event.get("step") not in {"assign_alerts", "notify"}:
        raise ValueError("step must be assign_alerts or notify")
    import boto3

    sdk = sdk_config()
    state = boto3.resource("dynamodb", config=sdk).Table(os.environ["STATE_TABLE"])
    clock = lambda: datetime.now(UTC)  # noqa: E731
    if event["step"] == "assign_alerts":
        return assign_alerts(event, rules=load_rules(), state=state, now=clock)
    return notify(
        event,
        state=state,
        sns=boto3.client("sns", config=sdk),
        topic_arn=os.environ["ALERTS_TOPIC_ARN"],
        cloudwatch=boto3.client("cloudwatch", config=sdk),
        namespace=os.environ["METRIC_NAMESPACE"],
        now=clock,
        evidence_of=evidence_reader(state),
    )
