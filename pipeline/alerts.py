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
    later,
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
# Every write that changes updated_at queues the item for Project (#20).
PROJECT = {"project_pending": "1"}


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
    re-run writes nothing. `now` stamps updated_at (always forward, see `later`)
    and a new notify_since only.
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
        new["updated_at"] = later(alert.get("updated_at"), now)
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


def index_keys(state, index, value, limit=None):
    """Table keys from a KEYS_ONLY work-queue index (assign_pending, notify_pending).
    Index reads are eventually consistent: lag can delay an item by a cycle, never
    lose it, and every item found is read again before anything is decided."""
    keys, start_key = [], None
    while True:
        query = {
            "IndexName": index,
            "KeyConditionExpression": "#k = :v",
            "ExpressionAttributeNames": {"#k": index},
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


def partition(state, pk, prefix):
    """Every item of one base-table partition with an SK prefix, read consistently.
    Membership and open-alert registries live here, never in an index, so recovery
    after a crash always sees every committed assignment."""
    items, start_key = [], None
    while True:
        query = {
            "KeyConditionExpression": "PK = :pk AND begins_with(SK, :prefix)",
            "ExpressionAttributeValues": {":pk": pk, ":prefix": prefix},
            "ConsistentRead": True,
        }
        if start_key:
            query["ExclusiveStartKey"] = start_key
        page = state.query(**query)
        items.extend(plain(item) for item in page.get("Items", []))
        start_key = page.get("LastEvaluatedKey")
        if not start_key:
            return items


def alert_key(alert_id):
    return {"PK": f"ALERT#{alert_id}", "SK": "ALERT"}


def member(alert_id, occurrence):
    """An alert's membership record for one occurrence, in the alert's partition."""
    return {
        "PK": f"ALERT#{alert_id}",
        "SK": f"MEMBER#{occurrence['PK']}#{occurrence['SK']}",
        "occurrence_pk": occurrence["PK"],
        "occurrence_sk": occurrence["SK"],
    }


def registry(alert):
    """Present exactly while the alert is open or acknowledged: the consistent
    list of alerts an occurrence with this dedup_key may join."""
    return {"PK": f"DEDUP#{alert['dedup_key']}", "SK": f"OPEN#{alert['alert_id']}"}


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


def occurrences_of(state, alert_id):
    """Every occurrence of an alert, from its membership records, read consistently."""
    found = (
        read(state, {"PK": record["occurrence_pk"], "SK": record["occurrence_sk"]})
        for record in partition(state, f"ALERT#{alert_id}", "MEMBER#")
    )
    occurrences = [item for item in found if item is not None]
    if any(item.get("alert_id") != alert_id for item in occurrences):
        raise DetectionError(f"membership of alert {alert_id} disagrees with its occurrences")
    return occurrences


def open_alerts_for(state, dedup_key):
    found = (
        read(state, alert_key(record["SK"].removeprefix("OPEN#")))
        for record in partition(state, f"DEDUP#{dedup_key}", "OPEN#")
    )
    alerts = [alert for alert in found if alert is not None]
    if any(alert["status"] not in OPEN for alert in alerts):
        raise DetectionError(f"open-alert registry of {dedup_key} disagrees with its alerts")
    return alerts


def refresh(state, execution_arn, alert, written_at):
    """Recompute an alert from its members, read consistently, and write it if
    anything changed (with its registry entry). Returns (alert, occurrences,
    changed). Notify calls this too, so it never sends stale aggregates."""
    occurrences = occurrences_of(state, alert["alert_id"])
    if any(item["dedup_key"] != alert["dedup_key"] for item in occurrences):
        raise DetectionError(f"alert {alert['alert_id']} has a member with another dedup_key")
    new = recompute(alert, occurrences, written_at)
    if new == alert:
        return alert, occurrences, False
    sets, removes = changes(alert, new)
    operations = [update(alert, sets | PROJECT, removes)]
    was_open, is_open = alert["status"] in OPEN, new["status"] in OPEN
    if was_open and not is_open:
        operations.append(("Delete", {"Key": registry(alert)}))
    elif is_open and not was_open:
        operations.append(("Put", {"Item": registry(alert)}))
    fenced_write(state, execution_arn, operations)
    return new, occurrences, True


def evidence(occurrences):
    """Distinct evidence of the active occurrences, in anchor order."""
    seen = {}
    for item in sorted(occurrences, key=order):
        if item["status"] == "active":
            for uid in item["evidence_event_uids"]:
                seen.setdefault(uid, None)
    return list(seen)


def pending_occurrences(state, rules, execution_arn, counts):
    """Flagged occurrences of deployed rules, earliest anchor first, at most
    ASSIGN_BATCH. Occurrences of a rule that is no longer deployed are parked
    under assign_pending = parked#<rule_id> so they cannot starve the queue; they
    rejoin it when the rule is deployed again."""
    # Each queue is read earliest first; merging them by SK (anchor, then
    # occurrence id) before the limit means a parked occurrence of a redeployed
    # rule waits behind only earlier work, never behind a sustained backlog.
    queues = ["1"] + [f"parked#{rule_id}" for rule_id in sorted(rules)]
    candidates = []
    for queue in queues:
        found = index_keys(state, "assign_pending", queue, limit=ASSIGN_BATCH)
        candidates += found
        counts["deferred"] = counts["deferred"] or len(found) == ASSIGN_BATCH
    candidates.sort(key=lambda key: (key["SK"], key["PK"]))
    counts["deferred"] = counts["deferred"] or len(candidates) > ASSIGN_BATCH
    keys = candidates[:ASSIGN_BATCH]
    pending = []
    for key in keys:
        item = read(state, key)
        if item is None or not item.get("assign_pending"):
            continue
        if item["rule_id"] not in rules:
            parked = f"parked#{item['rule_id']}"
            fenced_write(state, execution_arn, [update(item, {"assign_pending": parked})])
            counts["parked"] += 1
            LOG.warning("occurrence of undeployed rule %s parked", item["rule_id"])
            continue
        pending.append(item)
    return pending


def assign_alerts(event, *, rules, state, now):
    execution_arn = event["execution_arn"]
    check_claim(state, execution_arn)
    suppression = {rule_id: duration(rule["suppression"]) for rule_id, rule in rules.items()}
    counts = {
        "assigned": 0,
        "created_alerts": 0,
        "recomputed": 0,
        "cleared": 0,
        "parked": 0,
        "deferred": False,
    }
    pending = pending_occurrences(state, suppression, execution_arn, counts)
    unassigned = [
        item for item in pending if item["status"] == "active" and not item.get("alert_id")
    ]
    open_alerts = {
        dedup_key: open_alerts_for(state, dedup_key)
        for dedup_key in sorted({item["dedup_key"] for item in unassigned})
    }
    stored = {alert["alert_id"]: alert for group in open_alerts.values() for alert in group}

    written_at = iso(now())
    for occurrence, alert_id, _created, first_seen, last_seen in assign_batch(
        unassigned, open_alerts, suppression.__getitem__
    ):
        stamped = later(occurrence["updated_at"], written_at)
        operations = [
            update(
                occurrence,
                {"alert_id": alert_id, "updated_at": stamped} | PROJECT,
                condition="updated_at = :read AND attribute_not_exists(alert_id)",
            ),
            (
                "Put",
                {
                    "Item": member(alert_id, occurrence),
                    "ConditionExpression": "attribute_not_exists(PK)",
                },
            ),
        ]
        alert = stored.get(alert_id)
        if alert is None:
            alert = (
                new_alert(occurrence)
                | {"created_at": written_at, "updated_at": written_at}
                | PROJECT
            )
            operations.append(
                ("Put", {"Item": alert, "ConditionExpression": "attribute_not_exists(PK)"})
            )
            operations.append(("Put", {"Item": registry(alert)}))
            counts["created_alerts"] += 1
        else:
            # Always conditional on the alert as read, even when the bounds do not
            # move: an alert closed since it was read refuses the assignment.
            bounds = {
                "first_seen": first_seen,
                "last_seen": last_seen,
                "updated_at": later(alert["updated_at"], written_at),
            } | PROJECT
            operations.append(update(alert, bounds))
            alert = alert | bounds
        fenced_write(state, execution_arn, operations)
        stored[alert_id] = alert
        occurrence["alert_id"] = alert_id
        occurrence["updated_at"] = stamped
        counts["assigned"] += 1

    for alert_id in sorted({item["alert_id"] for item in pending if item.get("alert_id")}):
        alert = read(state, alert_key(alert_id))
        if alert is None:
            raise DetectionError(f"occurrence refers to missing alert {alert_id}")
        _, _, changed = refresh(state, execution_arn, alert, written_at)
        counts["recomputed"] += changed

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


def notify(event, *, state, sns, topic_arn, cloudwatch, namespace, now):
    """At-least-once: refresh the alert from its members, publish, then mark sent
    only if max_severity is unchanged."""
    execution_arn = event["execution_arn"]
    check_claim(state, execution_arn)
    counts = {"sent": 0, "cleared": 0, "changed": 0}
    still_pending = []
    for key in index_keys(state, "notify_pending", "1"):
        alert = read(state, key)
        if alert is None or not alert.get("notify_pending"):
            continue
        # Members can have changed since AssignAlerts last saw this alert (a
        # retraction still in the work queue): send only what they support now.
        alert, occurrences, _ = refresh(state, execution_arn, alert, iso(now()))
        if not alert.get("notify_pending"):  # withdrawn, closed, or no longer due
            counts["cleared"] += 1
            continue
        # Last check before the one step that cannot be fenced: this execution
        # still holds the claim and the alert is unchanged since it was refreshed.
        # A takeover between this check and SNS accepting the message can still
        # send once; the mark-sent transaction is fenced, so the new owner then
        # re-evaluates the alert (delivery is at least once, not exactly once).
        check_claim(state, execution_arn)
        latest = read(state, alert_key(alert["alert_id"]))
        if latest is None or latest.get("updated_at") != alert.get("updated_at"):
            counts["changed"] += 1
            still_pending.append(alert)
            continue
        body = message(alert) | {"evidence_event_uids": evidence(occurrences)[:MESSAGE_EVIDENCE]}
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
                "updated_at": later(alert["updated_at"], written_at),
            }
            | PROJECT,
            ["notify_pending", "notify_since"],
            # updated_at as read too: a change since (alert-ack, perhaps stamped
            # by a faster clock) must never be overwritten with an earlier time.
            condition=(
                "max_severity = :sent AND attribute_exists(notify_pending) AND updated_at = :read"
            ),
            values={":sent": alert["max_severity"]},
        )
        client = state.meta.client
        try:
            fenced_write(state, execution_arn, [mark])
            counts["sent"] += 1
        except client.exceptions.TransactionCanceledException:
            # Escalated or otherwise changed since it was read: still pending, so
            # the next cycle re-reads it and sends again (at least once).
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
    )
