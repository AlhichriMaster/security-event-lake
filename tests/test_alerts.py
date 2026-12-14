"""AssignAlerts, aggregates and Notify (#19, docs/plan.md 7.3 and 8.1)."""

import contextlib
import copy
import json
import re
from datetime import timedelta
from types import SimpleNamespace

import boto3
import pytest
from botocore.stub import Stubber
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from pipeline import alerts
from pipeline.detect import DetectionError, digest, iso
from pipeline.merge import parse_time

ARN = "arn:aws:states:us-east-1:111111111111:execution:sec-live-cycle:slot-20261214T0400Z"
OTHER = ARN.replace("0400Z", "0405Z")
BASE = parse_time("2026-12-14T00:00:00Z")
RULES = {"r1": {"id": "r1", "suppression": "1h"}, "r2": {"id": "r2", "suppression": "0s"}}
EVENT = {"slot": "2026-12-14T04:00:00Z", "execution_arn": ARN}
INDEXES = {
    "assign_pending": ("assign_pending", "SK"),
    "notify_pending": ("notify_pending", "notify_since"),
    "project_pending": ("project_pending", "updated_at"),
}
TIMESTAMPS = {"updated_at", "created_at", "notify_since", "notified_at"}


def at(minutes):
    return iso(BASE + timedelta(minutes=minutes))


DELETED = object()


class Crash(Exception):
    pass


class Cancelled(Exception):
    def __init__(self, codes):
        super().__init__(codes)
        self.response = {"CancellationReasons": [{"Code": code} for code in codes]}


def resolve(name, names):
    return names.get(name, name)


def holds(item, condition, names, values):
    for part in condition.split(" AND "):
        match = re.fullmatch(r"attribute_(not_)?exists\((#?\w+)\)", part.strip())
        if match:
            exists = item is not None and resolve(match[2], names) in item
            ok = not exists if match[1] else exists
        else:
            left, right = part.strip().split(" = ")
            ok = item is not None and item.get(resolve(left, names)) == values[right]
        if not ok:
            return False
    return True


def apply_update(item, expression, names, values):
    item = copy.deepcopy(item)
    set_part, _, remove_part = expression.partition("REMOVE ")
    for assignment in filter(None, set_part.removeprefix("SET ").strip().split(", ")):
        name, value = assignment.split(" = ")
        item[resolve(name, names)] = copy.deepcopy(values[value])
    for name in filter(None, remove_part.strip().split(", ")):
        item.pop(resolve(name, names), None)
    return item


class FakeTable:
    """State table with the alert GSIs; transactions are atomic and conditional."""

    name = "sec-live-state"

    def __init__(self, owner=ARN, page_size=2):
        self.items = {("STATE", "STATE"): {"PK": "STATE", "SK": "STATE", "active_execution": owner}}
        self.writes, self.transactions = [], []
        self.page_size = page_size
        self.hidden_indexes = set()  # simulates index lag
        self.before_write = lambda: None
        self.on_partition_read = lambda pk: None  # interleave during consistent reads
        self.crash_after = None
        self.meta = SimpleNamespace(
            client=SimpleNamespace(
                exceptions=SimpleNamespace(TransactionCanceledException=Cancelled),
                transact_write_items=self.transact_write_items,
            )
        )

    def put(self, item):
        self.items[(item["PK"], item["SK"])] = copy.deepcopy(item)

    def get_item(self, Key, ConsistentRead):  # noqa: N803
        assert ConsistentRead
        item = self.items.get((Key["PK"], Key["SK"]))
        return {"Item": copy.deepcopy(item)} if item is not None else {}

    def query(self, **kwargs):
        if "IndexName" not in kwargs:
            return self.query_table(**kwargs)
        index = kwargs["IndexName"]
        assert "ConsistentRead" not in kwargs  # GSIs cannot be read consistently
        assert kwargs["KeyConditionExpression"] == "#k = :v"
        hash_key, range_key = INDEXES[index]
        assert kwargs["ExpressionAttributeNames"] == {"#k": hash_key}
        value = kwargs["ExpressionAttributeValues"][":v"]
        rows = sorted(
            (
                (item[range_key], key)
                for key, item in self.items.items()
                if item.get(hash_key) == value and range_key in item
            ),
            key=lambda row: row,
        )
        if index in self.hidden_indexes:
            rows = []
        if "ExclusiveStartKey" in kwargs:
            start = kwargs["ExclusiveStartKey"]
            rows = [row for row in rows if row > (start[range_key], (start["PK"], start["SK"]))]
        page = rows[: self.page_size]
        result = {
            "Items": [
                {"PK": key[0], "SK": key[1], hash_key: value, range_key: sort} for sort, key in page
            ]
        }
        if len(rows) > self.page_size:
            sort, key = page[-1]
            result["LastEvaluatedKey"] = {"PK": key[0], "SK": key[1], range_key: sort}
        return result

    def query_table(self, **kwargs):
        assert kwargs["ConsistentRead"]
        self.on_partition_read(kwargs["ExpressionAttributeValues"][":pk"])
        assert kwargs["KeyConditionExpression"] == "PK = :pk AND begins_with(SK, :prefix)"
        values = kwargs["ExpressionAttributeValues"]
        keys = sorted(
            key
            for key in self.items
            if key[0] == values[":pk"] and key[1].startswith(values[":prefix"])
        )
        if "ExclusiveStartKey" in kwargs:
            after = (kwargs["ExclusiveStartKey"]["PK"], kwargs["ExclusiveStartKey"]["SK"])
            keys = [key for key in keys if key > after]
        page = keys[: self.page_size]
        result = {"Items": [copy.deepcopy(self.items[key]) for key in page]}
        if len(keys) > self.page_size:
            result["LastEvaluatedKey"] = {"PK": page[-1][0], "SK": page[-1][1]}
        return result

    def check(self, kind, body):
        assert body["TableName"] == self.name
        names = body.get("ExpressionAttributeNames", {})
        values = body.get("ExpressionAttributeValues", {})
        if kind == "Put":
            key = (body["Item"]["PK"], body["Item"]["SK"])
            old = self.items.get(key)
            condition = body.get("ConditionExpression")
            ok = condition is None or holds(old, condition, names, values)
            return key, ok, body["Item"]
        key = (body["Key"]["PK"], body["Key"]["SK"])
        old = self.items.get(key)
        if kind == "Delete":
            assert "ConditionExpression" not in body
            return key, True, DELETED
        ok = holds(old, body["ConditionExpression"], names, values)
        if kind == "ConditionCheck":
            return key, ok, None
        assert kind == "Update"
        return key, ok, apply_update(old, body["UpdateExpression"], names, values) if ok else None

    def transact_write_items(self, TransactItems):  # noqa: N803
        self.before_write()
        if self.crash_after is not None and len(self.transactions) >= self.crash_after:
            raise Crash
        checked = [self.check(*next(iter(entry.items()))) for entry in TransactItems]
        assert len({key for key, _, _ in checked}) == len(checked)
        if not all(ok for _, ok, _ in checked):
            raise Cancelled(["None" if ok else "ConditionalCheckFailed" for _, ok, _ in checked])
        self.transactions.append([next(iter(entry)) for entry in TransactItems])
        for key, _, item in checked:
            if item is DELETED:
                self.writes.append(key)
                self.items.pop(key, None)
            elif item is not None:
                self.writes.append(key)
                self.items[key] = copy.deepcopy(item)


class Clock:
    def __init__(self):
        self.now = parse_time("2026-12-14T04:00:00Z")

    def __call__(self):
        self.now += timedelta(seconds=1)
        return self.now


def occurrence(key, minutes, dedup="a", severity="high", evidence=None, status="active", rule="r1"):
    occurrence_id = digest(rule, 1, key)
    anchor = at(minutes)
    return {
        "PK": f"OCC#{rule}",
        "SK": f"{anchor}#{occurrence_id}",
        "rule_id": rule,
        "occurrence_id": occurrence_id,
        "occurrence_key": key,
        "status": status,
        "rule_version": 1,
        "dedup_key": digest(rule, [dedup]),
        "dedup_values": {"account_id": dedup},
        "severity": severity,
        "anchor_time": anchor,
        "evidence_event_uids": [key] if evidence is None else evidence,
        "updated_at": "2026-12-14T00:00:00.000000Z",
        "assign_pending": "1",
    }


def table_with(*items, **kwargs):
    state = FakeTable(**kwargs)
    for item in items:
        state.put(item)
    return state


def run(state, clock=None, rules=RULES):
    return alerts.assign_alerts(EVENT, rules=rules, state=state, now=clock or Clock())


def registry_entries(state):
    return {key for key in state.items if key[0].startswith("DEDUP#")}


def consistent(state):
    """The open-alert registry lists exactly the open or acknowledged alerts, and
    every assigned occurrence has exactly one membership record."""
    expected = {
        (f"DEDUP#{alert['dedup_key']}", f"OPEN#{alert['alert_id']}")
        for alert in alert_items(state).values()
        if alert["status"] in alerts.OPEN
    }
    assert registry_entries(state) == expected
    members = {
        (key[0].removeprefix("ALERT#"), item["occurrence_pk"], item["occurrence_sk"])
        for key, item in state.items.items()
        if key[1].startswith("MEMBER#")
    }
    assigned = {
        (item["alert_id"], item["PK"], item["SK"])
        for item in occurrence_items(state).values()
        if item.get("alert_id")
    }
    assert members == assigned


def alert_items(state):
    return {key[0]: item for key, item in state.items.items() if key[1] == "ALERT"}


def occurrence_items(state):
    return {
        item["occurrence_key"]: item
        for key, item in state.items.items()
        if key[0].startswith("OCC#")
    }


def stable(state):
    """State without timestamps, for comparing runs made at different times."""
    return {
        key: {name: value for name, value in item.items() if name not in TIMESTAMPS}
        for key, item in state.items.items()
    }


# ---------------------------------------------------------------- pure layer


def test_choose_prefers_the_nearest_last_seen_then_the_smallest_id():
    window = timedelta(hours=1)
    early = {"alert_id": "b", "status": "open", "first_seen": at(0), "last_seen": at(10)}
    late = {"alert_id": "c", "status": "open", "first_seen": at(50), "last_seen": at(60)}
    assert alerts.choose([early, late], BASE + timedelta(minutes=40), window) is late
    tie = {"alert_id": "a", "status": "acknowledged", "first_seen": at(50), "last_seen": at(60)}
    assert alerts.choose([late, tie], BASE + timedelta(minutes=60), window) is tie
    closed = {"alert_id": "0", "status": "closed", "first_seen": at(0), "last_seen": at(60)}
    assert alerts.choose([closed], BASE + timedelta(minutes=60), window) is None


@pytest.mark.parametrize("minutes,joins", [(-60, True), (-61, False), (120, True), (121, False)])
def test_the_suppression_window_is_two_sided_and_inclusive(minutes, joins):
    alert = {"alert_id": "a", "status": "open", "first_seen": at(0), "last_seen": at(60)}
    anchor = BASE + timedelta(minutes=minutes)
    assert (alerts.choose([alert], anchor, timedelta(hours=1)) is alert) is joins


def test_new_alert_ids_hash_the_dedup_key_and_first_occurrence():
    item = occurrence("evt-1", 0)
    assert alerts.new_alert(item)["alert_id"] == digest(item["dedup_key"], item["occurrence_id"])


batches = st.lists(
    st.tuples(
        st.sampled_from(["a", "b"]),
        st.integers(min_value=0, max_value=600),
        st.sampled_from(["low", "medium", "high", "critical"]),
    ),
    min_size=1,
    max_size=12,
)


def batch_occurrences(rows):
    return [
        occurrence(f"evt-{index}", minutes, dedup=dedup, severity=severity)
        for index, (dedup, minutes, severity) in enumerate(rows)
    ]


@given(batches, st.randoms(use_true_random=False))
def test_assignment_within_a_batch_does_not_depend_on_arrival_order(rows, rng):
    items = batch_occurrences(rows)
    shuffled = items[:]
    rng.shuffle(shuffled)
    suppression = {"r1": timedelta(hours=1)}.__getitem__

    def outcome(batch):
        plan = alerts.assign_batch(batch, {}, suppression)
        return {occ["occurrence_id"]: (alert_id, created) for occ, alert_id, created, _, _ in plan}

    assert outcome(items) == outcome(shuffled)


@given(batches)
def test_occurrences_of_one_alert_are_chained_by_the_suppression_window(rows):
    plan = alerts.assign_batch(batch_occurrences(rows), {}, {"r1": timedelta(hours=1)}.__getitem__)
    groups = {}
    for occ, alert_id, _, _, _ in plan:
        groups.setdefault(alert_id, []).append(occ)
    for members in groups.values():
        anchors = sorted(parse_time(item["anchor_time"]) for item in members)
        assert len({item["dedup_key"] for item in members}) == 1
        assert all(b - a <= timedelta(hours=1) for a, b in zip(anchors, anchors[1:], strict=False))


alert_states = st.fixed_dictionaries(
    {
        "status": st.sampled_from(
            ["open", "acknowledged", "closed", "false_positive", "withdrawn"]
        ),
        "notified_severity": st.sampled_from([None, "low", "medium", "high", "critical"]),
    }
)


@given(batches, alert_states, st.lists(st.booleans(), min_size=12, max_size=12))
def test_recompute_is_idempotent_and_notifies_only_on_escalation(rows, state, active_flags):
    items = [
        item | {"status": "active" if active else "retracted"}
        for item, active in zip(batch_occurrences(rows), active_flags, strict=False)
    ]
    alert = alerts.new_alert(items[0]) | {"status": state["status"], "updated_at": "t0"}
    if state["notified_severity"]:
        alert["notified_severity"] = state["notified_severity"]
    once = alerts.recompute(alert, items, "t1")
    assert alerts.recompute(once, items, "t2") == once  # nothing left to change
    active = [item for item in items if item["status"] == "active"]
    if not active:
        assert once["status"] in {"withdrawn", "closed", "false_positive"}
        assert "notify_pending" not in once
        return
    expected = max((item["severity"] for item in active), key=alerts.rank)
    assert once["max_severity"] == expected
    assert once["event_count"] == len(
        {uid for item in active for uid in item["evidence_event_uids"]}
    )
    is_open = once["status"] in alerts.OPEN
    due = is_open and alerts.rank(expected) > alerts.rank(state["notified_severity"])
    assert ("notify_pending" in once) is due


def test_withdrawn_reopens_but_closed_stays_closed_and_silent():
    item = occurrence("evt-1", 0)
    withdrawn = alerts.new_alert(item) | {"status": "withdrawn", "updated_at": "t0"}
    reopened = alerts.recompute(withdrawn, [item], "t1")
    assert reopened["status"] == "open" and reopened["notify_pending"] == "1"
    closed = withdrawn | {"status": "closed"}
    still = alerts.recompute(closed, [item], "t1")
    assert still["status"] == "closed"
    assert "notify_pending" not in still


# ---------------------------------------------------------------- AssignAlerts


def test_assign_creates_one_alert_per_chain_and_clears_the_flags():
    items = [
        occurrence("e1", 0),
        occurrence("e2", 50),
        occurrence("e3", 200),
        occurrence("x", 0, dedup="b"),
    ]
    state = table_with(*items)
    counts = run(state)
    assert counts == {
        "assigned": 4,
        "created_alerts": 3,
        "recomputed": 3,
        "cleared": 4,
        "parked": 0,
        "deferred": False,
    }
    occs = occurrence_items(state)
    assert occs["e1"]["alert_id"] == occs["e2"]["alert_id"] != occs["e3"]["alert_id"]
    assert all("assign_pending" not in item for item in occs.values())
    first = alert_items(state)[f"ALERT#{occs['e1']['alert_id']}"]
    assert first["alert_id"] == digest(items[0]["dedup_key"], items[0]["occurrence_id"])
    assert (first["first_seen"], first["last_seen"]) == (at(0), at(50))
    assert first["event_count"] == 2 and first["max_severity"] == "high"
    assert first["status"] == "open"
    consistent(state)
    assert first["notify_pending"] == "1"
    assert first["dedup_values"] == {"account_id": "a"} and first["rule_id"] == "r1"


def test_a_rerun_writes_nothing():
    state = table_with(occurrence("e1", 0), occurrence("e2", 30))
    run(state)
    before, writes = copy.deepcopy(state.items), len(state.writes)
    assert run(state)["assigned"] == 0
    assert len(state.writes) == writes and state.items == before


def test_a_later_cycle_joins_the_open_alert_and_widens_it():
    state, clock = table_with(occurrence("e1", 0)), Clock()
    run(state, clock)
    state.put(occurrence("e2", 50))
    run(state, clock)
    (alert,) = alert_items(state).values()
    assert (alert["first_seen"], alert["last_seen"], alert["event_count"]) == (at(0), at(50), 2)


def test_assignment_across_cycles_is_sticky():
    """Q11: B bridging A and C arrives last, so A and C keep separate alerts."""
    state, clock = table_with(occurrence("a", 0), occurrence("c", 120)), Clock()
    run(state, clock)
    state.put(occurrence("b", 60))
    run(state, clock)
    occs = occurrence_items(state)
    assert occs["a"]["alert_id"] != occs["c"]["alert_id"]
    assert occs["b"]["alert_id"] in {occs["a"]["alert_id"], occs["c"]["alert_id"]}


def test_a_closed_alert_never_takes_a_new_occurrence():
    state, clock = table_with(occurrence("e1", 0)), Clock()
    run(state, clock)
    (key,) = alert_items(state)
    alert = state.items[(key, "ALERT")]
    alert["status"] = "closed"
    del state.items[(f"DEDUP#{alert['dedup_key']}", f"OPEN#{alert['alert_id']}")]
    state.put(occurrence("e2", 10))
    run(state, clock)
    consistent(state)
    occs = occurrence_items(state)
    assert occs["e1"]["alert_id"] != occs["e2"]["alert_id"]
    assert len(alert_items(state)) == 2


def test_retracting_every_occurrence_withdraws_the_alert():
    state, clock = table_with(occurrence("e1", 0), occurrence("e2", 10)), Clock()
    run(state, clock)
    for item in occurrence_items(state).values():
        item.update(status="retracted", assign_pending="1")
    run(state, clock)
    (alert,) = alert_items(state).values()
    assert alert["status"] == "withdrawn" and alert["event_count"] == 0
    assert "notify_pending" not in alert
    consistent(state)  # the registry entry went with the withdrawal


def test_escalation_sets_notify_pending_and_a_sent_severity_is_not_resent():
    state, clock = table_with(occurrence("e1", 0)), Clock()
    run(state, clock)
    (key,) = alert_items(state)
    alert = state.items[(key, "ALERT")]
    alert["notified_severity"] = "high"
    for name in ("notify_pending", "notify_since"):
        alert.pop(name)
    occ = occurrence_items(state)["e1"]
    occ.update(assign_pending="1", evidence_event_uids=["e1", "e9"])  # same severity
    run(state, clock)
    assert "notify_pending" not in state.items[(key, "ALERT")]
    occ = occurrence_items(state)["e1"]
    occ.update(assign_pending="1", severity="critical")
    run(state, clock)
    escalated = state.items[(key, "ALERT")]
    assert escalated["max_severity"] == "critical" and escalated["notify_pending"] == "1"


def test_an_undeployed_rule_is_parked_and_rejoins_when_deployed_again():
    state, clock = table_with(occurrence("e1", 0, rule="gone")), Clock()
    assert run(state, clock)["parked"] == 1
    assert occurrence_items(state)["e1"]["assign_pending"] == "parked#gone"
    assert alert_items(state) == {}
    assert run(state, clock)["parked"] == 0  # parked items are no longer read
    redeployed = RULES | {"gone": {"id": "gone", "suppression": "1h"}}
    assert run(state, clock, rules=redeployed)["assigned"] == 1
    assert "assign_pending" not in occurrence_items(state)["e1"]


def test_a_redeployed_rules_parked_work_is_not_starved_by_a_full_queue(monkeypatch):
    """Codex ALERT-202: queues are merged by anchor before the batch limit."""
    monkeypatch.setattr(alerts, "ASSIGN_BATCH", 2)
    state, clock = table_with(occurrence("old", 0, rule="gone")), Clock()
    run(state, clock)  # parked while "gone" is not deployed
    redeployed = RULES | {"gone": {"id": "gone", "suppression": "1h"}}
    for minutes in (100, 110, 120):  # a full ordinary queue of later work
        state.put(occurrence(f"new{minutes}", minutes))
    counts = run(state, clock, rules=redeployed)
    assert counts["deferred"] is True and counts["assigned"] == 2
    assert occurrence_items(state)["old"].get("alert_id")  # earliest first, parked or not


def test_parked_occurrences_cannot_starve_the_queue(monkeypatch):
    monkeypatch.setattr(alerts, "ASSIGN_BATCH", 2)
    gone = [occurrence(f"g{index}", index, rule="gone") for index in range(2)]
    state, clock = table_with(*gone, occurrence("e1", 100)), Clock()
    first = run(state, clock)
    assert first["parked"] == 2 and first["assigned"] == 0 and first["deferred"] is True
    assert run(state, clock)["assigned"] == 1  # the valid occurrence is reached next


def test_a_retracted_unassigned_occurrence_is_only_cleared():
    state = table_with(occurrence("e1", 0, status="retracted"))
    run(state)
    assert alert_items(state) == {}
    assert "assign_pending" not in occurrence_items(state)["e1"]


def test_work_queue_lag_only_delays_assignment():
    state, clock = table_with(occurrence("e1", 0)), Clock()
    state.hidden_indexes.add("assign_pending")
    assert run(state, clock)["assigned"] == 0
    state.hidden_indexes.clear()
    assert run(state, clock)["assigned"] == 1


def test_recovery_reads_membership_and_candidates_consistently():
    """Codex ALERT-001/002: crash after the first assignment, then after a partial
    flag clear; the retry must neither split the alert nor drop a member."""
    items = [occurrence("e1", 0), occurrence("e2", 10, severity="critical")]
    expected = table_with(*items)
    run(expected)
    for crash_after in (1, 4):  # after e1's assignment; after clearing e1's flag
        state = table_with(*items)
        state.crash_after = crash_after
        with contextlib.suppress(Crash):
            run(state)
        state.crash_after = None
        run(state)
        assert stable(state) == stable(expected)
        (alert,) = alert_items(state).values()
        assert alert["event_count"] == 2 and alert["max_severity"] == "critical"
        consistent(state)


def test_an_alert_closed_after_discovery_refuses_an_assignment_inside_its_bounds():
    """Codex ALERT-003: the assignment is conditional on the alert even when its
    bounds do not move; the next cycle opens a new alert instead."""
    state, clock = table_with(occurrence("e1", 0), occurrence("e3", 30)), Clock()
    run(state, clock)
    (key,) = alert_items(state)
    state.put(occurrence("e2", 10))  # inside [0, 30]

    def close():
        alert = state.items[(key, "ALERT")]
        if alert["status"] == "open":
            alert.update(status="closed", updated_at="closed-by-cli")
            del state.items[(f"DEDUP#{alert['dedup_key']}", f"OPEN#{alert['alert_id']}")]

    state.before_write = close
    with pytest.raises(Cancelled):
        run(state, clock)
    assert "alert_id" not in occurrence_items(state)["e2"]
    state.before_write = lambda: None
    run(state, clock)
    occs = occurrence_items(state)
    assert occs["e2"]["alert_id"] != occs["e1"]["alert_id"]
    consistent(state)


def test_every_write_is_fenced_and_assignment_is_one_transaction():
    state = table_with(occurrence("e1", 0), occurrence("e2", 10))
    run(state)
    assert state.transactions == [
        ["ConditionCheck", "Update", "Put", "Put", "Put"],  # e1, member, new alert, registry
        ["ConditionCheck", "Update", "Put", "Update"],  # e2, member, alert bounds
        ["ConditionCheck", "Update"],  # aggregates
        ["ConditionCheck", "Update"],  # clear e1
        ["ConditionCheck", "Update"],  # clear e2
    ]


def test_every_change_to_updated_at_queues_the_item_for_projection():
    """#20: an alert or occurrence whose updated_at changes carries project_pending
    in the same write; flag bookkeeping (clears, parking) leaves both alone."""
    seen = []
    state = table_with(occurrence("e1", 0), occurrence("e2", 10), occurrence("x", 0, rule="gone"))
    original = state.transact_write_items

    def record(TransactItems):  # noqa: N803
        seen.extend(TransactItems)
        before = {key: item.get("updated_at") for key, item in state.items.items()}
        result = original(TransactItems=TransactItems)
        for key, item in state.items.items():
            old, new = before.get(key), item.get("updated_at")
            if new != old:
                assert old is None or new > old, (key, old, new)  # only ever forward
        return result

    state.transact_write_items = state.meta.client.transact_write_items = record
    clock = Clock()
    run(state, clock)  # create, join (bounds), refresh, clears, parking
    occ = occurrence_items(state)["e2"]
    occ.update(assign_pending="1", severity="critical")
    run(state, clock)  # escalation refresh
    run_notify(state, clock)  # mark sent
    occurrence_items(state)["e1"].update(status="retracted", assign_pending="1")
    occurrence_items(state)["e2"].update(status="retracted", assign_pending="1")
    run(state, clock)  # withdrawal
    stamped = bookkeeping = 0
    for entry in seen:
        ((kind, body),) = entry.items()
        if kind == "Update":
            values = body.get("ExpressionAttributeValues", {})
            written = {
                body["ExpressionAttributeNames"].get(name, name)
                for name in re.findall(r"(#\w+) = ", body["UpdateExpression"])
            }
            if "updated_at" in written:
                stamped += 1
                assert "project_pending" in written, body
                assert "1" in values.values()
            else:
                bookkeeping += 1
                assert "project_pending" not in written, body
        elif kind == "Put" and body["Item"]["SK"] == "ALERT":
            stamped += 1
            assert body["Item"]["project_pending"] == "1"
    assert stamped >= 6 and bookkeeping >= 4
    assert "project_pending" not in occurrence_items(state)["x"]  # parked, unchanged


def test_updated_at_moves_forward_even_against_a_lagging_clock():
    from pipeline.detect import later

    assert later(None, "2026-12-14T04:00:00.000000Z") == "2026-12-14T04:00:00.000000Z"
    assert later("2026-12-14T03:00:00.000000Z", "2026-12-14T04:00:00.000000Z") == (
        "2026-12-14T04:00:00.000000Z"
    )
    for previous in ["2026-12-14T04:00:00.000000Z", "2026-12-14T09:00:00.999999Z"]:
        stamp = later(previous, "2026-12-14T04:00:00.000000Z")
        assert stamp > previous and len(stamp) == len(previous)
    ahead = occurrence("e1", 0) | {"updated_at": "2026-12-15T00:00:00.000000Z"}
    state = table_with(ahead)
    run(state)
    assert occurrence_items(state)["e1"]["updated_at"] == "2026-12-15T00:00:00.000001Z"


def test_a_superseded_execution_writes_nothing():
    state = table_with(occurrence("e1", 0), owner=OTHER)
    with pytest.raises(DetectionError, match="superseded"):
        run(state)
    assert state.writes == []


def test_a_claim_lost_mid_step_stops_further_writes():
    state = table_with(occurrence("e1", 0), occurrence("e2", 10))
    calls = iter(range(100))

    def takeover():
        if next(calls) == 1:
            state.items[("STATE", "STATE")]["active_execution"] = OTHER

    state.before_write = takeover
    with pytest.raises(DetectionError, match="superseded"):
        run(state)
    assert len(state.transactions) == 1


def test_a_concurrent_alert_change_fails_the_step():
    state, clock = table_with(occurrence("e1", 0)), Clock()
    run(state, clock)
    state.put(occurrence("e2", 50))
    (key,) = alert_items(state)

    def elsewhere():  # e.g. alert-close between the read and the write
        state.items[(key, "ALERT")]["updated_at"] = "2026-12-14T09:00:00.000000Z"

    state.before_write = elsewhere
    with pytest.raises(Cancelled):
        run(state, clock)


@settings(max_examples=40, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(batches, st.integers(min_value=0, max_value=40))
def test_a_crash_after_any_write_converges_to_the_uninterrupted_result(rows, crash_after):
    items = batch_occurrences(rows)
    expected = table_with(*items)
    run(expected)
    state = table_with(*items)
    state.crash_after = crash_after
    with contextlib.suppress(Crash):
        run(state)
    state.crash_after = None
    run(state)
    assert stable(state) == stable(expected)
    consistent(state)


def test_deferred_when_the_batch_is_full(monkeypatch):
    monkeypatch.setattr(alerts, "ASSIGN_BATCH", 2)
    state = table_with(occurrence("e1", 0), occurrence("e2", 10), occurrence("e3", 20))
    counts = run(state)
    assert counts["deferred"] is True and counts["assigned"] == 2
    assert occurrence_items(state)["e3"]["assign_pending"] == "1"  # earliest first
    assert run(state)["assigned"] == 1


# ---------------------------------------------------------------- Notify


class FakeSNS:
    def __init__(self):
        self.published = []

    def publish(self, **kwargs):
        self.published.append(kwargs)


class FakeCloudWatch:
    def __init__(self):
        self.data = []

    def put_metric_data(self, **kwargs):
        self.data.append(kwargs)


def run_notify(state, clock=None):
    sns, cloudwatch = FakeSNS(), FakeCloudWatch()
    counts = alerts.notify(
        EVENT,
        state=state,
        sns=sns,
        topic_arn="topic",
        cloudwatch=cloudwatch,
        namespace="SecurityEventLake/sec-live",
        now=clock or Clock(),
    )
    (metric,) = cloudwatch.data
    assert metric["Namespace"] == "SecurityEventLake/sec-live"
    return counts, sns.published, metric["MetricData"][0]


def assigned(*items):
    state, clock = table_with(*items), Clock()
    run(state, clock)
    return state, clock


def test_notify_publishes_once_and_marks_sent():
    state, clock = assigned(occurrence("e1", 0, evidence=[f"u{i}" for i in range(12)]))
    counts, published, metric = run_notify(state, clock)
    assert counts == {"sent": 1, "cleared": 0, "changed": 0}
    (message,) = published
    (alert,) = alert_items(state).values()
    assert message["TopicArn"] == "topic"
    assert message["Subject"] == "[HIGH] r1 alert"
    assert message["MessageAttributes"] == {
        "alert_id": {"DataType": "String", "StringValue": alert["alert_id"]}
    }
    body = json.loads(message["Message"])
    assert body["alert_id"] == alert["alert_id"] and body["severity"] == "high"
    assert body["evidence_event_uids"] == [f"u{i}" for i in range(10)]
    assert alert["notified_severity"] == "high" and "notified_at" in alert
    assert "notify_pending" not in alert and "notify_since" not in alert
    assert metric == {"MetricName": "NotifyPendingOldestSeconds", "Value": 0, "Unit": "Seconds"}
    assert run_notify(state, clock)[1] == []  # nothing left to send


def test_an_escalation_after_the_read_stays_pending_and_is_resent():
    state, clock = assigned(occurrence("e1", 0))
    (key,) = alert_items(state)

    fired = []

    def escalate():  # as Reconcile and AssignAlerts would, once, before the mark
        if not fired:
            fired.append(True)
            occurrence_items(state)["e1"]["severity"] = "critical"
            state.items[(key, "ALERT")]["max_severity"] = "critical"

    state.before_write = escalate
    counts, published, metric = run_notify(state, clock)
    assert counts["changed"] == 1 and len(published) == 1
    assert state.items[(key, "ALERT")]["notify_pending"] == "1"
    assert metric["Value"] > 0
    state.before_write = lambda: None
    counts, published, _ = run_notify(state, clock)
    assert counts["sent"] == 1 and json.loads(published[0]["Message"])["severity"] == "critical"


@pytest.mark.parametrize("status", ["closed", "false_positive"])
def test_a_pending_alert_no_longer_open_is_cleared_without_sending(status):
    state, clock = assigned(occurrence("e1", 0))
    (key,) = alert_items(state)
    state.items[(key, "ALERT")]["status"] = status
    counts, published, _ = run_notify(state, clock)
    assert counts == {"sent": 0, "cleared": 1, "changed": 0} and published == []
    assert "notify_pending" not in state.items[(key, "ALERT")]


@pytest.mark.parametrize("queue_lag", [True, False])
def test_notify_refreshes_from_members_and_never_sends_a_withdrawn_alert(queue_lag):
    """Codex ALERT-101: Reconcile retracted the last occurrence, but AssignAlerts
    has not seen it (index lag or a full batch). Notify still must not send."""
    state, clock = assigned(occurrence("e1", 0))
    occ = occurrence_items(state)["e1"]
    occ.update(status="retracted", assign_pending="1")
    if queue_lag:
        state.hidden_indexes.add("assign_pending")
        run(state, clock)  # sees nothing
        state.hidden_indexes.clear()
    counts, published, _ = run_notify(state, clock)
    assert published == [] and counts == {"sent": 0, "cleared": 1, "changed": 0}
    (alert,) = alert_items(state).values()
    assert alert["status"] == "withdrawn" and "notify_pending" not in alert
    consistent(state)


def test_notify_sends_the_aggregates_the_members_support_now():
    state, clock = assigned(occurrence("e1", 0, severity="medium"))
    occ = occurrence_items(state)["e1"]
    occ.update(severity="critical", evidence_event_uids=["e1", "e2"], assign_pending="1")
    _, published, _ = run_notify(state, clock)
    body = json.loads(published[0]["Message"])
    assert (body["severity"], body["event_count"]) == ("critical", 2)
    assert published[0]["Subject"] == "[CRITICAL] r1 alert"


def test_a_member_with_another_dedup_key_fails_the_step():
    state, clock = assigned(occurrence("e1", 0))
    occurrence_items(state)["e1"].update(dedup_key="other", assign_pending="1")
    with pytest.raises(DetectionError, match="another dedup_key"):
        run(state, clock)


def test_a_takeover_during_notifys_member_reads_sends_nothing():
    """Codex ALERT-201: the refresh writes nothing (aggregates unchanged), so the
    claim is checked again immediately before publishing."""
    state, clock = assigned(occurrence("e1", 0))

    def takeover(pk):
        if pk.startswith("ALERT#"):
            state.items[("STATE", "STATE")]["active_execution"] = OTHER

    state.on_partition_read = takeover
    sns = FakeSNS()
    with pytest.raises(DetectionError, match="superseded"):
        alerts.notify(
            EVENT,
            state=state,
            sns=sns,
            topic_arn="topic",
            cloudwatch=FakeCloudWatch(),
            namespace="n",
            now=clock,
        )
    assert sns.published == []


def test_an_alert_changed_during_notifys_member_reads_waits_for_the_next_cycle():
    state, clock = assigned(occurrence("e1", 0))
    (key,) = alert_items(state)

    def elsewhere(pk):  # e.g. alert-ack while Notify reads the members
        if pk.startswith("ALERT#"):
            state.items[(key, "ALERT")]["updated_at"] = "2026-12-14T09:00:00.000000Z"

    state.on_partition_read = elsewhere
    counts, published, metric = run_notify(state, clock)
    assert published == [] and counts["changed"] == 1 and metric["Value"] > 0
    state.on_partition_read = lambda pk: None
    assert run_notify(state, clock)[0]["sent"] == 1


def test_an_ack_during_publishing_is_never_overwritten_with_an_earlier_time():
    """Codex PROJ-002: mark-sent is conditional on the updated_at it read, so an
    ack stamped meanwhile by a faster clock keeps its later updated_at."""
    state, clock = assigned(occurrence("e1", 0))
    (key,) = alert_items(state)
    ahead = "2026-12-14T09:00:00.000000Z"

    class AckDuringPublish(FakeSNS):
        def publish(self, **kwargs):
            super().publish(**kwargs)
            state.items[(key, "ALERT")].update(status="acknowledged", updated_at=ahead)

    sns, cloudwatch = AckDuringPublish(), FakeCloudWatch()
    counts = alerts.notify(
        EVENT,
        state=state,
        sns=sns,
        topic_arn="topic",
        cloudwatch=cloudwatch,
        namespace="SecurityEventLake/sec-live",
        now=clock,
    )
    assert counts == {"sent": 0, "cleared": 0, "changed": 1}
    alert = alert_items(state)[key]
    assert alert["updated_at"] == ahead and alert["notify_pending"] == "1"
    assert "notified_severity" not in alert


def test_notify_when_superseded_sends_nothing():
    state, clock = assigned(occurrence("e1", 0))
    state.items[("STATE", "STATE")]["active_execution"] = OTHER
    sns = FakeSNS()
    with pytest.raises(DetectionError, match="superseded"):
        alerts.notify(
            EVENT,
            state=state,
            sns=sns,
            topic_arn="topic",
            cloudwatch=FakeCloudWatch(),
            namespace="n",
            now=clock,
        )
    assert sns.published == []


def test_a_crash_after_publishing_resends_the_same_alert_id():
    state, clock = assigned(occurrence("e1", 0))
    state.crash_after = len(state.transactions)
    with pytest.raises(Crash):
        run_notify(state, clock)
    state.crash_after = None
    _, published, _ = run_notify(state, clock)
    (alert,) = alert_items(state).values()
    assert published[0]["MessageAttributes"]["alert_id"]["StringValue"] == alert["alert_id"]


# ---------------------------------------------------------------- SDK boundary


def test_writes_are_serialized_once_at_the_sdk_boundary():
    """A real Table resource: native values in, typed AttributeValues on the wire."""
    table = boto3.resource(
        "dynamodb",
        region_name="us-east-1",
        aws_access_key_id="x",
        aws_secret_access_key="x",  # noqa: S106 -- offline Stubber credentials
    ).Table("sec-live-state")
    client = table.meta.client
    requests = []

    def capture(model, params, **kwargs):
        if model.name in {"TransactWriteItems", "Query"}:
            requests.append((model.name, json.loads(params["body"])))

    item = occurrence("e1", 0)
    typed = {
        "PK": {"S": item["PK"]},
        "SK": {"S": item["SK"]},
        "rule_id": {"S": "r1"},
        "occurrence_id": {"S": item["occurrence_id"]},
        "occurrence_key": {"S": "e1"},
        "status": {"S": "active"},
        "rule_version": {"N": "1"},
        "dedup_key": {"S": item["dedup_key"]},
        "dedup_values": {"M": {"account_id": {"S": "a"}}},
        "severity": {"S": "high"},
        "anchor_time": {"S": item["anchor_time"]},
        "evidence_event_uids": {"L": [{"S": "e1"}]},
        "updated_at": {"S": item["updated_at"]},
        "assign_pending": {"S": "1"},
    }
    keys = {"PK": typed["PK"], "SK": typed["SK"]}
    # boto3 deserializes each stubbed response in place: every response gets its own copy.
    with Stubber(client) as stubber:
        client.meta.events.register_first("before-call.*.*", capture)
        stubber.add_response("get_item", {"Item": {"active_execution": {"S": ARN}}})
        stubber.add_response("query", {"Items": [copy.deepcopy(keys)]})  # assign_pending
        stubber.add_response("query", {"Items": []})  # parked#r1
        stubber.add_response("query", {"Items": []})  # parked#r2
        stubber.add_response("get_item", {"Item": copy.deepcopy(typed)})
        stubber.add_response("query", {"Items": []})  # DEDUP# registry
        stubber.add_response("transact_write_items", {})  # assign + member + alert + registry
        alert_id = digest(item["dedup_key"], item["occurrence_id"])
        stored_alert = {
            "PK": {"S": f"ALERT#{alert_id}"},
            "SK": {"S": "ALERT"},
            "alert_id": {"S": alert_id},
            "rule_id": {"S": "r1"},
            "dedup_key": {"S": item["dedup_key"]},
            "dedup_values": {"M": {"account_id": {"S": "a"}}},
            "status": {"S": "open"},
            "first_seen": {"S": item["anchor_time"]},
            "last_seen": {"S": item["anchor_time"]},
            "created_at": {"S": "2026-12-14T03:00:00.000000Z"},
            "updated_at": {"S": "2026-12-14T03:00:00.000000Z"},
        }
        stubber.add_response("get_item", {"Item": copy.deepcopy(stored_alert)})
        member = {
            "PK": {"S": f"ALERT#{alert_id}"},
            "SK": {"S": f"MEMBER#{item['PK']}#{item['SK']}"},
            "occurrence_pk": {"S": item["PK"]},
            "occurrence_sk": {"S": item["SK"]},
        }
        stubber.add_response("query", {"Items": [member]})  # ALERT# members
        assigned_item = copy.deepcopy(typed) | {
            "alert_id": {"S": alert_id},
            "updated_at": {"S": "t2"},
        }
        stubber.add_response("get_item", {"Item": assigned_item})
        stubber.add_response("transact_write_items", {})  # aggregates
        stubber.add_response("transact_write_items", {})  # clear flag
        counts = alerts.assign_alerts(EVENT, rules=RULES, state=table, now=Clock())
        stubber.assert_no_pending_responses()
    assert counts["assigned"] == 1 and counts["recomputed"] == 1
    queries = [body for name, body in requests if name == "Query"]
    assert queries[0]["IndexName"] == "assign_pending"
    assert queries[0]["ExpressionAttributeValues"] == {":v": {"S": "1"}}
    assert "ConsistentRead" not in queries[0]
    registry_query = queries[3]
    assert "IndexName" not in registry_query and registry_query["ConsistentRead"] is True
    assert registry_query["ExpressionAttributeValues"][":pk"] == {"S": f"DEDUP#{item['dedup_key']}"}
    transactions = [
        body["TransactItems"] for name, body in requests if name == "TransactWriteItems"
    ]
    fence = transactions[0][0]["ConditionCheck"]
    assert fence["Key"] == {"PK": {"S": "STATE"}, "SK": {"S": "STATE"}}
    assert [next(iter(entry)) for entry in transactions[0]] == [
        "ConditionCheck",
        "Update",
        "Put",
        "Put",
        "Put",
    ]
    assert transactions[0][2]["Put"]["Item"]["occurrence_sk"] == {"S": item["SK"]}
    assert transactions[0][4]["Put"]["Item"] == {
        "PK": {"S": f"DEDUP#{item['dedup_key']}"},
        "SK": {"S": f"OPEN#{alert_id}"},
    }
    put = transactions[0][3]["Put"]["Item"]
    assert put["dedup_values"] == {"M": {"account_id": {"S": "a"}}}
    assert put["status"] == {"S": "open"}
    aggregate = transactions[1][1]["Update"]
    values = aggregate["ExpressionAttributeValues"]
    names = aggregate["ExpressionAttributeNames"]
    by_name = {names[f"#s{index}"]: values[f":s{index}"] for index in range(len(values) - 1)}
    assert by_name["event_count"] == {"N": "1"}
    assert by_name["max_severity"] == {"S": "high"}
    clear = transactions[2][1]["Update"]
    assert clear["UpdateExpression"] == "REMOVE #r0"
    assert clear["ExpressionAttributeNames"] == {"#r0": "assign_pending"}


# ---------------------------------------------------------------- handler


def test_handler_rejects_unknown_steps():
    for event in [None, {}, {"step": "detect"}]:
        with pytest.raises(ValueError, match="assign_alerts or notify"):
            alerts.lambda_handler(event, None)
