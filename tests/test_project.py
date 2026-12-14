"""Project: changed occurrences and alerts into Iceberg (#20, docs/plan.md 7.3)."""

import copy
import json
import re
from types import SimpleNamespace

import pytest
from test_alerts import (
    ARN,
    EVENT,
    OTHER,
    Clock,
    FakeSNS,
    FakeTable,
    alert_items,
    occurrence,
    occurrence_items,
    run,
    run_notify,
)

from pipeline import project
from pipeline.detect import DetectionError
from pipeline.merge import MergeFailure, QueryResult

CONFIG = project.Config(
    workgroup="sec-live-writer",
    curated_db="sec_live_curated",
    run_log_table="sec_live_ops.run_log",
    ops_topic_arn="ops",
    bucket="platform",
    kms_key_arn="arn:aws:kms:us-east-1:111111111111:key/example",
)
MERGE = re.compile(
    r'MERGE INTO "sec_live_curated"\."(\w+)" t USING .* WHERE batch = \'([0-9a-f]{32})\'\) s'
)


class ConditionFailed(Exception):
    pass


class Table(FakeTable):
    """The alerts FakeTable plus the single-item marker update Project makes."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.meta.client.exceptions.ConditionalCheckFailedException = ConditionFailed

    def update_item(self, Key, UpdateExpression, ConditionExpression, ExpressionAttributeValues):  # noqa: N803
        assert ConditionExpression == "active_execution = :owner"
        assert UpdateExpression == "SET projected_through = :at"
        item = self.items[(Key["PK"], Key["SK"])]
        if item.get("active_execution") != ExpressionAttributeValues[":owner"]:
            raise ConditionFailed
        item["projected_through"] = ExpressionAttributeValues[":at"]


class FakeS3:
    def __init__(self):
        self.objects = {}

    def put_object(self, **kwargs):
        assert kwargs["ServerSideEncryption"] == "aws:kms"
        assert kwargs["SSEKMSKeyId"] == CONFIG.kms_key_arn
        self.objects[(kwargs["Bucket"], kwargs["Key"])] = kwargs["Body"].decode()


class FakeAthena:
    """Iceberg tables as dicts by id, with the MERGE's semantics: insert a new id,
    replace a row only when the source updated_at is later (fixed-width ISO
    timestamps order as strings, as timestamp(6) values do)."""

    def __init__(self, s3, fail=None):
        self.s3, self.fail = s3, fail
        self.tables = {kind: {} for kind in project.TABLES}
        self.statements, self.run_log = [], []
        self.bytes_scanned = 0
        self.before_merge = lambda: None

    def execute(self, statement, *, table, check, audit=False):
        self.statements.append(statement)
        if statement.startswith('INSERT INTO "sec_live_ops"."run_log"'):
            self.run_log.append(statement)
            return QueryResult([], 1)
        kind, batch = MERGE.match(statement).groups()
        assert table == kind and check == "merge"
        if self.fail == kind:
            raise MergeFailure("merge:athena_failed", kind)
        self.before_merge()
        body = self.s3.objects[("platform", f"projection/{kind}/batch={batch}/rows.json")]
        target, key, updated = self.tables[kind], project.TABLES[kind]["id"], 0
        for line in body.splitlines():
            source = json.loads(line)
            old = target.get(source[key])
            if old is None or source["updated_at"] > old["updated_at"]:
                target[source[key]] = source
                updated += 1
        return QueryResult([], updated)


def world(*items):
    state = Table()
    for item in items:
        state.put(item)
    s3 = FakeS3()
    return state, s3, FakeAthena(s3), FakeSNS()


def run_project(state, s3, athena, sns, clock=None, event=EVENT):
    return project.project(
        event,
        config=CONFIG,
        state=state,
        athena=athena,
        s3=s3,
        sns=sns,
        now=clock or Clock(),
        run_id="request-1",
    )


def flagged(key, minutes, **kwargs):
    item = occurrence(key, minutes, **kwargs)
    return item | {"created_at": item["updated_at"], "project_pending": "1"}


def alerted(*items):
    """Occurrences through Reconcile's flags, AssignAlerts and Notify, as in a cycle."""
    state, s3, athena, sns = world(*items)
    clock = Clock()
    run(state, clock)
    run_notify(state, clock)
    return state, s3, athena, sns, clock


def expected(state, kind):
    items = (
        occurrence_items(state).values() if kind == "detections" else alert_items(state).values()
    )
    return {item[project.TABLES[kind]["id"]]: project.row(kind, item) for item in items}


def queued(state):
    return {key for key, item in state.items.items() if item.get("project_pending")}


# ---------------------------------------------------------------- the step


def test_projects_every_changed_item_and_clears_its_flag():
    state, s3, athena, sns, clock = alerted(flagged("e1", 0), flagged("e2", 10, dedup="b"))
    counts = run_project(state, s3, athena, sns, clock)
    assert counts == {
        "detections": 2,
        "alerts": 2,
        "rows_updated": 4,
        "cleared": 4,
        "requeued": 0,
        "deferred": False,
    }
    for kind in project.TABLES:
        assert athena.tables[kind] == expected(state, kind)
    (alert,) = [row for row in athena.tables["alerts"].values() if row["rule_id"] == "r1"][:1]
    assert alert["notified_severity"] == "high" and alert["notified_at"]  # Notify's send
    assert queued(state) == set()
    assert state.items[("STATE", "STATE")]["projected_through"]
    (log,) = athena.run_log
    assert "'project'" in log and "'succeeded'" in log
    assert sns.published == []


def test_a_rerun_after_a_crash_before_the_clears_changes_nothing():
    state, s3, athena, sns, clock = alerted(flagged("e1", 0), flagged("e2", 10))
    state.crash_after = len(state.transactions)  # every clear fails
    with pytest.raises(MergeFailure):
        run_project(state, s3, athena, sns, clock)
    state.crash_after = None
    tables = copy.deepcopy(athena.tables)
    assert queued(state)  # nothing was cleared
    counts = run_project(state, s3, athena, sns, clock)
    assert counts["rows_updated"] == 0 and athena.tables == tables
    assert queued(state) == set()
    statements = len(athena.statements)
    counts = run_project(state, s3, athena, sns, clock)  # and an empty queue: no queries
    assert counts["detections"] == counts["alerts"] == 0
    assert len(athena.statements) == statements


def test_an_older_batch_never_overwrites_a_newer_row():
    state, s3, athena, sns, clock = alerted(flagged("e1", 0))
    run_project(state, s3, athena, sns, clock)
    old = copy.deepcopy(s3.objects)
    occ = occurrence_items(state)["e1"]
    occ.update(severity="critical", assign_pending="1")
    occ["updated_at"] = "2026-12-14T05:00:00.000000Z"
    occ["project_pending"] = "1"
    run(state, clock)
    run_project(state, s3, athena, sns, clock)
    newer = copy.deepcopy(athena.tables)
    for (_, key), body in old.items():  # replay the first cycle's batches
        s3.objects[("platform", key)] = body
        kind, batch = re.match(r"projection/(\w+)/batch=(\w+)/", key).groups()
        athena.execute(project.merge_sql(CONFIG.curated_db, kind, batch), table=kind, check="merge")
    assert athena.tables == newer
    assert next(iter(athena.tables["detections"].values()))["severity"] == "critical"


def test_a_change_during_project_stays_queued_for_the_next_cycle():
    state, s3, athena, sns, clock = alerted(flagged("e1", 0))
    (key,) = [key for key in state.items if key[1] == "ALERT"]

    def close():  # make alert-close between the read and the MERGE
        state.items[key].update(
            status="closed", updated_at="2026-12-14T06:00:00.000000Z", project_pending="1"
        )

    athena.before_merge = close
    counts = run_project(state, s3, athena, sns, clock)
    athena.before_merge = lambda: None
    assert counts["requeued"] == 1 and queued(state) == {key}
    assert athena.tables["alerts"][state.items[key]["alert_id"]]["status"] == "open"
    run_project(state, s3, athena, sns, clock)
    assert athena.tables["alerts"][state.items[key]["alert_id"]]["status"] == "closed"
    assert queued(state) == set()


def test_index_lag_never_reprojects_an_item_already_cleared(monkeypatch):
    state, s3, athena, sns, clock = alerted(flagged("e1", 0))
    run_project(state, s3, athena, sns, clock)
    stale = [{"PK": key[0], "SK": key[1]} for key in state.items if key[0].startswith("OCC#r1")]
    monkeypatch.setattr(project, "index_keys", lambda *args, **kwargs: stale)  # lagging index
    writes, statements = len(state.transactions), len(athena.statements)
    counts = run_project(state, s3, athena, sns, clock)
    assert counts["detections"] == 0 and counts["cleared"] == 0
    assert len(state.transactions) == writes and len(athena.statements) == statements


def test_a_superseded_execution_projects_nothing():
    state, s3, athena, sns, clock = alerted(flagged("e1", 0))
    state.items[("STATE", "STATE")]["active_execution"] = OTHER
    with pytest.raises(DetectionError, match="superseded"):
        run_project(state, s3, athena, sns, clock)
    assert s3.objects == {} and athena.statements == [] and sns.published == []


def test_a_claim_lost_before_the_merge_stops_without_auditing():
    state, s3, athena, sns, clock = alerted(flagged("e1", 0))
    original = s3.put_object

    def takeover(**kwargs):
        original(**kwargs)
        state.items[("STATE", "STATE")]["active_execution"] = OTHER

    s3.put_object = takeover
    with pytest.raises(DetectionError, match="superseded"):
        run_project(state, s3, athena, sns, clock)
    assert athena.statements == [] and sns.published == []
    assert "projected_through" not in state.items[("STATE", "STATE")]


def test_an_empty_queue_runs_no_query_and_advances_the_marker():
    state, s3, athena, sns = world()
    counts = run_project(state, s3, athena, sns)
    assert counts["detections"] == counts["alerts"] == 0
    assert athena.statements == [] and s3.objects == {}
    assert state.items[("STATE", "STATE")]["projected_through"] == "2026-12-14T04:00:01.000000Z"


def test_a_full_batch_is_deferred_and_the_rest_follows(monkeypatch):
    monkeypatch.setattr(project, "PROJECT_BATCH", 2)
    items = [flagged(f"e{index}", index * 600, dedup=f"d{index}") for index in range(3)]
    state, s3, athena, sns = world(*items)
    counts = run_project(state, s3, athena, sns)
    assert counts["deferred"] is True and counts["detections"] == 2
    assert "projected_through" not in state.items[("STATE", "STATE")]
    counts = run_project(state, s3, athena, sns)
    assert counts["deferred"] is False and counts["detections"] == 1
    assert len(athena.tables["detections"]) == 3


def test_a_failed_merge_audits_alerts_ops_and_keeps_every_flag():
    state, s3, athena, sns, clock = alerted(flagged("e1", 0))
    athena.fail = "alerts"
    before = queued(state)
    with pytest.raises(MergeFailure):
        run_project(state, s3, athena, sns, clock)
    assert queued(state) == before
    (log,) = athena.run_log
    assert "'failed'" in log and "merge:athena_failed" in log
    (message,) = sns.published
    summary = json.loads(message["Message"])
    assert summary["stage"] == "alerts" and summary["step"] == "project"
    assert "e1" not in message["Message"]  # counts and identifiers of checks only


@pytest.mark.parametrize(
    "key",
    [
        {"PK": "OCC#r1#ID", "SK": "abc"},  # anchor record
        {"PK": "ALERT#" + "a" * 64, "SK": "MEMBER#OCC#r1#x"},
        {"PK": "DEDUP#" + "d" * 64, "SK": "OPEN#" + "a" * 64},
        {"PK": "STATE", "SK": "STATE"},
        {"PK": "OCC#r1", "SK": "not-a-timestamp#x"},
    ],
)
def test_only_occurrences_and_alerts_can_be_queued(key):
    with pytest.raises(project.ProjectionError):
        project.kind_of(key)


@pytest.mark.parametrize(
    "change,message",
    [
        ({"anchor_time": "secret-value"}, "detections.anchor_time"),
        ({"event_count": "7"}, "detections.event_count"),
        ({"evidence_event_uids": [1]}, "detections.evidence_event_uids"),
        ({"created_at": None}, "detections.created_at is missing"),
    ],
)
def test_a_malformed_item_fails_without_echoing_values(change, message):
    item = flagged("e1", 0) | change
    with pytest.raises(project.ProjectionError, match=message) as raised:
        project.row("detections", item)
    assert "secret-value" not in str(raised.value)


def test_rows_carry_every_column_typed_for_the_batch_table():
    item = flagged("e1", 0, evidence=["u1", "u2"]) | {"event_count": 2, "geo_version": None}
    values = project.row("detections", item)
    assert list(values) == [column["name"] for column in project.TABLES["detections"]["columns"]]
    assert values["dedup_values"] == '{"account_id":"a"}'
    assert values["evidence_event_uids"] == ["u1", "u2"] and values["geo_version"] is None
    assert "project_pending" not in values and "assign_pending" not in values


def test_the_merge_carries_no_values_and_keeps_microseconds():
    sql = project.merge_sql("sec_live_curated", "alerts", "0" * 32)
    assert sql.startswith('MERGE INTO "sec_live_curated"."alerts" t USING (SELECT ')
    assert 'FROM "sec_live_curated"."alerts_batch" WHERE batch = \'' + "0" * 32 + "') s" in sql
    assert 'ON t."alert_id" = s."alert_id"' in sql
    assert 'WHEN MATCHED AND s."updated_at" > t."updated_at" THEN UPDATE SET' in sql
    assert "WHEN NOT MATCHED THEN INSERT" in sql
    cast = "CAST(replace(replace(\"updated_at\", 'T', ' '), 'Z', '') AS timestamp(6))"
    assert f'{cast} AS "updated_at"' in sql
    assert "from_iso8601" not in sql  # millisecond precision would hide 1 us steps
    for bad in ["0" * 31, "'; DROP", "G" * 32]:
        with pytest.raises(project.ProjectionError):
            project.merge_sql("sec_live_curated", "alerts", bad)


def test_batch_ids_are_hex_and_differ_by_table_and_cycle():
    first = project.batch_id(ARN, "2026-12-14T04:00:00.000000Z", "alerts")
    assert re.fullmatch(r"[0-9a-f]{32}", first)
    assert first != project.batch_id(ARN, "2026-12-14T04:00:00.000000Z", "detections")
    assert first != project.batch_id(ARN, "2026-12-14T04:05:00.000000Z", "alerts")


def test_handler_rejects_other_steps():
    with pytest.raises(ValueError, match="step must be project"):
        project.lambda_handler({"step": "notify"}, SimpleNamespace())
