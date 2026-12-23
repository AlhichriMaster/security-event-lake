"""Offline recovery scenarios with mocked AWS boundaries."""

import copy
import json
from datetime import UTC, datetime
from unittest.mock import Mock

import boto3
import pytest
from boto3.dynamodb.types import TypeSerializer

from tools.recovery import orphan_probe as probe
from tools.recovery import suite
from tools.replay import replay

TOKEN = "rec-12345678"  # noqa: S105
NAME = "manual-20261214T200000Z"
QUEUE = "https://sqs.us-east-1.amazonaws.com/111111111111/sec-replay-raw-objects"
OUTPUTS = {
    "raw_bucket": "sec-replay-raw-abcd1234",
    "landing_bucket": "sec-replay-landing-abcd1234",
    "raw_queue_url": QUEUE,
    "raw_dlq_url": QUEUE + "-dlq",
    "state_table_name": "sec-replay-state",
    "cycle_start_function_name": "sec-replay-cycle-start",
    "cycle_state_machine_arn": (
        "arn:aws:states:us-east-1:111111111111:stateMachine:sec-replay-cycle"
    ),
    "orphan_probe_function_name": "sec-replay-orphan-probe",
    "merge_read_settle_seconds": 120,
    "platform": {
        "writer_workgroup": "sec-replay-writer",
        "reader_workgroup": "sec-replay-reader",
        "run_log_table": "sec_replay_ops.run_log",
    },
}
CONFIG = suite.validate_outputs(OUTPUTS, replay.REPLAY_ENV) | {"orphan_age_seconds": 360}


@pytest.mark.parametrize(
    "event",
    [
        None,
        {},
        {"token": None},
        {"token": "short"},
        {"token": "-1234567"},
        {"token": "a" * 65},
        {"token": "abcde123\n"},
        {"token": "abc*/ SELECT"},
        {"token": TOKEN, "sql": "SELECT 1"},
        *[
            {"token": TOKEN, key: value}
            for key, limit in (("iterations", 10000), ("sleep_seconds", 600))
            for value in (True, False, 0, limit + 1, 2.0, "1")
        ],
    ],
)
def test_invalid_events(monkeypatch, event):
    monkeypatch.setenv("WORKGROUP", "sec-replay-writer")
    with pytest.raises(ValueError):
        probe.lambda_handler(event, None)


def test_probe(monkeypatch, capsys):
    monkeypatch.setenv("WORKGROUP", "sec-live-writer")
    with pytest.raises(ValueError, match="workgroup"):
        probe.lambda_handler({"token": TOKEN}, None)
    monkeypatch.setenv("WORKGROUP", "sec-replay-writer")
    client = Mock()
    monkeypatch.setattr(boto3, "client", lambda service: client)
    sleep = Mock()
    monkeypatch.setattr(probe.time, "sleep", sleep)
    client.start_query_execution.return_value = {"QueryExecutionId": "qid"}
    client.get_query_execution.side_effect = [
        {"QueryExecution": {"Status": {"State": value}}} for value in ("RUNNING", "FAILED")
    ]
    probe.lambda_handler({"token": TOKEN}, None)
    sql = probe.probe_sql(TOKEN)
    assert sql.startswith(f"/* sec-replay-orphan-probe:{TOKEN} */")
    assert sql.count("UNNEST(sequence(1, 1000))") == 2
    assert "sequence(1, 4500)" in sql and "sha256" in sql
    assert "sequence(1, 10000)" in probe.probe_sql(TOKEN, 10000)
    client.start_query_execution.assert_called_once_with(
        QueryString=sql,
        WorkGroup="sec-replay-writer",
        ResultReuseConfiguration={"ResultReuseByAgeConfiguration": {"Enabled": False}},
    )
    sleep.assert_called_once_with(60)
    assert json.loads(capsys.readouterr().out) == {
        "event": "orphan_started",
        "token": TOKEN,
        "query_execution_id": "qid",
    }
    with pytest.raises(RuntimeError, match="FAILED"):
        probe.lambda_handler({"token": TOKEN}, None)


@pytest.mark.parametrize("key", [*OUTPUTS, *OUTPUTS["platform"]])
def test_guard(key):
    with pytest.raises(ValueError):
        suite.run_suite("security-live")
    values = copy.deepcopy(OUTPUTS)
    target = values if key in values else values["platform"]
    target[key] = "sec-live-unsafe"
    with pytest.raises(ValueError):
        suite.validate_outputs(values, replay.REPLAY_ENV)


def test_inputs():
    now = datetime.now(UTC)
    left, right = [
        replay.prepare_records(suite.recovery_records(), now=now, run_id=run)[0]
        for run in ("a", "b")
    ]
    assert {r["eventID"] for r in left}.isdisjoint(r["eventID"] for r in right)
    assert left[0]["userIdentity"]["arn"] != right[0]["userIdentity"]["arn"]
    assert left[0]["userIdentity"]["arn"] == left[1]["userIdentity"]["arn"]
    assert left[2]["errorCode"] == "AccessDenied"


def snapshot(suffix="12345678"):
    occurrences, alerts = [], []
    for i in range(3):
        role = "operator-a" if i < 2 else "operator-b"
        severity = "critical" if i < 2 else "high"
        common = dict(
            rule_id="logging_tampering",
            alert_id=("a" if i < 2 else "b") * 64,
            dedup_key=role + suffix,
            dedup_values={"principal_key": f"{role}-r-{suffix}"},
        )
        occurrences.append(
            dict(
                common,
                status="active",
                occurrence_id=str(i) * 64,
                rule_version=1,
                geo_version=None,
                occurrence_key=str(i),
                severity=severity,
                event_count=1,
                evidence_event_uids=[str(i)],
            )
        )
        if i != 1:
            alerts.append(
                dict(
                    common,
                    status="open",
                    close_reason=None,
                    max_severity=severity,
                    notified_severity=severity,
                    notified_at="2026-12-14T19:00:00Z",
                    event_count=2 if i == 0 else 1,
                )
            )
    marker = dict(
        previous_succeeded=True,
        last_started_at="2026-12-14T19:00:00Z",
        last_success_at="2026-12-14T19:00:00Z",
    )
    return dict(
        occurrences=occurrences,
        alerts=alerts,
        marker=marker,
        curated_detections=copy.deepcopy(occurrences),
        curated_alerts=copy.deepcopy(alerts),
    )


@pytest.mark.parametrize("key", ["occurrences", "alerts", "curated_alerts", "curated_detections"])
def test_multiset(key):
    a, b = snapshot(), snapshot("deadbeef")
    b[key].reverse()
    suite.assert_recovered_matches_baseline(a, b)
    b[key].pop()
    with pytest.raises(RuntimeError):
        suite.assert_recovered_matches_baseline(a, b)


def test_multiset_accepts_unusual_api_call_and_rejects_third_rule():
    def with_unusual(role_suffix="12345678"):
        data = snapshot(role_suffix)
        for idx, (op, role) in enumerate(
            [("StopLogging", "a"), ("DeleteTrail", "a"), ("StopLogging", "b")], start=10
        ):
            occ_id = f"{idx:064x}"
            alert_id = f"{idx + 100:064x}"
            dedup = {
                "account_id": "333333333333",
                "principal_key": f"arn:aws:iam::333333333333:role/operator-{role}-r-{role_suffix}",
                "event_source": "cloudtrail.amazonaws.com",
                "event_name": op,
            }
            occ = dict(
                rule_id="unusual_api_call",
                rule_version=1,
                occurrence_id=occ_id,
                occurrence_key=str(idx),
                alert_id=alert_id,
                dedup_key=f"ua-{idx}-{role_suffix}",
                dedup_values=dedup,
                geo_version=None,
                evidence_event_uids=[str(idx)],
                status="active",
                severity="low",
                event_count=1,
                baseline_confidence="low",
            )
            alert = dict(
                rule_id="unusual_api_call",
                alert_id=alert_id,
                dedup_key=f"ua-{idx}-{role_suffix}",
                dedup_values=dedup,
                status="open",
                close_reason=None,
                max_severity="low",
                notified_severity="low",
                notified_at="2026-12-14T19:00:00Z",
                event_count=1,
            )
            data["occurrences"].append(occ)
            data["curated_detections"].append(copy.deepcopy(occ))
            data["alerts"].append(alert)
            data["curated_alerts"].append(copy.deepcopy(alert))
        return data

    suite.assert_recovered_matches_baseline(with_unusual(), with_unusual("deadbeef"))
    bad = with_unusual()
    bad["occurrences"][-1]["rule_id"] = "discovery_burst"
    with pytest.raises(RuntimeError, match="Unexpected recovery rule"):
        suite.assert_recovered_matches_baseline(with_unusual(), bad)


@pytest.mark.parametrize(
    ("key", "field", "value"),
    [
        ("occurrences", "severity", "high"),
        ("alerts", "event_count", 1),
        ("alerts", "notify_pending", "1"),
        ("occurrences", "assign_pending", "1"),
        ("alerts", "project_pending", "1"),
        ("curated_alerts", "notified_severity", "high"),
        ("marker", "previous_succeeded", False),
        ("marker", "active_execution", "claimed"),
        ("marker", "last_success_at", "2020-01-01T00:00:00Z"),
        ("alerts", "notified_at", ""),
        ("occurrences", "baseline_confidence", "low"),
    ],
)
def test_mismatch(key, field, value):
    b = snapshot()
    row = b[key] if key == "marker" else b[key][0]
    row[field] = value
    with pytest.raises(RuntimeError):
        suite.assert_recovered_matches_baseline(snapshot(), b)


def test_read_and_settle(monkeypatch):
    data = snapshot()
    items = [dict(data["marker"], PK="STATE", SK="STATE")]
    items.extend(
        dict(i, PK="OCC#logging_tampering", SK=i["occurrence_id"]) for i in data["occurrences"]
    )
    items.extend(dict(i, PK="ALERT#" + i["alert_id"], SK="ALERT") for i in data["alerts"])
    items.append({"PK": "OCC#other", "SK": "other", "evidence_event_uids": ["other"]})
    encoded = [TypeSerializer().serialize(i)["M"] for i in items]
    pending = copy.deepcopy(encoded)
    pending[1]["project_pending"] = {"S": "1"}
    monkeypatch.setattr(replay, "scan_state_table", Mock(side_effect=[pending, encoded]))
    cycle = Mock()
    monkeypatch.setattr(suite, "cycle", cycle)

    def query(client, workgroup, sql):
        assert workgroup == "sec-replay-reader"
        columns, table = sql.removeprefix("SELECT ").split(" FROM sec_replay_curated.")
        source = "curated_" + table.split()[0]
        rows = []
        for row in data[source]:
            assert f"'{row[columns.split(', ')[0]]}'" in sql
            rows.append(
                [json.dumps(row[k]) if k == "dedup_values" else row[k] for k in columns.split(", ")]
            )
        return rows

    monkeypatch.setattr(suite, "query_athena_rows", query)
    actual = suite.snapshot_run_state(CONFIG, {"0", "1", "2"}, None)
    suite.assert_recovered_matches_baseline(data, actual)
    cycle.assert_called_once_with(CONFIG, require_merged_rows=False)


@pytest.fixture
def harness(monkeypatch):
    client = Mock()
    session = Mock()
    session.return_value.client.return_value = client
    monkeypatch.setattr(boto3, "Session", session)
    monkeypatch.setattr(suite, "load_outputs", lambda env: CONFIG)
    monkeypatch.setattr(replay, "ensure_baseline_ready", Mock())
    monkeypatch.setattr(suite, "upload", Mock(return_value={"0", "1", "2"}))
    monkeypatch.setattr(suite, "snapshot_run_state", Mock(side_effect=[snapshot(), snapshot()]))
    monkeypatch.setattr(
        replay, "invoke_cycle_start", Mock(return_value={"started": True, "name": NAME})
    )
    monkeypatch.setattr(suite.time, "sleep", Mock())
    return client


@pytest.mark.parametrize("target", ["Detect", "Project"])
def test_abort(harness, monkeypatch, target):
    arn = suite.execution_arn(CONFIG, NAME)
    aws = Mock(
        side_effect=[
            {"events": []},
            {
                "events": [
                    {"type": "TaskStateEntered", "stateEnteredEventDetails": {"name": target}}
                ]
            },
            {},
            {"status": "ABORTED"},
            {"Item": {"active_execution": {"S": arn}}},
            {"Item": {"last_started_by": {"S": arn}}},
        ]
    )
    monkeypatch.setattr(replay, "aws_json", aws)
    cycle = Mock(
        side_effect=[
            (NAME, {}),
            (
                NAME,
                {
                    "guard_result": {"value": {"proceed": True}},
                    "merge_result": {"value": {"rows_out": 0}},
                    "decision_result": {"value": {"detection_ran": True}},
                },
            ),
        ]
    )
    monkeypatch.setattr(replay, "run_cycle", cycle)
    scenario = "abort-" + target.lower()
    assert list(suite.run_suite(scenario=scenario)) == ["baseline", scenario]
    assert aws.call_args_list[2].args[0] == [
        "stepfunctions",
        "stop-execution",
        "--execution-arn",
        arn,
    ]
    assert cycle.call_args.kwargs["max_busy_retries"] == 8
    assert not cycle.call_args.kwargs["require_merged_rows"]
    cycle.call_args.kwargs["sleep"](5)
    suite.time.sleep.assert_called_with(10.0)
    replay.ensure_baseline_ready.assert_called_once()


@pytest.mark.parametrize(
    "fault", [None, "busy", "fence", "cancel", "audit", "early", "timeout", "lost"]
)
def test_orphan(harness, monkeypatch, fault):
    client = harness

    def invoke(outputs, token, iterations):
        client.list_query_executions.return_value = {"QueryExecutionIds": ["qid"]}
        client.batch_get_query_execution.return_value = {
            "QueryExecutions": [
                {
                    "Query": probe.probe_sql(token, iterations),
                    "QueryExecutionId": "qid",
                    "Status": {"State": "RUNNING", "SubmissionDateTime": datetime.now(UTC)},
                }
            ]
        }
        if fault == "lost":
            raise RuntimeError("Lost response")
        return ("Unhandled", "Task timed out" if fault != "timeout" else "unexpected")

    monkeypatch.setattr(suite, "invoke_probe", invoke)
    states = ["RUNNING"] * 5
    if fault == "early":
        states[2:] = ["SUCCEEDED"] * 3
    elif fault != "cancel":
        states[3:] = ["CANCELLED"] * 2
    client.get_query_execution.side_effect = [
        {"QueryExecution": {"Status": {"State": state}}} for state in states
    ]
    busy = {"proceed": False, "reason": "busy_execution" if fault == "busy" else "busy_query"}
    monkeypatch.setattr(
        replay,
        "aws_json",
        Mock(
            return_value={
                "status": "SUCCEEDED",
                "output": json.dumps({"guard_result": {"value": busy}}),
            }
        ),
    )
    guard = {"proceed": True, "fenced": 0 if fault == "fence" else 1}
    monkeypatch.setattr(
        replay,
        "run_cycle",
        Mock(side_effect=[(NAME, {}), (NAME, {"guard_result": {"value": guard}})]),
    )
    audit = Mock(return_value=[] if fault == "audit" else [['{"fenced":1}']])
    monkeypatch.setattr(suite, "query_athena_rows", audit)
    if fault:
        with pytest.raises(RuntimeError):
            suite.run_suite(scenario="orphan-fence")
    else:
        result = suite.run_suite(scenario="orphan-fence")
        assert result["orphan-fence"]["query_execution_id"] == "qid"
        _, reader, sql = audit.call_args.args
        assert reader == "sec-replay-reader"
        assert suite.execution_arn(CONFIG, NAME) in sql
        assert "error AS details FROM sec_replay_ops.run_log" in sql
        assert "step = 'guard' AND status = 'succeeded'" in sql
        assert 365 < suite.time.sleep.call_args.args[0] <= 370
    if fault in {"busy", "cancel", "timeout", "lost"}:
        client.stop_query_execution.assert_called_once_with(QueryExecutionId="qid")
    else:
        client.stop_query_execution.assert_not_called()


def test_redaction(monkeypatch, capsys):
    message = f"arn:aws:iam::111111111111:role/test {'1' * 64} 00000000-0000-4000-8000-000000000101"
    monkeypatch.setattr(suite, "run_suite", Mock(side_effect=RuntimeError(message)))
    assert suite.main([]) == 1
    error = json.loads(capsys.readouterr().err)["error"]
    assert "arn:" not in error and "1" * 64 in error and "000000000101" in error


@pytest.mark.parametrize("age", [None, "420"])
def test_configuration(monkeypatch, age):
    outputs = json.dumps({key: {"value": value} for key, value in OUTPUTS.items()})
    monkeypatch.setattr(suite.subprocess, "run", Mock(return_value=Mock(stdout=outputs)))
    variables = {} if age is None else {"ORPHAN_AGE_SECONDS": age}
    aws = Mock(return_value={"Environment": {"Variables": variables}})
    monkeypatch.setattr(replay, "aws_json", aws)
    assert suite.load_outputs(replay.REPLAY_ENV)["orphan_age_seconds"] == int(age or 360)
    aws.assert_called_once_with(
        ["lambda", "get-function-configuration", "--function-name", "sec-replay-cycle"]
    )


def test_find_probe_checks_token_and_pages():
    athena = Mock()
    athena.list_query_executions.side_effect = [
        {"QueryExecutionIds": ["wrong"], "NextToken": "next"},
        {"QueryExecutionIds": ["right"]},
    ]
    athena.batch_get_query_execution.side_effect = [
        {"QueryExecutions": [{"Query": probe.probe_sql(token), "QueryExecutionId": qid}]}
        for token, qid in [(TOKEN + "1", "wrong"), (TOKEN, "right")]
    ]
    assert suite.find_probe(athena, CONFIG, TOKEN)["QueryExecutionId"] == "right"
    assert athena.list_query_executions.call_args.kwargs["NextToken"] == "next"


def test_reject_invalid_projection_id(monkeypatch):
    state = snapshot()
    state["occurrences"][0]["occurrence_id"] = "' OR true --"
    monkeypatch.setattr(suite, "settle_cycles", Mock(return_value=state))
    with pytest.raises(RuntimeError, match="occurrence_id"):
        suite.snapshot_run_state(CONFIG, set(), None)
