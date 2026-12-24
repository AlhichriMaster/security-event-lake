"""Offline evaluation against synthetic Athena, S3, DynamoDB, SFN and billing data."""

import json
import re
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest
from boto3.dynamodb.conditions import Key
from botocore.exceptions import ClientError

from pipeline import detect
from tools import evaluate_live as live
from tools import measure, rule_fixtures

START = datetime(2026, 12, 24, tzinfo=UTC)
END = START + timedelta(days=7)
ARN = "arn:aws:states:us-east-1:123456789012:stateMachine:"
BUCKET = "private-raw-example"
URI = f"s3://{BUCKET}/example?versionId=v+1"
RULE = "unusual_api_call"


def alert(aid, stage, sent, status="open", reason=None, rule=RULE, uids=(), first_severity="high"):
    return [
        aid,
        rule,
        status,
        reason,
        "high",
        START.isoformat(),
        (START + timedelta(seconds=sent)).isoformat() if sent else None,
        "2026-12-24 00:00:00.000000",
        (START + timedelta(seconds=stage)).isoformat(),
        json.dumps(uids),
        "high" if sent else None,
        first_severity,
    ]


@pytest.fixture
def lake(monkeypatch, tmp_path):
    for name in (
        "START",
        "END",
        "PROFILE",
        "MANAGEMENT_PROFILE",
        "READINESS_FILE",
        "OUT",
        "MARKDOWN",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("ENV", "security-live")
    monkeypatch.setattr(detect, "RULES_PATH", tmp_path / "rules.json")
    targets = {
        "state_table_name": "state",
        "staged_database_name": "sec_live_staged",
        "cycle_state_machine_arn": ARN + "cycle",
        "dbt_state_machine_arn": ARN + "daily",
        "raw_bucket": BUCKET,
        "platform": {
            "reader_workgroup": "reader",
            "writer_workgroup": "writer",
            "dbt_workgroup": "dbt",
            "run_log_table": "ops.run_log",
            "platform_bucket": "private-platform",
        },
    }
    run = Mock(
        return_value=SimpleNamespace(
            stdout=json.dumps({k: {"value": v} for k, v in targets.items()})
        )
    )
    clients = {name: Mock() for name in ("s3", "sfn", "athena", "dynamodb")}
    state = clients["dynamodb"].Table.return_value
    state.query.return_value = {"Items": []}
    fixture = SimpleNamespace(
        alerts=[],
        events=[],
        sql=[],
        state=state,
        clients=clients,
        run=run,
        factory=Mock(return_value=clients),
    )

    def query(athena, workgroup, sql):
        assert athena is clients["athena"] and workgroup == "reader"
        fixture.sql.append(sql)
        if '"alerts"' in sql:
            return fixture.alerts
        if '"run_log"' in sql:
            return [["cycle", "succeeded", "125", "42", "1", "2"]]
        assert '"api_activity"' in sql
        return fixture.events

    monkeypatch.setattr(measure, "query_athena_rows", query)
    athena = clients["athena"]
    athena.get_paginator.return_value.paginate.return_value = [{"QueryExecutionIds": ["end", "in"]}]
    athena.batch_get_query_execution.return_value = {
        "QueryExecutions": [
            {
                "QueryExecutionId": qid,
                "Status": {"SubmissionDateTime": time, "State": "SUCCEEDED"},
                "Statistics": {"DataScannedInBytes": 1024**4},
            }
            for qid, time in (("end", END), ("in", START))
        ]
    }

    def pages(name):
        if name == "list_executions":
            return Mock(
                paginate=Mock(
                    return_value=[
                        {
                            "executions": [
                                {
                                    "startDate": dt,
                                    "status": "SUCCEEDED",
                                    "executionArn": ARN + "run",
                                }
                                for dt in (END, START + timedelta(hours=1), START)
                            ]
                        }
                    ]
                )
            )
        assert name == "get_execution_history"
        return Mock(
            paginate=Mock(
                return_value=[
                    {
                        "events": [
                            {
                                "type": "TaskStateEntered",
                                "stateEnteredEventDetails": {"name": "Detect"},
                            }
                        ]
                    }
                ]
            )
        )

    clients["sfn"].get_paginator.side_effect = pages
    return fixture


def invoke(lake, *args):
    return live.main(list(args), run=lake.run, clients_factory=lake.factory, now=lambda: END)


def report(lake, capsys, *args):
    assert invoke(lake, *args) == 0
    return json.loads(capsys.readouterr().out)


def test_week_latency_and_review(lake, capsys):
    lake.alerts = [
        alert("a", 60, 120, "closed", "fp"),
        alert("b", 800, 900, "closed", "tp"),
        alert("c", 900, 1200, "acknowledged"),
        alert("d", 100, None, rule="root_account_use"),
    ]
    data = report(lake, capsys)
    assert data["window"] == {
        "start": START.isoformat(),
        "end": END.isoformat(),
        "duration_hours": 168,
        "duration_days": 7,
        "meets_seven_day_gate": True,
    }
    sql = lake.sql[0]
    for part in (
        '"sec_live_curated"."alerts" a',
        '"sec_live_curated"."detections" d',
        "PARTITION BY d.alert_id",
        "CASE WHEN d.status = 'retracted' THEN 1 ELSE 0 END ASC",
        "d.condition_event_time ASC, d.occurrence_id ASC",
        "LEFT JOIN ranked d",
        "AND d.rn = 1",
        "json_format(CAST(d.evidence_event_uids AS JSON))",
        "a.notified_severity",
        "FIRST_VALUE(d.severity) OVER",
        "d.first_severity",
        'JOIN "sec_live_curated"."alerts" a ON a.alert_id = d.alert_id',
        "d.severity = a.notified_severity THEN 0 ELSE 1 END ASC",
        "d.condition_staged_at <= a.notified_at THEN 0 ELSE 1 END ASC",
        "a.created_at >=",
        "a.created_at <",
    ):
        assert part in sql
    assert sql.count("WHERE a.created_at >=") == 2
    latency = data["latency"]
    assert latency["late_count"] == 1 and latency["late_rate"] == 0.3333
    assert latency["unnotified_count"] == 1 and latency["meets_15min_target"] is True
    assert latency["on_time"]["n"] == 2
    for group, key, expected in [
        ("all_live", "staging_delay_s", (800, 900, 900, 586.67)),
        ("all_live", "pipeline_delay_s", (100, 300, 300, 153.33)),
        ("all_live", "end_to_end_s", (900, 1200, 1200, 740)),
        ("on_time", "pipeline_delay_s", (60, 100, 100, 80)),
        ("on_time", "end_to_end_s", (120, 900, 900, 510)),
    ]:
        assert tuple(latency[group][key][k] for k in ("p50", "p95", "max", "mean")) == expected
    assert [r["on_time"] for r in data["alerts_review"]] == [True, True, False, None]
    rules = data["alerts_per_rule"]
    assert rules["rules_source"] == "repo_yaml"
    assert len(rules["by_rule"]) == 8
    assert list(rules["by_rule"]) == sorted(rule_fixtures.load_rules())
    assert rules["by_rule"][RULE] == {
        "total_alerts": 3,
        "active_alerts": 3,
        "withdrawn_alerts": 0,
        "alerts_per_day": 0.429,
        "active_alerts_per_day": 0.429,
        "acked_alerts": 1,
        "closed_alerts": 2,
        "false_positive_alerts": 0,
        "open_alerts": 0,
        "reviewed_alerts": 2,
        "false_positives": 1,
        "true_positives": 1,
        "fp_rate": 0.5,
        "fp_display": "50.0% (n=2)",
    }
    assert rules["total"]["alerts_per_day"] == 0.571
    assert rules["by_rule"]["root_account_use"]["fp_display"] == "N/A (n=0)"
    assert rules["by_rule"]["discovery_burst"]["total_alerts"] == 0


def test_review_outcomes_and_withdrawals(lake, capsys):
    lake.alerts = [
        alert("a", 10, 20, "false_positive"),
        alert("b", 10, 20, "closed", "fp"),
        alert("c", 10, 20, "closed"),
        alert("d", 10, 20, "closed", ""),
        alert("e", 10, None, "withdrawn"),
        alert("f", 10, 20, "withdrawn"),
        alert("g", 10, None),
    ]
    data = report(lake, capsys)
    stats = data["alerts_per_rule"]["total"]
    assert stats["total_alerts"] == 7 and stats["active_alerts"] == 5
    assert stats["withdrawn_alerts"] == 2 and stats["alerts_per_day"] == 1
    assert stats["active_alerts_per_day"] == 0.714
    assert stats["closed_alerts"] == 3 and stats["reviewed_alerts"] == 4
    assert stats["false_positive_alerts"] == 1
    assert stats["false_positives"] == 2 and stats["true_positives"] == 0
    assert stats["fp_rate"] == 0.5
    latency = data["latency"]
    assert latency["withdrawn_count"] == 2 and latency["unnotified_count"] == 1
    assert latency["all_live"]["n"] == 4 and latency["missing_condition_count"] == 0
    assert "Withdrawn | Active | Alerts/day | Active/day" in live.format_markdown(data)


def test_late_joining_detection_and_missing_condition(lake, capsys):
    missing = alert("missing", 10, 20)
    missing[7:9] = [None, None]
    lake.alerts = [
        alert("valid", 10, 20),
        alert("joined-after-notification", 800, 700),
        alert("late", 900, 950),
        missing,
    ]
    data = report(lake, capsys)
    latency = data["latency"]
    assert latency["negative_pipeline_delay_count"] == 1
    assert latency["missing_condition_count"] == 1
    assert latency["measured_count"] == 2
    assert latency["late_count"] == 1 and latency["late_rate"] == 0.25
    assert latency["all_live"]["pipeline_delay_s"]["mean"] == 30
    assert latency["on_time"]["n"] == 1
    assert latency["on_time"]["end_to_end_s"]["p95"] == 20
    assert data["alerts_review"][1]["on_time"] is None


def test_escalation_uses_last_notification(lake, capsys):
    lake.alerts = [
        alert("a", 10, 1000, first_severity="medium"),
        alert("b", 10, 20),
        alert("c", 10, 20, first_severity=None),
        alert("d", 10, None, first_severity="low"),
    ]
    data = report(lake, capsys)
    reviews = data["alerts_review"]
    assert [r["escalated"] for r in reviews] == [True, False, False, False]
    assert reviews[0]["first_severity"] == "medium" and reviews[0]["notified_severity"] == "high"
    assert reviews[0]["end_to_end_s"] == 1000
    assert data["latency"]["escalated_count"] == 1
    md = live.format_markdown(data)
    assert "most recent notification" in md and "Escalated alerts: 1" in md


def test_only_preserve_canonical_alert_ids(lake, capsys):
    aid = "ab" + "123456789012" + "cd" * 25
    lake.alerts = [
        alert(aid, 1, 2, reason=aid),
        alert(aid.upper(), 1, 2),
        alert("prefix123456789012suffix", 1, 2),
    ]
    reviews = report(lake, capsys)["alerts_review"]
    assert [r["alert_id"] for r in reviews] == [aid, "[redacted]", "[redacted]"]
    assert reviews[0]["close_reason"] == "[redacted]"


def test_source(lake, capsys):
    lake.alerts = [alert("a", 10, 15, uids=["a", "b", "a", "c", "d"])]
    lake.events = [
        [uid, (START + timedelta(seconds=i)).isoformat(), uri]
        for i, (uid, uri) in enumerate(
            [("a", URI), ("b", URI), ("c", f"s3://{BUCKET}/bad"), ("d", f"s3://{BUCKET}/bad")]
        )
    ]
    head = lake.clients["s3"].head_object
    head.side_effect = [
        {"LastModified": START + timedelta(seconds=10)},
        ClientError({"Error": {"Code": "AccessDenied"}}, "HeadObject"),
    ]
    src = report(lake, capsys)["source_delay"]
    assert head.call_args_list == [
        call(Bucket=BUCKET, Key="example", VersionId="v+1"),
        call(Bucket=BUCKET, Key="bad"),
    ]
    assert src["unique_objects"] == 2 and src["unresolved_objects"] == 1
    assert src["count"] == 2 and src["sampled_event_uids"] == 4
    assert src["matched_event_uids"] == 2 and src["unmatched_event_uids"] == 2
    assert (src["p50"], src["p95"], src["max"], src["mean"]) == (9, 10, 10, 9.5)
    sql = lake.sql[1]
    for name in ("api_activity", "authentication", "detection_finding"):
        assert f'"sec_live_staged"."{name}"' in sql
    assert sql.count("event_time BETWEEN") == 3
    assert "2026-12-23 00:00:00.000000" in sql and "2026-12-24 01:00:00.000000" in sql


def test_batches_and_skip(lake, capsys):
    lake.alerts = [alert("a", 1, 2, uids=["a'b", *[f"e{i:02}" for i in reversed(range(51))]])]
    src = report(lake, capsys, "--max-source-events", "51")["source_delay"]
    assert src["capped"] and src["sampled_event_uids"] == 51
    assert src["matched_event_uids"] == 0 and src["unmatched_event_uids"] == 51
    assert len(lake.sql) == 4
    assert "event_uid IN ('a''b', 'e00'" in lake.sql[1] and "'e49'" not in lake.sql[1]
    assert "event_uid IN ('e49')" in lake.sql[2]
    lake.sql.clear()
    assert report(lake, capsys, "--skip-source-delay")["source_delay"]["skipped"]
    assert len(lake.sql) == 2
    lake.clients["s3"].head_object.assert_not_called()


def test_baselines(lake, capsys):
    cursor = {"PK": "OCC#unusual_api_call", "SK": "cursor"}
    low = {"SK": detect.iso(START) + "#a", "baseline_confidence": "low"}
    last = {"SK": detect.iso(END - timedelta(microseconds=1)) + "#b", "baseline_confidence": "high"}
    boundary = {"SK": detect.iso(END) + "#c", "baseline_confidence": "high"}
    lake.state.query.side_effect = [
        {"Items": [low, low | {"status": "retracted"}], "LastEvaluatedKey": cursor},
        {"Items": [last, boundary, {"SK": detect.iso(END)}]},
        {"Items": [{"SK": detect.iso(START) + "#d"}, low]},
    ]
    stats = report(lake, capsys)["baseline"]
    lake.clients["dynamodb"].Table.assert_called_once_with("state")

    def condition(rule):
        return Key("PK").eq("OCC#" + rule) & Key("SK").between(
            "2026-12-24T00:00:00.000000Z", "2026-12-31T00:00:00.000000Z~"
        )

    assert lake.state.query.call_args_list == [
        call(KeyConditionExpression=condition(RULE)),
        call(KeyConditionExpression=condition(RULE), ExclusiveStartKey=cursor),
        call(KeyConditionExpression=condition("key_used_from_new_place")),
    ]
    assert stats["by_rule"][RULE]["total"] == 2
    assert stats["by_rule"]["key_used_from_new_place"]["unknown"] == 1
    assert stats["total"] == {
        "total": 4,
        "low_confidence": 2,
        "high_confidence": 1,
        "unknown": 1,
        "low_confidence_rate": 0.5,
    }


def billing_page(service, amount):
    return {
        "ResultsByTime": [
            {"Groups": [{"Keys": [service], "Metrics": {"UnblendedCost": {"Amount": amount}}}]}
        ]
    }


def test_cost_and_reliability(lake, capsys):
    ce = lake.clients["ce"] = Mock()
    ce.get_cost_and_usage.side_effect = [
        billing_page("Athena", "0.25") | {"NextPageToken": "more"},
        billing_page("Athena", "1.50") | {"NextPageToken": "last"},
        billing_page("S3", "1.75"),
    ]
    data = report(lake, capsys, "--max-history-samples", "1")
    assert data["run_log"]["steps"]["cycle"]["duration_ms"]["p95"] == 125
    assert "started_at <" in lake.sql[-1]
    athena = data["athena"]
    assert athena["total_actual_usd"] == 15 and athena["total_projected_monthly_usd"] == 64.2858
    assert {g["workgroup"]: g["actual_usd"] for g in athena["workgroups"].values()} == {
        "writer": 5,
        "dbt": 5,
        "reader": 5,
    }
    machines = data["step_functions"]
    assert {s["state_machine_name"] for s in machines.values()} == {"cycle", "daily"}
    assert all(
        s["sampled_executions"] == 1 and s["executions_total"] == 2 for s in machines.values()
    )
    assert "state_machine_arn" not in json.dumps(data)
    assert ce.get_cost_and_usage.call_args_list[0] == call(
        Filter={"Dimensions": {"Key": "LINKED_ACCOUNT", "Values": ["123456789012"]}},
        TimePeriod={"Start": "2026-12-24", "End": "2026-12-31"},
        Granularity="DAILY",
        Metrics=["UnblendedCost"],
        GroupBy=[{"Type": "DIMENSION", "Key": "SERVICE"}],
    )
    assert ce.get_cost_and_usage.call_args.kwargs["NextPageToken"] == "last"
    costs = data["cost_explorer"]
    assert costs["scope"] == "security_account"
    assert "123456789012" not in json.dumps(data)
    assert all(
        c.kwargs["Filter"] == ce.get_cost_and_usage.call_args.kwargs["Filter"]
        for c in ce.get_cost_and_usage.call_args_list
    )
    assert costs["by_service"] == {"Athena": 1.75, "S3": 1.75}
    assert (
        costs["total_usd"] == 3.5
        and costs["projected_monthly_usd"] == 15
        and costs["days_queried"] == 7
    )
    ce.get_cost_and_usage.side_effect = RuntimeError(ARN)
    assert report(lake, capsys)["cost_explorer"] == {
        "checked": True,
        "ok": False,
        "error": "RuntimeError",
    }


def test_unfiltered_cost_scope():
    ce = Mock()
    ce.get_cost_and_usage.return_value = billing_page("S3", "1")
    costs = live.cost_explorer(ce, None, START, END)
    assert costs["scope"] == "unfiltered"
    assert "Filter" not in ce.get_cost_and_usage.call_args.kwargs


def test_readiness_markdown_and_redaction(lake, capsys, tmp_path, monkeypatch):
    ready = tmp_path / "ready.json"
    ready.write_text(json.dumps({"measurement_started_at": "2026-12-30T05:13:03.975131+00:00"}))
    out = tmp_path / "results" / "evaluation.json"
    monkeypatch.setenv("READINESS_FILE", str(ready))
    monkeypatch.setenv("PROFILE", "security")
    monkeypatch.setenv("MANAGEMENT_PROFILE", "management")
    lake.alerts = [
        alert(ARN, 10, 30, rule=BUCKET),
        alert("123456789012", 10, 30, rule=URI),
        alert("private-platform", 10, 30, rule="unexpected"),
    ]
    ce = lake.clients["ce"] = Mock()
    ce.get_cost_and_usage.return_value = billing_page(ARN, "1")
    assert invoke(lake, "--markdown", "--out", str(out), "--end", "2026-12-30T12:00:00Z") == 0
    lake.factory.assert_called_once_with("security", "management")
    md = capsys.readouterr().out
    data = json.loads(out.read_text())
    assert data["window"]["start"] == "2026-12-30T05:13:03.975131+00:00"
    assert data["window"]["meets_seven_day_gate"] is False
    assert data["cost_explorer"]["days_queried"] == 1
    assert data["cost_explorer"]["start_date"] == "2026-12-30"
    assert data["cost_explorer"]["end_date_exclusive"] == "2026-12-31"
    assert "whole UTC calendar days" in md and "security_account" in md
    assert "unexpected" in data["alerts_per_rule"]["by_rule"]
    for title in (
        "Window & Gate",
        "Detection Latency",
        "Alerts per Rule per Day",
        "False-Positive Review",
        "Baseline Low-Confidence Share",
        "Pipeline Reliability",
        "Measured Cost",
        "Step Functions",
        "Cost Explorer",
        "N/A (n=0)",
    ):
        assert title in md
    # Numeric metrics include TiB byte counts and fractional days with long digit runs.
    # Check all JSON keys and string values, including IDs embedded inside other text.
    strings = json.loads(out.read_text(), parse_int=lambda _: None, parse_float=lambda _: None)
    for output in (md, json.dumps(strings)):
        assert "123456789012" not in output
        assert not re.search(
            r"arn:|s3://|\d{12}|private-platform|private-raw-example|dedup_values", output, re.I
        )
        assert "[redacted]" in output


def test_end_allows_clock_skew(lake, capsys):
    end = (END + timedelta(seconds=120)).isoformat()
    assert report(lake, capsys, "--end", end)["window"]["end"] == end


def test_empty_replay(lake, capsys):
    data = report(lake, capsys, "--env", "security-replay", "--days", "0.5")
    assert '"sec_replay_curated"' in lake.sql[0]
    assert data["window"]["duration_hours"] == 12
    assert not data["window"]["meets_seven_day_gate"]
    assert data["alerts_per_rule"]["total"]["fp_display"] == "N/A (n=0)"
    assert data["latency"]["late_rate"] is data["latency"]["meets_15min_target"] is None
    assert data["source_delay"]["count"] == 0
    assert data["cost_explorer"] == {"checked": False}
    assert data["baseline"]["total"]["low_confidence_rate"] is None


@pytest.mark.parametrize(
    "args",
    [
        ("--env", "management"),
        ("--start", END.isoformat()),
        ("--end", (END + timedelta(seconds=121)).isoformat()),
        ("--days", "0"),
        ("--max-source-events", "-1"),
        ("--max-history-samples", "0"),
    ],
)
def test_invalid_input(lake, capsys, args):
    assert invoke(lake, *args) == 1
    lake.run.assert_not_called()
    lake.factory.assert_not_called()
    assert capsys.readouterr().err == "evaluation failed: ValueError\n"


@pytest.mark.parametrize("service", ["athena", "dynamodb"])
def test_core_errors_are_private(lake, capsys, monkeypatch, service):
    error = RuntimeError(ARN + URI)
    if service == "athena":
        monkeypatch.setattr(measure, "query_athena_rows", Mock(side_effect=error))
    else:
        lake.state.query.side_effect = error
    assert invoke(lake) == 1
    captured = capsys.readouterr()
    assert not captured.out and captured.err == "evaluation failed: RuntimeError\n"


def test_explicit_start_overrides_readiness_and_gate_uses_microseconds(lake, capsys, tmp_path):
    start = START + timedelta(microseconds=1)
    lake.alerts = [alert("slow", 899, 901), alert("missing", 30, 50, uids=["uid"])]
    lake.alerts[1][7:9] = [None, None]
    data = report(
        lake,
        capsys,
        "--start",
        start.isoformat(),
        "--readiness-file",
        str(tmp_path / "absent"),
        "--max-source-events",
        "0",
    )
    assert not data["window"]["meets_seven_day_gate"]
    assert data["latency"]["meets_15min_target"] is False
    assert data["latency"]["missing_condition_count"] == 1
    assert data["latency"]["late_rate"] == 0
    assert len(lake.sql) == 2


def test_management_profile_session_failure_is_optional(lake, capsys, monkeypatch):
    session = Mock(side_effect=RuntimeError(ARN))
    monkeypatch.setattr(live.boto3, "Session", session)
    data = report(lake, capsys, "--management-profile", "billing")
    session.assert_called_once_with(profile_name="billing", region_name="us-east-1")
    assert data["cost_explorer"] == {"checked": True, "ok": False, "error": "RuntimeError"}


def test_raw_stdout_and_file_are_safe(lake, capsys, tmp_path, monkeypatch):
    # Use an exact week and no scanned bytes so even a plain digit search is unambiguous.
    lake.clients["athena"].get_paginator.return_value.paginate.return_value = []
    lake.alerts = [
        alert("prefix123456789012suffix", 1, 3, rule="private-platform"),
        alert(URI, 2, 4, rule=ARN),
        alert(BUCKET, 3, 5),
    ]
    path = tmp_path / "result.json"
    monkeypatch.setenv("OUT", str(path))
    assert invoke(lake) == 0
    raw = capsys.readouterr().out
    assert raw == path.read_text()
    monkeypatch.setenv("MARKDOWN", "1")
    assert invoke(lake) == 0
    markdown = capsys.readouterr().out
    assert markdown.startswith("## Live evaluation")
    assert raw == path.read_text()
    for output in (raw, markdown):
        assert "[redacted]" in output
        assert not re.search(
            r"arn:|s3://|\d{12}|private-platform|private-raw-example|dedup_values", output, re.I
        )
