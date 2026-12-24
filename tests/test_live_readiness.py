"""Offline measurement readiness checks with paginated AWS responses."""

import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from pipeline import detect, merge
from tools import readiness, rule_fixtures

NOW = datetime(2026, 12, 23, 10, tzinfo=UTC)
ACCOUNT = "123456789012"
ARN = f"arn:aws:states:us-east-1:{ACCOUNT}:stateMachine:"
BUCKET = "private-raw-example"


def _pages(client, pages):
    client.get_paginator.return_value.paginate.return_value = pages


@pytest.fixture
def lake(monkeypatch, tmp_path):
    monkeypatch.setattr(detect, "RULES_PATH", tmp_path / "rules.json")
    for key in ("PROFILE", "SANDBOX_PROFILE", "OUT", "MARKDOWN"):
        monkeypatch.delenv(key, raising=False)
    targets = {
        "cycle_state_machine_arn": ARN + "cycle",
        "dbt_state_machine_arn": ARN + "daily",
        "state_table_name": "state",
        "raw_dlq_url": f"https://example.invalid/{ACCOUNT}/dlq",
        "raw_bucket": BUCKET,
        "platform": {"reader_workgroup": "reader"},
        "staged_database_name": "sec_live_staged",
    }
    clients = {key: Mock() for key in ("sfn", "dynamodb", "events", "cloudwatch", "sqs", "athena")}
    cycle = {
        "name": "active",
        "executionArn": ARN + "active",
        "status": "SUCCEEDED",
        "stopDate": NOW - timedelta(minutes=10),
    }
    idle = cycle | {"name": "idle", "executionArn": ARN + "idle", "stopDate": NOW}
    daily = cycle | {"name": "daily", "stopDate": NOW - timedelta(hours=12)}
    detection = {
        "queries": dict.fromkeys(rule_fixtures.load_rules(), "private-query"),
        "skipped": [],
        "evaluation_digest": "private-digest",
    }
    outputs = {
        idle["executionArn"]: {},
        cycle["executionArn"]: {"detect_result": {"value": detection}},
    }

    def executions(**kwargs):
        if kwargs["stateMachineArn"] == targets["cycle_state_machine_arn"]:
            assert kwargs["statusFilter"] == "SUCCEEDED"
            assert kwargs["PaginationConfig"]["MaxItems"] == 25
            return [{"executions": [idle]}, {"executions": [cycle]}]
        assert kwargs["stateMachineArn"] == targets["dbt_state_machine_arn"]
        return [{"executions": [{"status": "RUNNING"}, daily]}]

    sfn = clients["sfn"]
    sfn.get_paginator.return_value.paginate.side_effect = executions
    sfn.describe_execution.side_effect = lambda **kw: {
        "output": json.dumps(outputs[kw["executionArn"]])
    }
    state = {"obs_build_status": "ready", "obs_built_through": "2026-12-22"}
    clients["dynamodb"].Table.return_value.get_item.return_value = {"Item": state}
    attrs = {"ApproximateNumberOfMessages": "0", "ApproximateNumberOfMessagesNotVisible": "0"}
    clients["sqs"].get_queue_attributes.return_value = {"Attributes": attrs}
    alarm = {"AlarmName": "sec-live-errors", "StateValue": "OK", "AlarmArn": ARN}
    _pages(clients["cloudwatch"], [{}, {"MetricAlarms": [alarm]}])
    rules = [
        {"Name": f"sec-live-{task}-schedule", "State": "ENABLED", "Arn": ARN}
        for task in ("cycle", "daily-dbt", "geoip-refresh", "iam-snapshot")
    ]
    _pages(clients["events"], [{"Rules": rules[:1]}, {"Rules": rules[1:]}])
    athena = clients["athena"]
    athena.start_query_execution.return_value = {"QueryExecutionId": "private-query"}
    athena.get_query_execution.return_value = {"QueryExecution": {"Status": {"State": "SUCCEEDED"}}}
    count = {"VarCharValue": "7"}
    row = {
        "Data": [
            count,
            {"VarCharValue": "2026-12-23 01:00:00"},
            {"VarCharValue": "2026-12-23 09:00:00"},
        ]
    }
    _pages(athena, [{"ResultSet": {"Rows": [{}, row]}}])

    def run(command, **kwargs):
        assert command[0] == "terraform" and command[-2:] == ["output", "-json"]
        return SimpleNamespace(stdout=json.dumps({k: {"value": v} for k, v in targets.items()}))

    factory = Mock(return_value=clients)

    def cli(*args, env="security-live"):
        return readiness.main(
            ["--env", env, *args], run=run, clients_factory=factory, now=lambda: NOW
        )

    return SimpleNamespace(
        cli=cli,
        factory=factory,
        targets=targets,
        clients=clients,
        cycle=cycle,
        daily=daily,
        detection=detection,
        outputs=outputs,
        state=state,
        attrs=attrs,
        alarm=alarm,
        rules=rules,
        count=count,
    )


def test_ready_walks_past_idle_and_sanitizes(lake, capsys):
    assert lake.cli() == 0
    raw = capsys.readouterr().out
    for sensitive in (ACCOUNT, "arn:", BUCKET, "private-query", "private-digest"):
        assert sensitive not in raw
    report = json.loads(raw)
    assert report["ready"] and report["measurement_started_at"] == NOW.isoformat()
    checks = report["checks"]
    assert len(checks) == 6 and all(check["ok"] for check in checks.values())
    active = checks["rules_active"]
    assert active["freshness_enforced"] is True
    assert checks["daily_dbt"]["freshness_enforced"] is True
    assert active["rules_source"] == "repo_yaml"
    assert active["execution_name"] == "active" and active["age_minutes"] == 10
    assert active["enabled_rule_count"] == len(active["executed_rules"]) == 8
    assert active["missing_rules"] == active["skipped_rules"] == []
    assert checks["schedules"]["sandbox_schedule"] == {"checked": False}
    assert checks["sandbox_activity"]["row_count"] == 7
    lake.clients["dynamodb"].Table.return_value.get_item.assert_called_once_with(
        Key=merge.STATE_KEY, ConsistentRead=True
    )
    query = lake.clients["athena"].start_query_execution.call_args.kwargs
    assert query["WorkGroup"] == "reader"
    assert '"sec_live_staged"."api_activity"' in query["QueryString"]
    assert "interval '24' hour" in query["QueryString"]
    assert "%sec-sandbox-normal-activity%" in query["QueryString"]


@pytest.mark.parametrize(
    "check,field,key,value",
    [
        ("rules_active", "detection", "skipped", ["unusual_api_call"]),
        ("rules_active", "cycle", "stopDate", NOW - timedelta(minutes=61)),
        ("obs_freshness", "state", "obs_built_through", "2026-12-21"),
        ("obs_freshness", "state", "obs_built_through", "2026-12-32"),
        ("obs_freshness", "state", "obs_build_status", "building"),
        ("daily_dbt", "daily", "status", "FAILED"),
        ("daily_dbt", "daily", "stopDate", NOW - timedelta(hours=37)),
        ("dlq_and_alarms", "attrs", "ApproximateNumberOfMessages", "1"),
        ("dlq_and_alarms", "attrs", "ApproximateNumberOfMessagesNotVisible", "1"),
        ("dlq_and_alarms", "alarm", "StateValue", "ALARM"),
        ("sandbox_activity", "count", "VarCharValue", "0"),
    ],
)
def test_blockers(lake, capsys, check, field, key, value):
    getattr(lake, field)[key] = value
    assert lake.cli() == 1
    report = json.loads(capsys.readouterr().out)
    assert not report["ready"] and report["measurement_started_at"] is None
    assert [name for name, result in report["checks"].items() if not result["ok"]] == [check]
    assert "error" not in report["checks"][check]


@pytest.mark.parametrize("key,value", [("State", "DISABLED"), ("Name", "other")])
def test_required_schedule(lake, capsys, key, value):
    lake.rules[3][key] = value
    assert lake.cli() == 1
    assert not json.loads(capsys.readouterr().out)["checks"]["schedules"]["ok"]


def test_packaged_loader_and_missing_rule(lake, capsys, tmp_path, monkeypatch):
    path = tmp_path / "rules.json"
    path.write_text(json.dumps(list(rule_fixtures.load_rules().values())))
    monkeypatch.setattr(detect, "RULES_PATH", path)
    loader = Mock(wraps=detect.load_rules)
    monkeypatch.setattr(detect, "load_rules", loader)
    lake.detection["queries"].pop("unusual_api_call")
    lake.outputs[lake.cycle["executionArn"]] = {"detect": lake.detection}
    assert lake.cli() == 1
    loader.assert_called_once_with(path)
    active = json.loads(capsys.readouterr().out)["checks"]["rules_active"]
    assert active["rules_source"] == "packaged"
    assert active["missing_rules"] == ["unusual_api_call"]


def test_markdown_json_file_and_queue_fallback(lake, tmp_path, capsys):
    lake.targets.pop("raw_dlq_url")
    lake.clients["sqs"].get_queue_url.return_value = {"QueueUrl": "https://example.invalid/dlq"}
    lake.alarm["AlarmName"] = f"sec-live-{BUCKET}"
    lake.daily["name"] = ACCOUNT
    lake.cycle["name"] = ARN
    path = tmp_path / "capture" / "report.json"
    assert lake.cli("--markdown", "--out", str(path)) == 0
    lake.clients["sqs"].get_queue_url.assert_called_once_with(QueueName="sec-live-raw-objects-dlq")
    markdown = capsys.readouterr().out
    assert "# security-live" in markdown and "rules_active" in markdown
    assert json.loads(path.read_text())["ready"]
    for sensitive in (ACCOUNT, "arn:", BUCKET):
        assert sensitive not in markdown + path.read_text()


@pytest.mark.parametrize("ahead,ok", [(30, True), (120, True), (180, False)])
def test_execution_clock_skew(lake, capsys, ahead, ok):
    lake.cycle["stopDate"] = lake.daily["stopDate"] = NOW + timedelta(seconds=ahead)
    assert lake.cli() == (0 if ok else 1)
    checks = json.loads(capsys.readouterr().out)["checks"]
    assert checks["rules_active"]["ok"] is ok
    assert checks["daily_dbt"]["ok"] is ok


def test_replay_accepts_stale_runs_but_requires_success_and_complete_rules(lake, capsys):
    lake.cycle["stopDate"] = lake.daily["stopDate"] = NOW - timedelta(days=2)
    assert lake.cli(env="security-replay") == 0
    checks = json.loads(capsys.readouterr().out)["checks"]
    assert checks["rules_active"]["freshness_enforced"] is False
    assert checks["daily_dbt"]["freshness_enforced"] is False
    assert checks["rules_active"]["age_minutes"] == 2880
    assert checks["daily_dbt"]["age_hours"] == 48
    assert checks["schedules"] == {"ok": True, "skipped": True}
    lake.clients["events"].get_paginator.assert_not_called()

    lake.detection["skipped"] = ["unusual_api_call"]
    lake.daily["status"] = "FAILED"
    assert lake.cli(env="security-replay") == 1
    checks = json.loads(capsys.readouterr().out)["checks"]
    assert not checks["rules_active"]["ok"] and not checks["daily_dbt"]["ok"]


def test_replay_skips_activity_unless_required(lake, capsys):
    assert lake.cli(env="security-replay") == 0
    assert json.loads(capsys.readouterr().out)["checks"]["sandbox_activity"] == {
        "ok": True,
        "skipped": True,
    }
    lake.clients["athena"].start_query_execution.assert_not_called()
    assert lake.cli("--require-sandbox", env="security-replay") == 1
    checks = json.loads(capsys.readouterr().out)["checks"]
    assert checks["schedules"]["ok"] is False
    assert checks["schedules"]["sandbox_schedule"] == {"checked": False}
    assert checks["sandbox_activity"]["row_count"] == 7


def test_optional_sandbox_schedule_and_profiles(lake, capsys):
    events = Mock()
    lake.clients["sandbox_events"] = events
    rule = {"Name": "sec-sandbox-normal-activity-schedule", "State": "ENABLED"}
    _pages(events, [{"Rules": [rule]}])
    assert lake.cli("--profile", "main", "--sandbox-profile", "sandbox") == 0
    lake.factory.assert_called_once_with("main", "sandbox")
    assert json.loads(capsys.readouterr().out)["checks"]["schedules"]["sandbox_schedule"]["checked"]
    rule["State"] = "DISABLED"
    assert lake.cli() == 1
    assert not json.loads(capsys.readouterr().out)["checks"]["schedules"]["ok"]


def test_age_overrides_and_sanitized_service_error(lake, capsys):
    lake.clients["sqs"].get_queue_attributes.side_effect = RuntimeError(ARN + BUCKET)
    assert lake.cli("--max-cycle-age-minutes", "9", "--max-dbt-age-hours", "11") == 1
    raw = capsys.readouterr().out
    assert ARN not in raw and BUCKET not in raw
    checks = json.loads(raw)["checks"]
    assert checks["dlq_and_alarms"]["error"] == "RuntimeError"
    assert not checks["rules_active"]["ok"] and not checks["daily_dbt"]["ok"]


@pytest.mark.parametrize("env", ["security-live", "security-replay"])
def test_no_active_cycle_or_terminal_dbt_fails_closed(lake, capsys, env):
    lake.outputs[lake.cycle["executionArn"]]["decision_result"] = {"value": {"skip": True}}
    lake.daily["status"] = "RUNNING"
    assert lake.cli(env=env) == 1
    checks = json.loads(capsys.readouterr().out)["checks"]
    assert checks["rules_active"]["execution_name"] is None
    assert len(checks["rules_active"]["missing_rules"]) == 8
    assert checks["daily_dbt"]["status"] is None
    assert not checks["daily_dbt"]["ok"]


def test_replay_sandbox_profile_only_checks_schedule(lake, capsys):
    events = Mock()
    lake.clients["sandbox_events"] = events
    _pages(events, [{"Rules": []}])
    assert lake.cli("--sandbox-profile", "sandbox", env="security-replay") == 1
    checks = json.loads(capsys.readouterr().out)["checks"]
    assert checks["schedules"]["sandbox_schedule"]["state"] == "MISSING"
    assert checks["sandbox_activity"]["skipped"]
