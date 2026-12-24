"""Frozen cycle IAM, rendered ASL, Terraform bindings and host CLI proofs."""

import json
import re
import subprocess
import sys
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_merge_infra import ACCOUNT, BINDINGS
from test_raw_landing import render_binding, setting
from test_sec_lake_policies import LAKE, LAKE_HCL, LIVE_HCL, ROOT, resources

from pipeline import cycle
from tools import cycle as cli

MACHINE = f"arn:aws:states:us-east-1:{ACCOUNT}:stateMachine:sec-live-cycle"
FUNCTION = f"arn:aws:lambda:us-east-1:{ACCOUNT}:function:sec-live-"
CYCLE_BINDINGS = BINDINGS | {
    "local.cycle_metric_namespace": "SecurityEventLake/sec-live",
    (
        '"arn:aws:states:${data.aws_region.current.region}:'
        '${data.aws_caller_identity.current.account_id}:execution:${local.cycle_name}:*"'
    ): f"arn:aws:states:us-east-1:{ACCOUNT}:execution:sec-live-cycle:*",
    (
        '"arn:aws:events:${data.aws_region.current.region}:'
        "${data.aws_caller_identity.current.account_id}:rule/"
        '${var.name_prefix}-${var.env}-cycle-failed"'
    ): f"arn:aws:events:us-east-1:{ACCOUNT}:rule/sec-live-cycle-failed",
    "local.cycle_arn": MACHINE,
    "aws_lambda_function.cycle[0].arn": FUNCTION + "cycle",
    "aws_lambda_function.merge[0].arn": FUNCTION + "merge",
    "aws_lambda_function.detect[0].arn": FUNCTION + "detect",
    "aws_lambda_function.alerts[0].arn": FUNCTION + "alerts",
    "aws_lambda_function.project[0].arn": FUNCTION + "project",
    "aws_lambda_function.maintain[0].arn": FUNCTION + "maintain",
    "aws_lambda_function.cycle_start[0].arn": FUNCTION + "cycle-start",
    "data.aws_caller_identity.current.account_id": ACCOUNT,
    **{
        f"aws_cloudwatch_log_group.{name}[0].arn": (
            f"arn:aws:logs:us-east-1:{ACCOUNT}:log-group:/aws/lambda/sec-live-{suffix}"
        )
        for name, suffix in [("cycle", "cycle"), ("cycle_start", "cycle-start")]
    },
}


@pytest.mark.parametrize("name", ["cycle", "cycle_start", "cycle_machine"])
def test_exact_frozen_execution_policies(tmp_path, name):
    actual = render_binding(tmp_path, "aws_iam_role_policy", name, "policy", CYCLE_BINDINGS)
    expected = json.loads((ROOT / f"tests/golden/cycle/{name}.json").read_text())
    assert actual == expected
    setting(resources("aws_iam_role_policy")[name], "role", f"aws_iam_role.{name}[0].id")
    assert "managed_policy_arns" not in resources("aws_iam_role")[name]
    for kind in ["aws_iam_role_policy_attachment", "aws_iam_policy_attachment"]:
        assert not resources(kind)


@pytest.mark.parametrize("name", ["cycle", "cycle_start", "cycle_machine"])
def test_exact_frozen_trust_policies(tmp_path, name):
    actual = render_binding(tmp_path, "aws_iam_role", name, "assume_role_policy", CYCLE_BINDINGS)
    expected = json.loads((ROOT / f"tests/golden/cycle/{name}_trust.json").read_text())
    assert actual == expected


@pytest.mark.parametrize("enabled", [False, True])
def test_exact_ops_topic_permissions_with_and_without_cycle(tmp_path, enabled):
    policy = render_binding(
        tmp_path,
        "aws_sns_topic_policy",
        "ops",
        "policy",
        CYCLE_BINDINGS | {"var.enable_merge": enabled},
    )
    expected = json.loads((ROOT / "tests/golden/cycle/ops_topic.json").read_text())
    if not enabled:
        expected["Statement"] = expected["Statement"][1:]
    assert policy == expected
    statements = {row["Sid"]: row for row in policy["Statement"]}
    if enabled:
        assert statements["CycleFailurePublish"]["Condition"] == {
            "ArnEquals": {
                "aws:SourceArn": f"arn:aws:events:us-east-1:{ACCOUNT}:rule/sec-live-cycle-failed"
            }
        }
    else:
        assert "CycleFailurePublish" not in statements


@pytest.fixture
def definition(tmp_path):
    return render_binding(tmp_path, "aws_sfn_state_machine", "cycle", "definition", CYCLE_BINDINGS)


def test_standard_workflow_exact_tasks_retries_payloads_and_placeholders(definition):
    assert set(definition) == {"StartAt", "States"}
    assert definition["StartAt"] == "Guard"
    setting(resources("aws_sfn_state_machine")["cycle"], "type", '"STANDARD"')
    setting(
        resources("aws_sfn_state_machine")["cycle"], "role_arn", "aws_iam_role.cycle_machine[0].arn"
    )
    states = definition["States"]
    assert set(states) == {
        "Guard",
        "Proceed?",
        "Busy",
        "Merge",
        "Decide",
        "Skip?",
        "Detect",
        "Reconcile",
        "AssignAlerts",
        "Project",
        "Maintain?",
        "Maintain",
        "Notify",
        "MarkSuccess",
    }
    assert states["Maintain?"]["Choices"] == [
        {
            "Or": [
                {"Variable": "$.decision_result.value.maintain", "BooleanEquals": True},
                {
                    "And": [
                        {"Variable": "$.maintain", "IsPresent": True},
                        {"Variable": "$.maintain", "BooleanEquals": True},
                    ]
                },
            ],
            "Next": "Maintain",
        }
    ]
    assert states["Busy"] == {"Type": "Succeed"}
    assert states["MarkSuccess"]["End"] is True
    tasks = {name: task for name, task in states.items() if task["Type"] == "Task"}
    assert set(tasks) == {
        "Guard",
        "Merge",
        "Decide",
        "Detect",
        "Reconcile",
        "AssignAlerts",
        "Project",
        "Maintain",
        "Notify",
        "MarkSuccess",
    }
    common = {
        "slot.$": "$.slot",
        "execution_arn.$": "$$.Execution.Id",
        "started_at.$": "$$.Execution.StartTime",
    }
    payloads = {
        "Guard": common | {"step": "guard"},
        "Merge": {},
        "Decide": common
        | {"step": "decide", "guard.$": "$.guard_result.value", "merge.$": "$.merge_result.value"},
        "Detect": common | {"step": "detect"},
        "Reconcile": common | {"step": "reconcile", "detect.$": "$.detect_result.value"},
        "AssignAlerts": common | {"step": "assign_alerts"},
        "Maintain": common | {"step": "maintain", "options.$": "$$.Execution.Input"},
        "Project": common | {"step": "project"},
        "Notify": common | {"step": "notify"},
        "MarkSuccess": common
        | {
            "step": "mark_success",
            "merge.$": "$.merge_result.value",
            "decision.$": "$.decision_result.value",
        },
    }
    paths = {
        "Guard": "$.guard_result",
        "Merge": "$.merge_result",
        "Decide": "$.decision_result",
        "Detect": "$.detect_result",
        "Reconcile": "$.reconcile_result",
        "AssignAlerts": "$.assign_result",
        "Project": "$.project_result",
        "Maintain": "$.maintain_result",
        "Notify": "$.notify_result",
        "MarkSuccess": "$.success",
    }
    for name, task in tasks.items():
        assert task["Resource"] == "arn:aws:states:::lambda:invoke"
        assert task["Parameters"] == {
            "FunctionName": FUNCTION
            + {
                "Merge": "merge",
                "Detect": "detect",
                "Reconcile": "detect",
                "AssignAlerts": "alerts",
                "Project": "project",
                "Maintain": "maintain",
                "Notify": "alerts",
            }.get(name, "cycle"),
            "Payload": payloads[name],
        }
        assert task["ResultSelector"] == {"value.$": "$.Payload"}
        assert task["ResultPath"] == paths[name]
        if name == "Maintain":
            assert task["Catch"] == [
                {"ErrorEquals": ["States.ALL"], "ResultPath": "$.maintain_error", "Next": "Notify"}
            ]
        else:
            assert "Catch" not in task
        expected_retries = [
            {
                "ErrorEquals": [
                    "Lambda.ServiceException",
                    "Lambda.AWSLambdaException",
                    "Lambda.SdkClientException",
                    "Lambda.TooManyRequestsException",
                ],
                "IntervalSeconds": 2,
                "BackoffRate": 2,
                "MaxAttempts": 6,
            }
        ]
        if name in {
            "Merge",
            "Project",
            "Maintain",
        }:  # reserved concurrency 1: outlast a running call
            expected_retries[0]["ErrorEquals"].remove("Lambda.TooManyRequestsException")
            expected_retries.append(
                {
                    "ErrorEquals": ["Lambda.TooManyRequestsException"],
                    "IntervalSeconds": 10,
                    "BackoffRate": 1.5,
                    "MaxAttempts": 8,
                }
            )
            throttling = task["Retry"][1]
            budget = sum(
                throttling["IntervalSeconds"] * throttling["BackoffRate"] ** attempt
                for attempt in range(throttling["MaxAttempts"])
            )
            assert budget > int(
                re.search(r"timeout\s*=\s*(\d+)", resources("aws_lambda_function")[name.lower()])[1]
            )
        assert task["Retry"] == expected_retries


def matches_choice(data, choice):
    if "Or" in choice:
        return any(matches_choice(data, rule) for rule in choice["Or"])
    if "And" in choice:
        return all(matches_choice(data, rule) for rule in choice["And"])
    if "IsPresent" in choice:
        return (choice["Variable"].removeprefix("$.") in data) == choice["IsPresent"]
    return read_path(data, choice["Variable"]) == choice["BooleanEquals"]


def read_path(data, path):
    for segment in path.removeprefix("$.").split("."):
        data = data[segment]
    return data


@pytest.mark.parametrize(
    "busy,skip,hourly,maintain_fails",
    [
        (True, False, False, False),
        (False, False, False, False),
        (False, False, True, False),
        (False, True, False, False),
        (False, True, True, False),
        pytest.param(False, False, True, True, id="maintain-failure"),
    ],
)
def test_rendered_state_paths_preserve_data_and_order(
    definition, busy, skip, hourly, maintain_fails
):
    # Walk the actual ASL choice/result paths and evaluate the real pure decision.
    data = {
        "slot": "2026-12-13T14:00:00Z" if hourly else "2026-12-13T14:05:00Z",
        "trigger": "schedule",
    }
    name, visited = definition["StartAt"], []
    while True:
        visited.append(name)
        task = definition["States"][name]
        if task["Type"] == "Choice":
            name = next(
                (choice["Next"] for choice in task["Choices"] if matches_choice(data, choice)),
                task["Default"],
            )
            continue
        if name == "Guard":
            value = {
                "proceed": not busy,
                "previous_succeeded": True,
                "last_full_eval_at": "2026-12-13T13:55:00Z",
            }
        elif name == "Merge":
            value = {"rows_out": 0 if skip else 1}
        elif name == "Decide":
            value = cycle.decide(
                {
                    "slot": data["slot"],
                    "merge": data["merge_result"]["value"],
                    "guard": data["guard_result"]["value"],
                }
            )
        elif name == "Detect":
            value = {
                "queries": {"fixture_rule": "query-1"},
                "skipped": [],
                "evaluation_digest": "d",
            }
        elif name == "Reconcile":
            assert data["detect_result"]["value"]["queries"] == {"fixture_rule": "query-1"}
            assert data["detect_result"]["value"]["evaluation_digest"] == "d"
            value = {"rules": {}}
        elif name == "AssignAlerts":
            value = {"assigned": 0}
        elif name == "Maintain":
            if maintain_fails:
                catch = task["Catch"][0]
                data[catch["ResultPath"].removeprefix("$.")] = {"Error": "MaintenanceFailure"}
                name = catch["Next"]
                continue
            value = {"tables_maintained": 6}
        elif name == "Notify":
            value = {"sent": 0}
        elif name == "MarkSuccess":
            if maintain_fails:
                assert data["maintain_error"]["Error"] == "MaintenanceFailure"
                assert "maintain_result" not in data
                assert data["notify_result"]["value"] == {"sent": 0}
            assert data["decision_result"]["value"]["detection_ran"] is not skip
            value = {"status": "succeeded"}
        if task["Type"] == "Task":
            data[task["ResultPath"].removeprefix("$.")] = {"value": value}
        if task.get("End") or task["Type"] == "Succeed":
            break
        name = task["Next"]
    expected = ["Guard", "Proceed?"]
    if busy:
        expected += ["Busy"]
    else:
        expected += ["Merge", "Decide", "Skip?"]
        if not skip:
            expected += ["Detect", "Reconcile"]
        # AssignAlerts runs on skipped cycles too, so flagged work never waits for
        # the next full evaluation (Codex ALERT-102).
        expected += ["AssignAlerts", "Project"]
        expected += ["Maintain?"]
        if hourly:
            expected += ["Maintain"]
        expected += ["Notify", "MarkSuccess"]
    assert visited == expected
    assert data["trigger"] == "schedule"


def test_all_cycle_resources_are_gated_and_only_live_enables_schedule():
    cycle_hcl = (LAKE / "cycle.tf").read_text()
    blocks = re.findall(
        r'^(?:resource|data) "([^"]+)" "([^"]+)" {\n(.*?)^}', cycle_hcl, re.M | re.S
    )
    assert len(blocks) == 18
    for kind, _name, body in blocks:
        condition = (
            "var.enable_merge && var.cycle_schedule_enabled ? 1 : 0"
            if (kind, _name)
            in {
                ("aws_cloudwatch_event_rule", "cycle_schedule"),
                ("aws_cloudwatch_event_target", "cycle_schedule"),
                ("aws_lambda_permission", "cycle_schedule"),
                ("aws_cloudwatch_metric_alarm", "cycle_no_success"),
            }
            else "var.enable_merge ? 1 : 0"
        )
        setting(body, "count", condition)
    var = re.search(r'variable "cycle_schedule_enabled" {(.*?)\n}', LAKE_HCL, re.S)[1]
    setting(var, "type", "bool")
    setting(var, "default", "false")
    setting(LIVE_HCL, "cycle_schedule_enabled", "true")
    setting(
        (ROOT / "infra/envs/security-replay/main.tf").read_text(), "cycle_schedule_enabled", "false"
    )
    for env in ["sandbox", "management"]:
        assert "cycle_schedule_enabled" not in (ROOT / f"infra/envs/{env}/main.tf").read_text()
    for hcl, expected in [
        (LAKE_HCL, "one(aws_lambda_function.cycle_start[*].function_name)"),
        (LIVE_HCL, "module.sec_lake.cycle_start_function_name"),
    ]:
        block = re.search(r'^output "cycle_start_function_name" {(.*?)^}', hcl, re.M | re.S)[1]
        setting(block, "value", expected)


def test_lambda_settings_and_derived_fence_age():
    for name, handler in [("cycle", "lambda_handler"), ("cycle_start", "start_handler")]:
        body = resources("aws_lambda_function")[name]
        for key, value in {
            "handler": f'"pipeline.cycle.{handler}"',
            "runtime": '"python3.13"',
            "architectures": '["arm64"]',
            "timeout": "300",
            "memory_size": "256",
            "role": f"aws_iam_role.{name}[0].arn",
            "filename": "data.archive_file.cycle[0].output_path",
            "source_code_hash": "data.archive_file.cycle[0].output_base64sha256",
            "STATE_MACHINE_ARN": "local.cycle_arn",
        }.items():
            setting(body, key, value)
        setting(
            resources("aws_cloudwatch_log_group")[name],
            "retention_in_days",
            "var.normaliser_log_retention_days",
        )
    for key, value in {
        "ORPHAN_AGE_SECONDS": "tostring(aws_lambda_function.merge[0].timeout + 60)",
        "FENCE_LOOKBACK_SECONDS": '"7200"',
        "WORKGROUP": "var.writer_workgroup",
        "RUN_LOG_TABLE": "var.run_log_table",
        "STATE_TABLE": "aws_dynamodb_table.state[0].name",
        "METRIC_NAMESPACE": "local.cycle_metric_namespace",
    }.items():
        setting(resources("aws_lambda_function")["cycle"], key, value)


def test_schedule_target_and_alarm_contract():
    rule = resources("aws_cloudwatch_event_rule")["cycle_schedule"]
    setting(rule, "schedule_expression", '"rate(5 minutes)"')
    assert "event_pattern" not in rule
    target = resources("aws_cloudwatch_event_target")["cycle_schedule"]
    for key, value in {
        "rule": "aws_cloudwatch_event_rule.cycle_schedule[0].name",
        "arn": "aws_lambda_function.cycle_start[0].arn",
        "time": '"$.time"',
        "maximum_event_age_in_seconds": "300",
        "maximum_retry_attempts": "3",
    }.items():
        setting(target, key, value)
    # The transformer must deliver exactly the starter's documented input shape.
    template = re.search(r"input_template\s*=\s*(\".*\")\s*$", target, re.M)[1]
    assert json.loads(json.loads(template).replace("<time>", '"2026-12-13T14:55:47Z"')) == {
        "scheduled_time": "2026-12-13T14:55:47Z"
    }
    name, _ = cycle.start_input({"scheduled_time": "2026-12-13T14:55:47Z"}, lambda: None)
    assert name == "slot-20261213T1455Z"
    permission = resources("aws_lambda_permission")["cycle_schedule"]
    for key, value in {
        "action": '"lambda:InvokeFunction"',
        "function_name": "aws_lambda_function.cycle_start[0].function_name",
        "principal": '"events.amazonaws.com"',
        "source_arn": "aws_cloudwatch_event_rule.cycle_schedule[0].arn",
    }.items():
        setting(permission, key, value)
    # EventBridge Scheduler did not substitute its scheduled-time attribute (live, 2026-12-13).
    assert not resources("aws_scheduler_schedule")
    assert not resources("aws_scheduler_schedule_group")
    alarm = resources("aws_cloudwatch_metric_alarm")["cycle_no_success"]
    for key, value in {
        "namespace": "local.cycle_metric_namespace",
        "metric_name": '"CycleSucceeded"',
        "statistic": '"Sum"',
        "period": "1200",
        "evaluation_periods": "1",
        "threshold": "1",
        "comparison_operator": '"LessThanThreshold"',
        "treat_missing_data": '"breaching"',
        "alarm_actions": "[aws_sns_topic.ops.arn]",
    }.items():
        setting(alarm, key, value)
    assert "dimensions" not in alarm
    setting(LAKE_HCL, "cycle_metric_namespace", '"SecurityEventLake/${var.name_prefix}-${var.env}"')


def test_failure_rule_and_transformer_only_send_identifiers():
    rule = resources("aws_cloudwatch_event_rule")["cycle_failed"]
    setting(rule, "source", '["aws.states"]')
    setting(rule, '"detail-type"', '["Step Functions Execution Status Change"]')
    setting(rule, "stateMachineArn", "[aws_sfn_state_machine.cycle[0].arn]")
    setting(rule, "status", '["FAILED", "TIMED_OUT", "ABORTED"]')
    target = resources("aws_cloudwatch_event_target")["cycle_failed"]
    setting(target, "arn", "aws_sns_topic.ops.arn")
    setting(target, "rule", "aws_cloudwatch_event_rule.cycle_failed[0].name")
    paths = re.search(r"input_paths\s*=\s*{(.*?)\n    }", target, re.S)[1]
    assert dict(re.findall(r'(\w+)\s*=\s*"([^"]+)"', paths)) == {
        "name": "$.detail.name",
        "status": "$.detail.status",
    }
    template = json.loads(re.search(r"input_template\s*=\s*(.+)", target)[1])
    output = json.loads(
        template.replace("<name>", '"slot-test"')
        .replace("<status>", '"FAILED"')
        .replace("${local.cycle_name}", "sec-live-cycle")
    )
    assert output == {
        "execution_name": "slot-test",
        "status": "FAILED",
        "state_machine_name": "sec-live-cycle",
    }


def test_cycle_archive_explicit_sources_import_both_handlers_without_dependencies(tmp_path):
    body = re.search(r'^data "archive_file" "cycle" {(.*?)^}', LAKE_HCL, re.M | re.S)[1]
    paths = json.loads(re.search(r"for_each\s*=\s*toset\((\[.*?\])\)", body)[1])
    assert set(paths) == {
        "pipeline/__init__.py",
        "pipeline/cycle.py",
        "pipeline/merge.py",
        "pipeline/merge_sql.py",
        "ingestion/normaliser/schemas.json",
    }
    with zipfile.ZipFile(tmp_path / "cycle.zip", "w") as package:
        for path in paths:
            package.write(ROOT / path, path)
        package.extractall(tmp_path / "lambda")
    result = subprocess.run(  # noqa: S603 -- fixed offline interpreter and code
        [
            sys.executable,
            "-S",
            "-c",
            "from pipeline.cycle import start_handler, lambda_handler; print('ok')",
        ],
        cwd=tmp_path / "lambda",
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "ok"


def cli_runner(
    *,
    function="sec-live-cycle-start",
    metadata='{"StatusCode":200}',
    payload='{"started":true,"name":"manual-20261213T140537Z"}',
    missing=None,
):
    calls = []

    def run(args, **kwargs):
        calls.append(args)
        assert kwargs == {"check": True, "capture_output": True, "text": True}
        if args[0] == missing:
            raise FileNotFoundError(2, "No such file or directory", missing)
        if args[0] == "terraform":
            assert args[-1] == "cycle_start_function_name"
            return SimpleNamespace(stdout=function)
        assert args[:3] == ["aws", "lambda", "invoke"]
        assert json.loads(args[args.index("--payload") + 1]) == {"manual": True}
        Path(args[-1]).write_text(payload)
        return SimpleNamespace(stdout=metadata)

    return run, calls


@pytest.mark.parametrize(
    "result",
    [
        {"started": True, "name": "manual-20261213T140537Z"},
        {"started": False, "reason": "duplicate", "name": "manual-20261213T140537Z"},
    ],
)
def test_manual_cli_prints_only_small_result(result, capsys):
    run, calls = cli_runner(payload=json.dumps(result))
    assert cli.invoke("security-live", run=run) == 0
    assert len(calls) == 2
    output = capsys.readouterr()
    assert json.loads(output.out) == result and output.err == ""
    makefile = (ROOT / "Makefile").read_text()
    assert "cycle:\n\t@uv run --no-sync python -m tools.cycle" in makefile
    assert "cycle: export ENV := $(ENV)" in makefile
    assert 'echo "make cycle ENV=<security-live|security-replay>' in makefile


@pytest.mark.parametrize(
    "kwargs",
    [
        {"missing": "terraform"},
        {"missing": "aws"},
        {"metadata": "invalid JSON"},
        {"metadata": "[]"},
        {"metadata": '{"StatusCode":202}'},
        {"metadata": '{"StatusCode":200,"FunctionError":"Unhandled"}'},
        {"payload": "invalid JSON"},
        {"payload": "[]"},
        {"payload": "{}"},
        {"payload": '{"started":true,"name":123}'},
        {"payload": '{"started":false,"reason":"duplicate"}'},
        {"payload": '{"started":false,"reason":"duplicate","name":"slot-20261213T1405Z"}'},
        {"function": ""},
        {"function": "bad output\nnot a name"},
    ],
)
def test_cli_missing_tools_and_bad_outputs_fail_cleanly(kwargs, monkeypatch, capsys):
    run, _ = cli_runner(**kwargs)
    invoke = cli.invoke
    monkeypatch.setattr(cli, "invoke", lambda env: invoke(env, run=run))
    monkeypatch.setenv("ENV", "security-live")
    assert cli.main() == 1
    output = capsys.readouterr()
    assert not output.out
    assert "cycle invocation failed:" in output.err and "Traceback" not in output.err


@pytest.mark.parametrize("env", ["", "management", "sandbox", "../security-live"])
def test_cli_invalid_environment_never_calls_tools(env):
    run, calls = cli_runner()
    with pytest.raises(ValueError, match="ENV=security-live or ENV=security-replay"):
        cli.invoke(env, run=run)
    assert not calls


def test_cli_accepts_security_replay():
    run, calls = cli_runner()
    assert cli.invoke("security-replay", run=run) == 0
    assert "security-replay" in calls[0][1]
