"""Offline checks for the sandbox baseline, its permissions and scheduled package."""

import json
import re
import subprocess
import sys
import zipfile
from itertools import count
from unittest.mock import Mock, call

import pytest
import yaml
from botocore.exceptions import ClientError
from test_raw_landing import setting
from test_sandbox_policies import HCL, INPUTS, MODULE, console, resources

from ingestion.sandbox_activity import handler

ROOT = MODULE.parents[2]
NAME = "sec-sandbox-normal-activity"
ACCOUNT = INPUTS["sandbox_account_id"]
LOG_GROUP = f"arn:aws:logs:us-east-1:{ACCOUNT}:log-group:/aws/lambda/{NAME}"
EXPECTED = (
    ("sts", "get_caller_identity", {}, "sts:GetCallerIdentity"),
    ("iam", "get_account_summary", {}, "iam:GetAccountSummary"),
    ("iam", "list_roles", {"MaxItems": 10}, "iam:ListRoles"),
    ("s3", "list_buckets", {}, "s3:ListAllMyBuckets"),
    ("ec2", "describe_regions", {}, "ec2:DescribeRegions"),
    ("ec2", "describe_vpcs", {"MaxResults": 10}, "ec2:DescribeVpcs"),
    ("events", "list_rules", {"Limit": 10}, "events:ListRules"),
    ("lambda", "list_functions", {"MaxItems": 10}, "lambda:ListFunctions"),
)


def evaluate(tmp_path, expression, overrides=None):
    result = console(tmp_path, f"jsonencode({expression})", overrides)
    assert result.returncode == 0 and not result.stderr, result.stderr
    return json.loads(json.loads(result.stdout))


def render_policy(tmp_path, resource_type, attribute):
    body = resources(resource_type)["normal_activity"]
    match = re.search(rf"\b{attribute}\s*=\s*(templatefile\(.*?\n  }}\))", body, re.DOTALL)
    assert match
    expression = match[1].replace("${path.module}", str(MODULE))
    expression = expression.replace(
        "aws_cloudwatch_log_group.normal_activity[0].arn", json.dumps(LOG_GROUP)
    )
    return evaluate(tmp_path, f"jsondecode({expression})")


def test_trust_only_sandbox_lambda(tmp_path):
    assert render_policy(tmp_path, "aws_iam_role", "assume_role_policy") == {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ACCOUNT}},
            }
        ],
    }


def test_execution_policy_matches_golden_and_operations(tmp_path):
    policy = render_policy(tmp_path, "aws_iam_role_policy", "policy")
    assert policy == json.loads((ROOT / "tests/golden/sandbox/normal_activity.json").read_text())
    routine, logs = policy["Statement"]
    assert handler.OPERATIONS == EXPECTED
    actions = [action for *_, action in handler.OPERATIONS if action != "sts:GetCallerIdentity"]
    assert len(set(actions)) == len(actions) == 7
    assert sorted(routine["Action"]) == sorted(actions)
    assert routine["Resource"] == "*"
    assert logs == {
        "Sid": "Logs",
        "Effect": "Allow",
        "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
        "Resource": f"{LOG_GROUP}:log-stream:*",
    }


def params(rule):
    return yaml.safe_load((ROOT / f"detections/rules/{rule}.yaml").read_text())["params"]


def test_async_retries_stay_below_discovery_denial_threshold():
    invoke = resources("aws_lambda_function_event_invoke_config")["normal_activity"]
    retries = re.search(r"^\s*maximum_retry_attempts\s*=\s*(\d+)\s*$", invoke, re.M)
    assert retries
    deniable = sum(action != "sts:GetCallerIdentity" for *_, action in handler.OPERATIONS)
    assert deniable == 7
    assert deniable * (1 + int(retries[1])) < params("discovery_burst")["min_denied"]


def test_activity_stays_below_discovery_and_outside_sensitive_events():
    # Compare CloudTrail event names, including ListBuckets (IAM uses ListAllMyBuckets).
    events = {
        f"{service}.amazonaws.com:{''.join(word.title() for word in method.split('_'))}"
        for service, method, _, _ in handler.OPERATIONS
    }
    assert "s3.amazonaws.com:ListBuckets" in events
    assert len(events) == len(handler.OPERATIONS) == 8
    assert len(handler.OPERATIONS) < params("discovery_burst")["min_distinct_ops"]
    # Also guard the versioned spelling of Lambda's ListFunctions event.
    events.add("lambda.amazonaws.com:ListFunctions20150331")
    assert events.isdisjoint(params("logging_tampering")["events"])
    assert events.isdisjoint(params("unusual_api_call")["sensitive_operations"])


@pytest.fixture
def clients():
    clients = Mock()
    for service, method, _, _ in EXPECTED:
        getattr(getattr(clients, service), method).return_value = {"Account": "private-response"}
    return clients


def assert_calls(clients):
    assert clients.mock_calls == [
        getattr(getattr(call, service), method)(**kwargs) for service, method, kwargs, _ in EXPECTED
    ]


def test_activity_success(clients, caplog):
    result = handler.run_activity(
        client_factory=lambda service: getattr(clients, service),
        monotonic=count(step=0.125).__next__,
    )
    assert_calls(clients)
    assert result == {
        "status": "succeeded",
        "region": "us-east-1",
        "executed": 8,
        "succeeded": 8,
        "duration_ms": 2125,
        "operations": [
            {"service": service, "operation": method, "ok": True, "duration_ms": 125}
            for service, method, _, _ in EXPECTED
        ],
    }
    assert caplog.messages == [json.dumps(result, separators=(",", ":"))]


@pytest.mark.parametrize(
    ("error", "code"),
    [
        (
            ClientError(
                {"Error": {"Code": "AccessDenied", "Message": "private-message"}}, "ListRoles"
            ),
            "AccessDenied",
        ),
        (ClientError({"Error": {"Code": "private-code"}}, "ListRoles"), "ClientError"),
        (ValueError("private-message"), "ValueError"),
    ],
)
def test_failure_finishes_and_redacts(clients, caplog, error, code):
    clients.iam.list_roles.side_effect = error
    with pytest.raises(RuntimeError) as raised:
        handler.run_activity(client_factory=lambda service: getattr(clients, service))
    assert_calls(clients)
    assert "private" not in caplog.text + str(raised.value)
    assert raised.value.__context__ is None
    (message,) = caplog.messages
    summary = json.loads(message)
    assert summary["status"] == "failed"
    assert summary["executed"] == len(summary["operations"]) == 8
    assert summary["succeeded"] == 7
    (failure,) = [op for op in summary["operations"] if not op["ok"]]
    assert failure["operation"] == "list_roles"
    assert failure["error_code"] == code
    assert failure["duration_ms"] >= 0


def test_deadline_skips_remaining_operations_and_logs_summary(monkeypatch, clients, caplog):
    factory = Mock(return_value=clients.sts)
    monkeypatch.setattr(handler.boto3, "client", factory)
    context = Mock()
    context.get_remaining_time_in_millis.side_effect = [12_001, 12_000] + [11_999] * 6

    with pytest.raises(RuntimeError, match="7 sandbox activity operations failed"):
        handler.lambda_handler(None, context)

    factory.assert_called_once()
    assert clients.mock_calls == [call.sts.get_caller_identity()]
    (message,) = caplog.messages
    summary = json.loads(message)
    assert summary["status"] == "failed"
    assert summary["executed"] == len(summary["operations"]) == 8
    assert summary["succeeded"] == 1
    assert summary["operations"][1:] == [
        {
            "service": service,
            "operation": method,
            "ok": False,
            "error_code": "DeadlineExceeded",
            "duration_ms": 0,
        }
        for service, method, _, _ in EXPECTED[1:]
    ]


def test_client_creation_failure_does_not_skip_later_calls(clients, caplog):
    def factory(service):
        if service == "iam":
            raise RuntimeError("private-client-details")
        return getattr(clients, service)

    with pytest.raises(RuntimeError, match="2 sandbox activity operations failed"):
        handler.run_activity(client_factory=factory)
    assert "private" not in caplog.text
    summary = json.loads(caplog.messages[0])
    assert summary["executed"] == 8
    assert summary["succeeded"] == 6
    assert [op["operation"] for op in summary["operations"] if not op["ok"]] == [
        "get_account_summary",
        "list_roles",
    ]
    getattr(clients, "lambda").list_functions.assert_called_once_with(MaxItems=10)


@pytest.mark.parametrize("region", [None, "us-west-2"])
def test_entry_point_configures_clients(monkeypatch, clients, region):
    monkeypatch.delenv("AWS_REGION", raising=False)
    if region:
        monkeypatch.setenv("AWS_REGION", region)
    factory = Mock(side_effect=lambda service, **kw: getattr(clients, service))
    monkeypatch.setattr(handler.boto3, "client", factory)
    result = handler.lambda_handler({"region": "ignored"}, None)
    assert_calls(clients)
    assert result["region"] == (region or "us-east-1")
    assert factory.call_count == len({op[0] for op in EXPECTED})
    for invocation in factory.call_args_list:
        assert invocation.kwargs["region_name"] == result["region"]
        config = invocation.kwargs["config"]
        assert (config.connect_timeout, config.read_timeout) == (2, 3)
        assert config.retries == {"max_attempts": 2, "mode": "standard"}


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("function_name", ""),
        ("function_name", "a" * 56),
        ("function_name", "bad/name"),
        ("schedule_expression", "rate()"),
        ("schedule_expression", "every(15 minutes)"),
        ("schedule_expression", "cron(foo) extra"),
        ("log_retention_days", 0),
        ("log_retention_days", -1),
        ("log_retention_days", 1.5),
        ("log_retention_days", 2),
        ("log_retention_days", 31),
        ("reserved_concurrency", 0),
        ("reserved_concurrency", -1),
        ("reserved_concurrency", 1.5),
    ],
)
def test_rejects_invalid_settings(tmp_path, name, value):
    variable = f"normal_activity_{name}"
    result = console(tmp_path, f"var.{variable}", {variable: value})
    assert "Invalid value for variable" in result.stderr
    assert f"{variable} must be" in result.stderr


def test_defaults_and_overrides(tmp_path):
    defaults = {
        "normal_activity_enabled": True,
        "normal_activity_function_name": NAME,
        "normal_activity_schedule_enabled": True,
        "normal_activity_schedule_expression": "rate(15 minutes)",
        "normal_activity_log_retention_days": 30,
        "normal_activity_reserved_concurrency": None,
    }
    expression = "{" + ",".join(f"{key}=var.{key}" for key in defaults) + "}"
    assert evaluate(tmp_path, expression) == defaults
    overrides = {
        "normal_activity_enabled": False,
        "normal_activity_schedule_enabled": False,
        "normal_activity_function_name": "Az0_" + "-" * 51,
        "normal_activity_schedule_expression": "cron(0 12 * * ? *)",
        "normal_activity_log_retention_days": 1,
        "normal_activity_reserved_concurrency": 1,
    }
    assert evaluate(tmp_path, expression, overrides) == overrides


def test_archive_imports_in_isolation(tmp_path):
    archive = re.search(r'^data "archive_file" "normal_activity" {(.*?)^}', HCL, re.M | re.S)
    assert archive
    body = archive[1]
    setting(body, "count", "var.normal_activity_enabled ? 1 : 0")
    setting(body, "type", '"zip"')
    setting(body, "output_path", '"${path.root}/.build/normal_activity.zip"')
    marker = re.search(r"^  source {(.*?)^  }", body, re.M | re.S)
    files = re.search(r"for_each\s*=\s*(toset\(.*?\))", body, re.S)
    assert marker and files
    setting(body, "filename", "source.value")
    setting(body, "content", 'file("${path.module}/../../../${source.value}")')
    # Evaluate the real fallback expression even when ingestion is a namespace package.
    entry = evaluate(tmp_path, "{" + marker[1].replace("${path.module}", str(MODULE)) + "}")
    path = tmp_path / "normal_activity.zip"
    with zipfile.ZipFile(path, "w") as package:
        package.writestr(entry["filename"], entry["content"])
        for filename in evaluate(tmp_path, files[1]):
            package.write(ROOT / filename, filename)
        assert sorted(package.namelist()) == [
            "ingestion/__init__.py",
            "ingestion/sandbox_activity/__init__.py",
            "ingestion/sandbox_activity/handler.py",
        ]
    script = """
import sys
sys.path.insert(0, sys.argv[1])
from ingestion.sandbox_activity import handler
assert handler.__file__.startswith(sys.argv[1] + "/")
assert callable(handler.lambda_handler)
"""
    subprocess.run(  # noqa: S603 -- isolated interpreter and fixed import script
        [sys.executable, "-I", "-c", script, str(path)], cwd=tmp_path, check=True, timeout=30
    )


def test_function_and_schedule_wiring():
    def activity(kind, scheduled=False):
        name = "normal_activity_schedule" if scheduled else "normal_activity"
        body = resources(kind)[name]
        enabled = "var.normal_activity_enabled"
        if scheduled:
            enabled += " && var.normal_activity_schedule_enabled"
        setting(body, "count", enabled + " ? 1 : 0")
        return body

    group = activity("aws_cloudwatch_log_group")
    setting(group, "name", '"/aws/lambda/${var.normal_activity_function_name}"')
    setting(group, "retention_in_days", "var.normal_activity_log_retention_days")
    setting(activity("aws_iam_role"), "name", "var.normal_activity_function_name")
    policy = activity("aws_iam_role_policy")
    setting(policy, "name", "var.normal_activity_function_name")
    setting(policy, "role", "aws_iam_role.normal_activity[0].id")
    function = activity("aws_lambda_function")
    setting(function, "function_name", "var.normal_activity_function_name")
    setting(function, "role", "aws_iam_role.normal_activity[0].arn")
    setting(function, "handler", '"ingestion.sandbox_activity.handler.lambda_handler"')
    setting(function, "runtime", '"python3.13"')
    setting(function, "architectures", '["arm64"]')
    setting(function, "memory_size", "128")
    setting(function, "timeout", "30")
    setting(function, "reserved_concurrent_executions", "var.normal_activity_reserved_concurrency")
    setting(function, "filename", "data.archive_file.normal_activity[0].output_path")
    setting(
        function, "source_code_hash", "data.archive_file.normal_activity[0].output_base64sha256"
    )
    setting(
        function,
        "depends_on",
        "[aws_iam_role_policy.normal_activity, aws_cloudwatch_log_group.normal_activity]",
    )
    invoke = activity("aws_lambda_function_event_invoke_config")
    setting(invoke, "function_name", "aws_lambda_function.normal_activity[0].function_name")
    setting(invoke, "maximum_retry_attempts", "0")
    setting(invoke, "maximum_event_age_in_seconds", "60")
    rule = activity("aws_cloudwatch_event_rule", scheduled=True)
    setting(rule, "name", '"${var.normal_activity_function_name}-schedule"')
    setting(rule, "schedule_expression", "var.normal_activity_schedule_expression")
    setting(rule, "state", '"ENABLED"')
    permission = activity("aws_lambda_permission", scheduled=True)
    setting(permission, "statement_id", '"AllowNormalActivitySchedule"')
    setting(permission, "action", '"lambda:InvokeFunction"')
    setting(permission, "principal", '"events.amazonaws.com"')
    setting(permission, "function_name", "aws_lambda_function.normal_activity[0].function_name")
    setting(permission, "source_arn", "aws_cloudwatch_event_rule.normal_activity_schedule[0].arn")
    target = activity("aws_cloudwatch_event_target", scheduled=True)
    setting(target, "rule", "aws_cloudwatch_event_rule.normal_activity_schedule[0].name")
    setting(target, "target_id", '"normal-activity"')
    setting(target, "arn", "aws_lambda_function.normal_activity[0].arn")
    setting(target, "maximum_event_age_in_seconds", "300")
    setting(target, "maximum_retry_attempts", "1")
    setting(target, "depends_on", "[aws_lambda_permission.normal_activity_schedule]")
    for output, reference in {
        "function_name": "aws_lambda_function.normal_activity[*].function_name",
        "role_arn": "aws_iam_role.normal_activity[*].arn",
        "schedule_rule_name": "aws_cloudwatch_event_rule.normal_activity_schedule[*].name",
    }.items():
        block = re.search(rf'^output "normal_activity_{output}" {{(.*?)^}}', HCL, re.M | re.S)
        assert block
        setting(block[1], "value", f"one({reference})")
