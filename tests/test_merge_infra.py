"""Frozen offline permissions and configuration contract for issue #16."""

import json
import re
import subprocess
import sys
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_raw_landing import render_binding, setting
from test_sec_lake_policies import LAKE, LAKE_HCL, LIVE_HCL, ROOT, console, resources

from ingestion.normaliser.handler import SCHEMAS
from tools import merge as merge_cli
from tools.merge import invoke

ACCOUNT = "111111111111"
GLUE = f"arn:aws:glue:us-east-1:{ACCOUNT}"
BINDINGS = {
    (
        '"arn:aws:athena:${data.aws_region.current.region}:'
        '${data.aws_caller_identity.current.account_id}:workgroup/${var.writer_workgroup}"'
    ): f"arn:aws:athena:us-east-1:{ACCOUNT}:workgroup/sec-live-writer",
    "local.glue_arn": GLUE,
    "aws_glue_catalog_database.landing.name": "sec_live_landing",
    "local.staged_database": "sec_live_staged",
    "local.ops_database": "sec_live_ops",
    "aws_s3_bucket.landing.arn": "arn:aws:s3:::landing-offline",
    "var.platform_bucket": "platform-offline",
    "var.kms_key_arn": f"arn:aws:kms:us-east-1:{ACCOUNT}:key/offline",
    "aws_dynamodb_table.state[0].arn": f"arn:aws:dynamodb:us-east-1:{ACCOUNT}:table/sec-live-state",
    "aws_sns_topic.ops.arn": f"arn:aws:sns:us-east-1:{ACCOUNT}:sec-live-ops",
    "aws_cloudwatch_log_group.merge[0].arn": (
        f"arn:aws:logs:us-east-1:{ACCOUNT}:log-group:/aws/lambda/sec-live-merge"
    ),
}


def test_execution_policy_exact_frozen_permissions(tmp_path):
    actual = render_binding(tmp_path, "aws_iam_role_policy", "merge", "policy", BINDINGS)
    assert actual == json.loads((ROOT / "tests/golden/merge/policy.json").read_text())
    setting(resources("aws_iam_role_policy")["merge"], "role", "aws_iam_role.merge[0].id")
    assert "managed_policy_arns" not in resources("aws_iam_role")["merge"]
    for kind in ["aws_iam_role_policy_attachment", "aws_iam_policy_attachment"]:
        assert not resources(kind)


def test_merge_trust_matches_existing_lambda_pattern(tmp_path):
    policy = render_binding(
        tmp_path,
        "aws_iam_role",
        "merge",
        "assume_role_policy",
        {
            "data.aws_caller_identity.current.account_id": ACCOUNT,
        },
    )
    assert policy == {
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


def test_function_settings_environment_and_no_schedule():
    body = resources("aws_lambda_function")["merge"]
    for name, value in {
        "function_name": '"${var.name_prefix}-${var.env}-merge"',
        "role": "aws_iam_role.merge[0].arn",
        "handler": '"pipeline.merge.lambda_handler"',
        "runtime": '"python3.13"',
        "architectures": '["arm64"]',
        "timeout": "300",
        "reserved_concurrent_executions": "1",
        "memory_size": "256",
        "filename": "data.archive_file.merge[0].output_path",
        "source_code_hash": "data.archive_file.merge[0].output_base64sha256",
        "WORKGROUP": "var.writer_workgroup",
        "LANDING_DB": "aws_glue_catalog_database.landing.name",
        "STAGED_DB": "aws_glue_catalog_database.staged[0].name",
        "RUN_LOG_TABLE": "var.run_log_table",
        "STATE_TABLE": "aws_dynamodb_table.state[0].name",
        "OPS_TOPIC_ARN": "aws_sns_topic.ops.arn",
        "MERGE_INITIAL_START": "var.merge_initial_start",
        "READ_SETTLE_SECONDS": "tostring(var.normaliser_timeout_seconds + 60)",
    }.items():
        setting(body, name, value)
    assert not re.search(r"\blayers\s*=", body)
    setting(
        resources("aws_cloudwatch_log_group")["merge"],
        "retention_in_days",
        "var.normaliser_log_retention_days",
    )
    for kind in [
        "aws_lambda_event_source_mapping",
        "aws_scheduler_schedule",
        "aws_cloudwatch_event_target",
    ]:
        assert all("aws_lambda_function.merge" not in block for block in resources(kind).values())


def test_state_table_settings():
    state = resources("aws_dynamodb_table")["state"]
    for name, value in {
        "name": '"${var.name_prefix}-${var.env}-state"',
        "hash_key": '"PK"',
        "range_key": '"SK"',
        "billing_mode": '"PAY_PER_REQUEST"',
        "deletion_protection_enabled": 'var.env == "live" && var.state_deletion_protection_enabled',
    }.items():
        setting(state, name, value)
    assert re.search(r"point_in_time_recovery\s*{\s*enabled\s*=\s*true\s*}", state)
    assert re.search(
        r"server_side_encryption\s*{\s*enabled\s*=\s*true\s*kms_key_arn\s*=\s*var.kms_key_arn\s*}",
        state,
    )
    assert re.findall(r'attribute\s*{\s*name\s*=\s*"(\w+)"\s*type\s*=\s*"S"\s*}', state) == [
        "PK",
        "SK",
    ]
    assert (
        "default     = true"
        in re.search(r'variable "state_deletion_protection_enabled" {(.*?)\n}', LAKE_HCL, re.S)[1]
    )


def test_staged_schema_matches_normaliser_and_partition_spec(tmp_path):
    hcl = (LAKE / "merge.tf").read_text()
    expression = re.search(r"^  staged_columns = (\{.*?^  })", hcl, re.M | re.S)[1]
    source = json.loads((ROOT / "ingestion/normaliser/schemas.json").read_text())
    expression = expression.replace(
        "local.event_columns", f"jsondecode({json.dumps(json.dumps(source))})"
    )
    result = console(tmp_path, LAKE, f"jsonencode({expression})")
    assert result.returncode == 0, result.stderr
    actual = json.loads(json.loads(result.stdout))
    types = {
        "string": "string",
        "bool": "boolean",
        "int32": "int",
        "int64": "bigint",
        "double": "double",
        "timestamp[us, tz=UTC]": "timestamp",
    }
    assert actual == {
        name: [{"name": f.name, "type": types[str(f.type)]} for f in schema]
        + [{"name": "_staged_at", "type": "timestamp"}]
        for name, schema in SCHEMAS.items()
    }
    table = resources("aws_glue_catalog_table")["staged"]
    for name, value in {
        "database_name": "aws_glue_catalog_database.staged[0].name",
        "metadata_operation": '"CREATE"',
        "version": '"2"',
        "location": '"s3://${var.platform_bucket}/warehouse/${local.staged_database}/${each.key}"',
        "id": "fields.key + 1",
        "name": "fields.value.name",
        "type": "jsonencode(local.iceberg_types[fields.value.type])",
        "source_id": 'index([for column in each.value : column.name], "event_time") + 1',
        "transform": '"day"',
    }.items():
        setting(table, name, value)
    assert "local.event_columns" in (LAKE / "landing-catalog.tf").read_text()
    assert "iceberg_types = " in hcl
    assert 'bigint = "long"' in hcl


def test_live_only_gating_outputs_and_inputs():
    for kind, name in [
        ("aws_lambda_function", "merge"),
        ("aws_cloudwatch_log_group", "merge"),
        ("aws_iam_role", "merge"),
        ("aws_iam_role_policy", "merge"),
        ("aws_dynamodb_table", "state"),
        ("aws_glue_catalog_database", "staged"),
    ]:
        setting(resources(kind)[name], "count", "var.enable_merge ? 1 : 0")
    setting(
        resources("aws_glue_catalog_table")["staged"],
        "for_each",
        "var.enable_merge ? local.staged_columns : {}",
    )
    setting(LIVE_HCL, "enable_merge", "true")
    for variable in ["writer_workgroup", "platform_bucket", "run_log_table"]:
        setting(LIVE_HCL, variable, f"module.platform.{variable}")
    replay = (ROOT / "infra/envs/security-replay/main.tf").read_text()
    setting(replay, "enable_merge", "true")
    for variable in ["writer_workgroup", "platform_bucket", "run_log_table"]:
        setting(replay, variable, f"module.platform.{variable}")
    for name, reference in {
        "merge_function_name": "one(aws_lambda_function.merge[*].function_name)",
        "state_table_name": "one(aws_dynamodb_table.state[*].name)",
        "staged_database_name": "one(aws_glue_catalog_database.staged[*].name)",
    }.items():
        for hcl, value in [(LAKE_HCL, reference), (LIVE_HCL, f"module.sec_lake.{name}")]:
            output = re.search(rf'^output "{name}" {{\n(.*?)^}}', hcl, re.M | re.S)
            assert output
            setting(output[1], "value", value)


def test_archive_imports_without_arrow_or_boto3(tmp_path):
    archive = re.search(r'^data "archive_file" "merge" {(.*?)^}', LAKE_HCL, re.M | re.S)[1]
    paths = json.loads(re.search(r"for_each\s*=\s*toset\((\[.*?\])\)", archive)[1])
    assert set(paths) == {
        "pipeline/__init__.py",
        "pipeline/merge.py",
        "pipeline/merge_sql.py",
        "ingestion/normaliser/schemas.json",
    }
    # Unpack the same source layout as Lambda and import with site packages off.
    with zipfile.ZipFile(tmp_path / "merge.zip", "w") as package:
        for path in paths:
            package.write(ROOT / path, path)
        package.extractall(tmp_path / "lambda")
    result = subprocess.run(  # noqa: S603 -- fixed interpreter and code, offline
        [
            sys.executable,
            "-S",
            "-c",
            "import pipeline.merge; print(len(pipeline.merge.sql.SCHEMAS))",
        ],
        cwd=tmp_path / "lambda",
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "3"


@pytest.mark.parametrize("env", ["security-live", "security-replay"])
@pytest.mark.parametrize("bounded", [False, True])
def test_make_merge_cli_and_json_result(env, bounded, capsys):
    calls = []

    def run(args, **kwargs):
        calls.append(args)
        assert kwargs == {"check": True, "capture_output": True, "text": True}
        if args[0] == "terraform":
            return SimpleNamespace(stdout=f"{env}-merge\n")
        Path(args[-1]).write_text('{"status":"succeeded"}')
        return SimpleNamespace(stdout='{"StatusCode":200}')

    start, end = ("2026-12-13T00:00:00Z", "2026-12-13T01:00:00Z") if bounded else ("", "")
    assert invoke(env, start, end, run=run) == 0
    payload = json.loads(calls[1][calls[1].index("--payload") + 1])
    assert payload == ({"start": start, "end": end} if bounded else {})
    assert calls[1][:3] == ["aws", "lambda", "invoke"]
    assert json.loads(capsys.readouterr().out) == {"status": "succeeded"}
    makefile = (ROOT / "Makefile").read_text()
    assert "merge:\n\tuv run --no-sync python -m tools.merge" in makefile
    assert "merge: export START" in makefile and "merge: export END" in makefile


@pytest.mark.parametrize(
    "args",
    [("sandbox", "", ""), ("security-live", "start", ""), ("security-live", "bad", "bad")],
)
def test_cli_rejects_invalid_input_without_calls(args):
    def forbidden(*args, **kwargs):
        pytest.fail("invalid invocation must not call Terraform or AWS")

    with pytest.raises(ValueError):
        invoke(*args, run=forbidden)


def test_cli_returns_nonzero_for_lambda_failure():
    def run(args, **kwargs):
        if args[0] == "terraform":
            return SimpleNamespace(stdout="sec-live-merge")
        Path(args[-1]).write_text('{"errorMessage":"merge failed"}')
        return SimpleNamespace(stdout='{"FunctionError":"Unhandled"}')

    assert invoke("security-live", "", "", run=run) == 1


@pytest.mark.parametrize("executable", ["terraform", "aws"])
def test_cli_missing_executable_is_a_clean_failure(executable, monkeypatch, capsys):
    def run(args, **kwargs):
        if args[0] == executable:
            raise FileNotFoundError(2, "No such file or directory", executable)
        assert args[0] == "terraform"
        return SimpleNamespace(stdout="sec-live-merge")

    monkeypatch.setattr(merge_cli, "invoke", lambda *args: invoke(*args, run=run))
    monkeypatch.setenv("ENV", "security-live")
    monkeypatch.delenv("START", raising=False)
    monkeypatch.delenv("END", raising=False)
    assert merge_cli.main() == 1
    output = capsys.readouterr().out
    assert "merge invocation failed:" in output and executable in output
    assert "Traceback" not in output


def test_cli_non_json_response_is_a_clean_failure(monkeypatch, capsys):
    def run(args, **kwargs):
        if args[0] == "terraform":
            return SimpleNamespace(stdout="sec-live-merge")
        Path(args[-1]).write_text('{"status":"succeeded"}')
        return SimpleNamespace(stdout="not JSON")

    monkeypatch.setattr(merge_cli, "invoke", lambda *args: invoke(*args, run=run))
    monkeypatch.setenv("ENV", "security-live")
    monkeypatch.delenv("START", raising=False)
    monkeypatch.delenv("END", raising=False)
    assert merge_cli.main() == 1
    output = capsys.readouterr().out
    assert "merge invocation failed:" in output
    assert "Traceback" not in output
