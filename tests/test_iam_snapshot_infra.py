"""Offline Terraform, policy, Glue catalog, and packaging proofs for iam_snapshot (#26)."""

from __future__ import annotations

import json
import re
import subprocess
import sys
import zipfile
from fnmatch import fnmatchcase

import pytest
from test_raw_landing import render_binding, setting
from test_sec_lake_policies import LAKE, LAKE_HCL, LIVE_HCL, ROOT, console, resources

ACCOUNT = "111111111111"
RAW_ARN = "arn:aws:s3:::sec-live-raw-offline"
KMS_ARN = f"arn:aws:kms:us-east-1:{ACCOUNT}:key/offline-test"
OPS_ARN = f"arn:aws:sns:us-east-1:{ACCOUNT}:sec-live-ops"
LOG_ARN = f"arn:aws:logs:us-east-1:{ACCOUNT}:log-group:/aws/lambda/sec-live-iam-snapshot"
SCHEMA_COLUMNS = json.loads((ROOT / "ingestion/iam_snapshot/schema.json").read_text())


@pytest.mark.parametrize(
    "target_arns",
    [
        [],
        [
            "arn:aws:iam::000000000000:role/sec-iam-snapshot-read",
            "arn:aws:iam::222222222222:role/sec-iam-snapshot-read",
        ],
    ],
)
def test_iam_snapshot_execution_policy_least_privilege(tmp_path, target_arns):
    policy = render_binding(
        tmp_path,
        "aws_iam_role_policy",
        "iam_snapshot",
        "policy",
        {
            "aws_s3_bucket.raw.arn": RAW_ARN,
            "var.kms_key_arn": KMS_ARN,
            "aws_sns_topic.ops.arn": OPS_ARN,
            "aws_cloudwatch_log_group.iam_snapshot[0].arn": LOG_ARN,
            "local.iam_snapshot_target_role_arns": target_arns,
        },
    )
    statements = {stmt["Sid"]: stmt for stmt in policy["Statement"]}
    expected_sids = {"LocalIamRead", "WriteRawSnapshots", "LakeKey", "OpsAlert", "Logs"}
    if target_arns:
        expected_sids.add("CrossAccountAssume")
    assert set(statements) == expected_sids
    assert statements["LocalIamRead"] == {
        "Sid": "LocalIamRead",
        "Effect": "Allow",
        "Action": [
            "iam:GetAccountAuthorizationDetails",
            "iam:GetAccountSummary",
            "iam:GetLoginProfile",
            "iam:ListAccessKeys",
            "iam:ListMFADevices",
        ],
        "Resource": "*",
    }
    if target_arns:
        assert statements["CrossAccountAssume"] == {
            "Sid": "CrossAccountAssume",
            "Effect": "Allow",
            "Action": "sts:AssumeRole",
            "Resource": target_arns,
            "Condition": {"StringLike": {"sts:RoleSessionName": "iam-snapshot-*"}},
        }
    assert statements["WriteRawSnapshots"] == {
        "Sid": "WriteRawSnapshots",
        "Effect": "Allow",
        "Action": "s3:PutObject",
        "Resource": f"{RAW_ARN}/iam/inventory/*",
    }
    assert statements["LakeKey"]["Action"] == [
        "kms:Decrypt",
        "kms:GenerateDataKey",
        "kms:DescribeKey",
    ]
    assert statements["LakeKey"]["Resource"] == KMS_ARN
    assert statements["OpsAlert"]["Resource"] == OPS_ARN
    assert statements["Logs"]["Resource"] == f"{LOG_ARN}:log-stream:*"
    assert "managed_policy_arns" not in resources("aws_iam_role")["iam_snapshot"]
    for kind in ["aws_iam_role_policy_attachment", "aws_iam_policy_attachment"]:
        assert not resources(kind)


def test_iam_inventory_glue_table_always_created_and_matches_schema(tmp_path):
    table = resources("aws_glue_catalog_table")["iam_inventory"]
    assert not re.search(r"^\s{2}(count|for_each)\s*=", table, re.MULTILINE)
    setting(table, "name", '"iam_inventory"')
    setting(table, "database_name", "aws_glue_catalog_database.landing.name")
    setting(table, "table_type", '"EXTERNAL_TABLE"')
    setting(table, "compressed", "true")
    setting(table, '"compressionType"', '"gzip"')
    setting(table, "serialization_library", '"org.openx.data.jsonserde.JsonSerDe"')
    setting(
        table,
        '"storage.location.template"',
        '"s3://${aws_s3_bucket.raw.id}/iam/inventory/ingest_date=$${ingest_date}/"',
    )
    assert re.findall(
        r'partition_keys\s*{\s*name\s*=\s*"(.*?)"\s*type\s*=\s*"string"\s*}',
        table,
    ) == ["ingest_date"]

    result = console(
        tmp_path,
        LAKE,
        f'jsonencode(jsondecode(file("{ROOT / "ingestion/iam_snapshot/schema.json"}")))',
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(json.loads(result.stdout)) == SCHEMA_COLUMNS


def test_iam_snapshot_archive_packages_cleanly_and_imports_isolated(tmp_path):
    archive = re.search(r'^data "archive_file" "iam_snapshot" {\n(.*?)^}', LAKE_HCL, re.M | re.S)
    assert archive
    excludes = json.loads(re.search(r"excludes\s*=\s*(\[[^]]*\])", archive[1])[1])
    source = re.search(r'source_dir\s*=\s*"([^"]+)"', archive[1])[1]
    source = LAKE / source.removeprefix("${path.module}/")
    with zipfile.ZipFile(tmp_path / "iam_snapshot.zip", "w") as package:
        for path in source.rglob("*"):
            relative = path.relative_to(source).as_posix()
            if path.is_file() and not any(fnmatchcase(relative, pattern) for pattern in excludes):
                package.write(path, relative)
        assert {"handler.py", "schema.json"} <= set(package.namelist())
        package.extractall(tmp_path / "lambda")
    res = subprocess.run(  # noqa: S603 -- isolated interpreter, fixed code, offline
        [
            sys.executable,
            "-I",
            "-c",
            "import sys; sys.path.insert(0, sys.argv[1]); import handler; "
            "print(len(handler.SCHEMA_COLUMNS))",
            str(tmp_path / "lambda"),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    assert int(res.stdout.strip()) == len(SCHEMA_COLUMNS)


def test_iam_snapshot_gating_schedule_alarm_and_env_wiring():
    for kind, name in [
        ("aws_cloudwatch_log_group", "iam_snapshot"),
        ("aws_iam_role", "iam_snapshot"),
        ("aws_iam_role_policy", "iam_snapshot"),
        ("aws_lambda_function", "iam_snapshot"),
        ("aws_cloudwatch_metric_alarm", "iam_snapshot_errors"),
    ]:
        setting(resources(kind)[name], "count", "var.enable_iam_snapshot ? 1 : 0")

    for kind, name in [
        ("aws_cloudwatch_event_rule", "iam_snapshot_schedule"),
        ("aws_cloudwatch_event_target", "iam_snapshot_schedule"),
        ("aws_lambda_permission", "iam_snapshot_schedule"),
    ]:
        setting(
            resources(kind)[name],
            "count",
            "var.enable_iam_snapshot && var.iam_snapshot_schedule_enabled ? 1 : 0",
        )

    assert "iam_snapshot" not in (ROOT / "infra/envs/security-replay/main.tf").read_text()
    assert re.search(r"enable_iam_snapshot\s*=\s*var\.enable_iam_snapshot", LIVE_HCL)
    assert re.search(r"iam_snapshot_schedule_enabled\s*=\s*var\.enable_iam_snapshot", LIVE_HCL)
    for out_name in (
        "iam_inventory_table_name",
        "iam_snapshot_function_name",
        "iam_snapshot_role_arn",
    ):
        assert re.search(rf'^output "{out_name}"', LAKE_HCL, re.MULTILINE)
        assert re.search(rf'^output "{out_name}"', LIVE_HCL, re.MULTILINE)


@pytest.mark.parametrize(
    "overrides",
    [
        {"enable_iam_snapshot": True, "iam_snapshot_target_accounts": []},
        {
            "enable_iam_snapshot": True,
            "iam_snapshot_target_accounts": [{"account_id": "bad", "role_arn": None}],
        },
        {
            "enable_iam_snapshot": True,
            "iam_snapshot_target_accounts": [
                {"account_id": "111111111111", "role_arn": None},
                {"account_id": "111111111111", "role_arn": None},
            ],
        },
        {
            "enable_iam_snapshot": True,
            "iam_snapshot_target_accounts": [
                {
                    "account_id": "222222222222",
                    "role_arn": "arn:aws:iam::333333333333:role/sec-iam-snapshot-read",
                }
            ],
        },
    ],
)
def test_invalid_iam_snapshot_target_configs_rejected(tmp_path, overrides):
    res = console(
        tmp_path,
        LAKE,
        "jsonencode([var.enable_iam_snapshot, var.iam_snapshot_target_accounts])",
        overrides,
    )
    assert "Invalid value for variable" in res.stderr


def test_invalid_iam_snapshot_schedule_expression_rejected(tmp_path):
    res = console(
        tmp_path,
        LAKE,
        "var.iam_snapshot_schedule_expression",
        {"iam_snapshot_schedule_expression": "every day"},
    )
    assert "Invalid value for variable" in res.stderr
