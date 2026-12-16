"""Frozen detect IAM, Lambda settings, packaging and wiring."""

import json
import re
import subprocess
import sys
import zipfile

from test_detect import FIXTURES, load_directory
from test_merge_infra import ACCOUNT, BINDINGS
from test_raw_landing import render_binding, setting
from test_sec_lake_policies import LAKE, LAKE_HCL, LIVE_HCL, ROOT, console, resources

DETECT_BINDINGS = BINDINGS | {
    "local.curated_database": "sec_live_curated",
    "aws_cloudwatch_log_group.detect[0].arn": (
        f"arn:aws:logs:us-east-1:{ACCOUNT}:log-group:/aws/lambda/sec-live-detect"
    ),
    "data.aws_caller_identity.current.account_id": ACCOUNT,
}


def test_exact_frozen_execution_policy(tmp_path):
    actual = render_binding(tmp_path, "aws_iam_role_policy", "detect", "policy", DETECT_BINDINGS)
    assert actual == json.loads((ROOT / "tests/golden/detect/policy.json").read_text())
    setting(resources("aws_iam_role_policy")["detect"], "role", "aws_iam_role.detect[0].id")
    assert "managed_policy_arns" not in resources("aws_iam_role")["detect"]
    statements = {row["Sid"]: row for row in actual["Statement"]}
    # Rule queries read staged data only: no landing, no catalog writes, no deletes.
    actions = {action for row in actual["Statement"] for action in _list(row["Action"])}
    assert not {"glue:UpdateTable", "s3:DeleteObject", "dynamodb:DeleteItem"} & actions
    assert statements["Occurrences"]["Condition"]["ForAllValues:StringLike"] == {
        "dynamodb:LeadingKeys": ["OCC#*"]
    }
    assert "dynamodb:GetItem" in statements["Occurrences"]["Action"]  # anchor records
    # Reads markers and fences occurrence writes on the cycle claim; never writes STATE.
    assert statements["StateMarkers"]["Action"] == [
        "dynamodb:GetItem",
        "dynamodb:ConditionCheckItem",
    ]


def _list(value):
    return value if isinstance(value, list) else [value]


def test_exact_frozen_trust_policy(tmp_path):
    actual = render_binding(
        tmp_path, "aws_iam_role", "detect", "assume_role_policy", DETECT_BINDINGS
    )
    expected = render_binding(
        tmp_path, "aws_iam_role", "merge", "assume_role_policy", DETECT_BINDINGS
    )
    assert actual == expected  # the same Lambda-only, same-account trust as merge


def test_lambda_settings_gating_and_environment():
    body = resources("aws_lambda_function")["detect"]
    for key, value in {
        "count": "var.enable_merge ? 1 : 0",
        "handler": '"pipeline.detect.lambda_handler"',
        "runtime": '"python3.13"',
        "architectures": '["arm64"]',
        "timeout": "300",
        "memory_size": "256",
        "role": "aws_iam_role.detect[0].arn",
        "filename": "data.archive_file.detect[0].output_path",
        "source_code_hash": "data.archive_file.detect[0].output_base64sha256",
        "WORKGROUP": "var.writer_workgroup",
        "STAGED_DB": "aws_glue_catalog_database.staged[0].name",
        "CURATED_DB": "aws_glue_catalog_database.curated[0].name",
        "STATE_TABLE": "aws_dynamodb_table.state[0].name",
        "OPS_TOPIC_ARN": "aws_sns_topic.ops.arn",
        "DETECTION_HORIZON_HOURS": "tostring(var.detection_horizon_hours)",
    }.items():
        setting(body, key, value)
    hcl = (LAKE / "detect.tf").read_text()
    blocks = re.findall(r'^(?:resource|data) "([^"]+)" "([^"]+)" {\n(.*?)^}', hcl, re.M | re.S)
    assert len(blocks) == 5
    for _kind, _name, block in blocks:
        setting(block, "count", "var.enable_merge ? 1 : 0")
    setting(
        resources("aws_cloudwatch_log_group")["detect"],
        "retention_in_days",
        "var.normaliser_log_retention_days",
    )
    variable = re.search(r'variable "detection_horizon_hours" {(.*?)\n}', LAKE_HCL, re.S)[1]
    setting(variable, "default", "24")
    # Live-only wiring comes through the merge-gated cycle; nothing env-specific.
    assert "detection_horizon_hours" not in LIVE_HCL


def test_horizon_variable_validation(tmp_path):
    for value, ok in [(24, True), (1, True), (168, True), (0, False), (169, False), (1.5, False)]:
        result = console(
            tmp_path, LAKE, "var.detection_horizon_hours", {"detection_horizon_hours": value}
        )
        assert (result.returncode == 0) is ok, result.stderr


def test_archive_ships_rules_json_and_imports_without_dependencies(tmp_path):
    body = re.search(r'^data "archive_file" "detect" {(.*?)^}', LAKE_HCL, re.M | re.S)[1]
    paths = json.loads(re.search(r"for_each\s*=\s*toset\((\[.*?\])\)", body)[1])
    assert set(paths) == {
        "pipeline/__init__.py",
        "pipeline/detect.py",
        "pipeline/cycle.py",
        "pipeline/merge.py",
        "pipeline/merge_sql.py",
        "ingestion/normaliser/schemas.json",
    }
    setting(body, "content", "jsonencode(local.detection_rules)")
    setting(body, "filename", '"detections/rules.json"')
    with zipfile.ZipFile(tmp_path / "detect.zip", "w") as package:
        for path in paths:
            package.write(ROOT / path, path)
        package.writestr("detections/rules.json", json.dumps(load_directory(FIXTURES)))
        package.extractall(tmp_path / "lambda")
    result = subprocess.run(  # noqa: S603 -- fixed offline interpreter and code
        [
            sys.executable,
            "-S",
            "-c",
            "from pipeline.detect import lambda_handler, load_rules; print(list(load_rules()))",
        ],
        cwd=tmp_path / "lambda",
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "['fixture_root_use']"
