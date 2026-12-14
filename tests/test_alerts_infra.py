"""Frozen alerts IAM, Lambda settings, packaging, table indexes and wiring (#19)."""

import json
import re
import subprocess
import sys
import zipfile

from test_cycle_infra import CYCLE_BINDINGS
from test_detect import FIXTURES, load_directory
from test_merge_infra import ACCOUNT
from test_raw_landing import render_binding, setting
from test_sec_lake_policies import LAKE, LAKE_HCL, LIVE_HCL, ROOT, console, resources

ALERTS_BINDINGS = CYCLE_BINDINGS | {
    "aws_cloudwatch_log_group.alerts[0].arn": (
        f"arn:aws:logs:us-east-1:{ACCOUNT}:log-group:/aws/lambda/sec-live-alerts"
    ),
    "aws_sns_topic.alerts[0].arn": f"arn:aws:sns:us-east-1:{ACCOUNT}:sec-live-alerts",
    "data.aws_caller_identity.current.account_id": ACCOUNT,
}
GOLDEN = ROOT / "tests/golden/alerts/policy.json"
ALERTS_HCL = (LAKE / "alerts.tf").read_text()


def _list(value):
    return value if isinstance(value, list) else [value]


def test_exact_frozen_execution_policy(tmp_path):
    actual = render_binding(tmp_path, "aws_iam_role_policy", "alerts", "policy", ALERTS_BINDINGS)
    assert actual == json.loads(GOLDEN.read_text())
    setting(resources("aws_iam_role_policy")["alerts"], "role", "aws_iam_role.alerts[0].id")
    assert "managed_policy_arns" not in resources("aws_iam_role")["alerts"]
    statements = {row["Sid"]: row for row in actual["Statement"]}
    actions = {action for row in actual["Statement"] for action in _list(row["Action"])}
    # No deletes, no scans, no Athena, no ops topic.
    assert not {"dynamodb:Scan", "athena:StartQueryExecution"} & actions
    # Occurrences are only read and assigned; Reconcile alone creates them.
    assert statements["Occurrences"]["Action"] == ["dynamodb:GetItem", "dynamodb:UpdateItem"]
    assert statements["Alerts"]["Condition"]["ForAllValues:StringLike"] == {
        "dynamodb:LeadingKeys": ["ALERT#*"]
    }
    # Deletes only the open-alert registry; alerts and occurrences are never deleted.
    assert statements["OpenAlertRegistry"]["Action"] == [
        "dynamodb:Query",
        "dynamodb:PutItem",
        "dynamodb:DeleteItem",
    ]
    assert statements["OpenAlertRegistry"]["Condition"]["ForAllValues:StringLike"] == {
        "dynamodb:LeadingKeys": ["DEDUP#*"]
    }
    deleting = [
        row["Sid"] for row in actual["Statement"] if "dynamodb:DeleteItem" in _list(row["Action"])
    ]
    assert deleting == ["OpenAlertRegistry"]
    assert statements["StateMarkers"]["Action"] == [
        "dynamodb:GetItem",
        "dynamodb:ConditionCheckItem",
    ]
    table = ALERTS_BINDINGS["aws_dynamodb_table.state[0].arn"]
    assert statements["AlertIndexes"]["Resource"] == [
        f"{table}/index/{name}" for name in ["assign_pending", "notify_pending"]
    ]


def test_exact_frozen_trust_policy(tmp_path):
    actual = render_binding(
        tmp_path, "aws_iam_role", "alerts", "assume_role_policy", ALERTS_BINDINGS
    )
    expected = render_binding(
        tmp_path, "aws_iam_role", "merge", "assume_role_policy", ALERTS_BINDINGS
    )
    assert actual == expected


def test_lambda_settings_gating_and_environment():
    body = resources("aws_lambda_function")["alerts"]
    for key, value in {
        "count": "var.enable_merge ? 1 : 0",
        "handler": '"pipeline.alerts.lambda_handler"',
        "runtime": '"python3.13"',
        "architectures": '["arm64"]',
        "timeout": "300",
        "memory_size": "256",
        "role": "aws_iam_role.alerts[0].arn",
        "filename": "data.archive_file.alerts[0].output_path",
        "source_code_hash": "data.archive_file.alerts[0].output_base64sha256",
        "STATE_TABLE": "aws_dynamodb_table.state[0].name",
        "ALERTS_TOPIC_ARN": "aws_sns_topic.alerts[0].arn",
        "METRIC_NAMESPACE": "local.cycle_metric_namespace",
    }.items():
        setting(body, key, value)
    blocks = re.findall(
        r'^(?:resource|data) "([^"]+)" "([^"]+)" {\n(.*?)^}', ALERTS_HCL, re.M | re.S
    )
    assert len(blocks) == 8
    for kind, _name, block in blocks:
        if kind != "aws_sns_topic_subscription":
            setting(block, "count", "var.enable_merge ? 1 : 0")
    setting(
        resources("aws_cloudwatch_log_group")["alerts"],
        "retention_in_days",
        "var.normaliser_log_retention_days",
    )


def test_alerts_topic_is_encrypted_and_subscribes_ops_by_default(tmp_path):
    setting(resources("aws_sns_topic")["alerts"], "kms_master_key_id", "var.kms_key_arn")
    expression = re.search(
        r"for_each = (.*)\n", resources("aws_sns_topic_subscription")["alerts_email"]
    )[1]
    for overrides, expected in [
        ({"ops_alert_emails": ["ops@example.com"]}, ["ops@example.com"]),
        (
            {"ops_alert_emails": ["ops@example.com"], "alert_emails": ["sec@example.com"]},
            ["sec@example.com"],
        ),
        ({"ops_alert_emails": ["ops@example.com"], "alert_emails": []}, []),
        ({"ops_alert_emails": ["ops@example.com"], "enable_merge": False}, []),
    ]:
        result = console(
            tmp_path, LAKE, f"jsonencode(sort({expression}))", {"enable_merge": True} | overrides
        )
        assert result.returncode == 0, result.stderr
        assert json.loads(json.loads(result.stdout)) == expected
    setting(LIVE_HCL, "alert_emails", "var.alert_emails")


def test_notify_pending_alarm():
    body = resources("aws_cloudwatch_metric_alarm")["notify_pending_stale"]
    for key, value in {
        "namespace": "local.cycle_metric_namespace",
        "metric_name": '"NotifyPendingOldestSeconds"',
        "statistic": '"Maximum"',
        "period": "300",
        "evaluation_periods": "1",
        "threshold": "600",
        "comparison_operator": '"GreaterThanThreshold"',
        "treat_missing_data": '"notBreaching"',
        "alarm_actions": "[aws_sns_topic.ops.arn]",
    }.items():
        setting(body, key, value)


def test_state_table_work_queues_are_sparse_and_keys_only():
    table = resources("aws_dynamodb_table")["state"]
    indexes = re.findall(r"global_secondary_index {(.*?)\n  }", table, re.S)
    found = {}
    for block in indexes:
        name = re.search(r'name\s*=\s*"([^"]+)"', block)[1]
        schema = dict(
            (key_type, attribute)
            for attribute, key_type in re.findall(
                r'attribute_name = "([^"]+)"\s*key_type\s*= "([A-Z]+)"', block
            )
        )
        projection = re.search(r'projection_type = "([^"]+)"', block)[1]
        found[name] = (schema["HASH"], schema["RANGE"], projection)
    assert "hash_key" not in "".join(indexes)  # deprecated in GSIs since provider 6.x
    # Only work queues are indexes; membership and open-alert registries are
    # base-table items because index reads cannot be consistent.
    assert found == {
        "assign_pending": ("assign_pending", "SK", "KEYS_ONLY"),
        "notify_pending": ("notify_pending", "notify_since", "KEYS_ONLY"),
        "project_pending": ("project_pending", "updated_at", "KEYS_ONLY"),
    }
    source = (ROOT / "pipeline/alerts.py").read_text()
    for name in ["assign_pending", "notify_pending"]:
        assert f'index_keys(state, "{name}"' in source
    assert "index_keys(state, INDEX," in (ROOT / "pipeline/project.py").read_text()


def test_archive_ships_rules_json_and_imports_without_dependencies(tmp_path):
    body = re.search(r'^data "archive_file" "alerts" {(.*?)^}', LAKE_HCL, re.M | re.S)[1]
    paths = json.loads(re.search(r"for_each\s*=\s*toset\((\[.*?\])\)", body)[1])
    assert set(paths) == {
        "pipeline/__init__.py",
        "pipeline/alerts.py",
        "pipeline/detect.py",
        "pipeline/cycle.py",
        "pipeline/merge.py",
        "pipeline/merge_sql.py",
        "ingestion/normaliser/schemas.json",
    }
    setting(body, "content", "jsonencode(local.detection_rules)")
    setting(body, "filename", '"detections/rules.json"')
    with zipfile.ZipFile(tmp_path / "alerts.zip", "w") as package:
        for path in paths:
            package.write(ROOT / path, path)
        package.writestr("detections/rules.json", json.dumps(load_directory(FIXTURES)))
        package.extractall(tmp_path / "lambda")
    result = subprocess.run(  # noqa: S603 -- fixed offline interpreter and code
        [
            sys.executable,
            "-S",
            "-c",
            "from pipeline.alerts import lambda_handler; from pipeline.detect import load_rules; "
            "print(list(load_rules()))",
        ],
        cwd=tmp_path / "lambda",
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "['fixture_root_use']"
