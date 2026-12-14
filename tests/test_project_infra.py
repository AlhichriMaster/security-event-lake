"""Frozen Project IAM, Lambda settings, tables, packaging and lifecycle (#20)."""

import json
import re
import shutil
import subprocess
import sys
import zipfile

from test_cycle_infra import CYCLE_BINDINGS
from test_merge_infra import ACCOUNT
from test_raw_landing import render_binding, setting
from test_sec_lake_policies import LAKE, LAKE_HCL, ROOT, resources

PROJECT_BINDINGS = CYCLE_BINDINGS | {
    "aws_cloudwatch_log_group.project[0].arn": (
        f"arn:aws:logs:us-east-1:{ACCOUNT}:log-group:/aws/lambda/sec-live-project"
    ),
    "local.curated_database": "sec_live_curated",
}
GOLDEN = ROOT / "tests/golden/project/policy.json"
PROJECT_HCL = (LAKE / "project.tf").read_text()
SPEC = json.loads((ROOT / "pipeline/projection.json").read_text())


def _list(value):
    return value if isinstance(value, list) else [value]


def test_exact_frozen_execution_policy(tmp_path):
    actual = render_binding(tmp_path, "aws_iam_role_policy", "project", "policy", PROJECT_BINDINGS)
    assert actual == json.loads(GOLDEN.read_text())
    setting(resources("aws_iam_role_policy")["project"], "role", "aws_iam_role.project[0].id")
    assert "managed_policy_arns" not in resources("aws_iam_role")["project"]
    statements = {row["Sid"]: row for row in actual["Statement"]}
    actions = {action for row in actual["Statement"] for action in _list(row["Action"])}
    # Reads and flag clears only: no scans, deletes, puts or registry access.
    assert (
        not {
            "dynamodb:Scan",
            "dynamodb:DeleteItem",
            "dynamodb:PutItem",
            "dynamodb:BatchWriteItem",
            "sns:Subscribe",
        }
        & actions
    )
    assert statements["Occurrences"]["Action"] == ["dynamodb:GetItem", "dynamodb:UpdateItem"]
    assert statements["Alerts"]["Action"] == ["dynamodb:GetItem", "dynamodb:UpdateItem"]
    table = PROJECT_BINDINGS["aws_dynamodb_table.state[0].arn"]
    assert statements["ProjectIndex"]["Resource"] == f"{table}/index/project_pending"
    # Snapshots are committed only to the two projections and run_log.
    committed = {arn.rsplit(":", 1)[1] for arn in statements["CatalogCommit"]["Resource"]}
    assert {name for name in committed if name.startswith("table/")} == {
        "table/sec_live_curated/detections",
        "table/sec_live_curated/alerts",
        "table/sec_live_ops/run_log",
    }
    assert statements["ProjectionBatches"]["Action"] == ["s3:GetObject", "s3:PutObject"]
    assert (
        statements["ProjectionBatches"]["Resource"] == "arn:aws:s3:::platform-offline/projection/*"
    )


def test_exact_frozen_trust_policy(tmp_path):
    actual = render_binding(
        tmp_path, "aws_iam_role", "project", "assume_role_policy", PROJECT_BINDINGS
    )
    expected = render_binding(
        tmp_path, "aws_iam_role", "merge", "assume_role_policy", PROJECT_BINDINGS
    )
    assert actual == expected


def test_lambda_settings_gating_and_environment():
    body = resources("aws_lambda_function")["project"]
    for key, value in {
        "count": "var.enable_merge ? 1 : 0",
        "handler": '"pipeline.project.lambda_handler"',
        "runtime": '"python3.13"',
        "architectures": '["arm64"]',
        "timeout": "300",
        "memory_size": "256",
        "reserved_concurrent_executions": "1",
        "role": "aws_iam_role.project[0].arn",
        "STATE_TABLE": "aws_dynamodb_table.state[0].name",
        "WORKGROUP": "var.writer_workgroup",
        "CURATED_DB": "aws_glue_catalog_database.curated[0].name",
        "RUN_LOG_TABLE": "var.run_log_table",
        "OPS_TOPIC_ARN": "aws_sns_topic.ops.arn",
        "PLATFORM_BUCKET": "var.platform_bucket",
        "LAKE_KEY_ARN": "var.kms_key_arn",
    }.items():
        setting(body, key, value)
    blocks = re.findall(
        r'^(?:resource|data) "([^"]+)" "([^"]+)" {\n(.*?)^}', PROJECT_HCL, re.M | re.S
    )
    assert len(blocks) == 8
    for kind, _name, block in blocks:
        if kind == "aws_glue_catalog_table":
            setting(block, "for_each", "var.enable_merge ? local.projection : {}")
        else:
            setting(block, "count", "var.enable_merge ? 1 : 0")


def evaluate(tmp_path, expression):
    """Evaluate project.tf's locals offline, with its real projection.json."""
    locals_block = re.search(r"^locals {\n.*?^}\n", PROJECT_HCL, re.M | re.S)[0]
    shutil.copyfile(LAKE / "variables.tf", tmp_path / "variables.tf")
    (tmp_path / "terraform.tfvars.json").write_text(
        json.dumps({"name_prefix": "sec", "env": "live"})
    )
    (tmp_path / "project.tf").write_text(
        locals_block.replace("${path.module}", str(LAKE))
        + "\nlocals {\n  result = "
        + expression
        + "\n}\n"
    )
    result = subprocess.run(  # noqa: S603 -- fixed executable, no shell
        [shutil.which("terraform"), f"-chdir={tmp_path}", "console", "-no-color"],
        input="local.result\n",
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr
    return json.loads(json.loads(result.stdout))


def test_iceberg_tables_follow_projection_json(tmp_path):
    body = resources("aws_glue_catalog_table")["projection"]
    for key, value in {
        "name": "each.key",
        "database_name": "aws_glue_catalog_database.curated[0].name",
        "metadata_operation": '"CREATE"',
        "version": '"2"',
        "location": '"s3://${var.platform_bucket}/warehouse/${local.curated_database}/${each.key}"',
        "type": "jsonencode(local.projection_iceberg_types[each.key][fields.value.type])",
        "field_id": "1000",
        "name ": "each.value.partition.name",
        "transform": "each.value.partition.transform",
        '"write.parquet.compression-codec"': '"zstd"',
    }.items():
        setting(body, key.strip(), value)
    types = evaluate(
        tmp_path,
        "jsonencode({for name, spec in local.projection : name => "
        "[for column in spec.columns : local.projection_iceberg_types[name][column.type]]})",
    )
    detections = dict(
        zip(
            [column["name"] for column in SPEC["detections"]["columns"]],
            types["detections"],
            strict=True,
        )
    )
    assert detections["evidence_event_uids"] == {
        "type": "list",
        "element-id": len(SPEC["detections"]["columns"]) + 1,
        "element": "string",
        "element-required": False,
    }
    assert detections["dedup_values"] == "string"
    assert detections["anchor_time"] == "timestamp" and detections["event_count"] == "int"
    assert set(types["alerts"]) == {"string", "timestamp", "int"}
    assert SPEC["detections"]["partition"] == {
        "column": "anchor_time",
        "transform": "day",
        "name": "anchor_time_day",
    }
    assert SPEC["alerts"]["partition"] == {
        "column": "created_at",
        "transform": "month",
        "name": "created_at_month",
    }


def test_batch_tables_read_one_injected_batch_as_json(tmp_path):
    body = resources("aws_glue_catalog_table")["projection_batch"]
    for key, value in {
        "name": '"${each.key}_batch"',
        "table_type": '"EXTERNAL_TABLE"',
        '"projection.enabled"': '"true"',
        '"projection.batch.type"': '"injected"',
        '"storage.location.template"': (
            '"s3://${var.platform_bucket}/projection/${each.key}/batch=$${batch}/"'
        ),
        "serialization_library": '"org.openx.data.jsonserde.JsonSerDe"',
        "type": "local.projection_batch_types[columns.value.type]",
    }.items():
        setting(body, key, value)
    mapping = evaluate(tmp_path, "jsonencode(local.projection_batch_types)")
    assert mapping == {
        "string": "string",
        "json": "string",
        "timestamp": "string",  # cast in the MERGE, keeping microseconds
        "int": "int",
        "array<string>": "array<string>",
    }
    used = {column["type"] for spec in SPEC.values() for column in spec["columns"]}
    assert used <= set(mapping)


def test_projection_batches_expire():
    storage = (ROOT / "infra/modules/platform/storage.tf").read_text()
    rule = re.search(r'id\s*=\s*"expire-projection-batches"(.*?)\n  }', storage, re.S)[1]
    assert re.search(r'prefix\s*=\s*"projection/"', rule)
    assert re.search(r"days\s*=\s*7", rule)


def test_archive_imports_the_handler_without_dependencies(tmp_path):
    body = re.search(r'^data "archive_file" "project" {(.*?)^}', LAKE_HCL, re.M | re.S)[1]
    paths = json.loads(re.search(r"for_each\s*=\s*toset\((\[.*?\])\)", body)[1])
    assert set(paths) == {
        "pipeline/__init__.py",
        "pipeline/project.py",
        "pipeline/projection.json",
        "pipeline/alerts.py",
        "pipeline/detect.py",
        "pipeline/cycle.py",
        "pipeline/merge.py",
        "pipeline/merge_sql.py",
        "ingestion/normaliser/schemas.json",
    }
    with zipfile.ZipFile(tmp_path / "project.zip", "w") as package:
        for path in paths:
            package.write(ROOT / path, path)
        package.extractall(tmp_path / "lambda")
    result = subprocess.run(  # noqa: S603 -- fixed offline interpreter and code
        [
            sys.executable,
            "-S",
            "-c",
            "from pipeline.project import TABLES, lambda_handler; print(sorted(TABLES))",
        ],
        cwd=tmp_path / "lambda",
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "['alerts', 'detections']"
