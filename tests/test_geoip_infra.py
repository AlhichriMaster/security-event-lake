"""Offline Terraform, Secrets Manager, and Glue checks for geoip_refresh (#27)."""

from __future__ import annotations

import json
import re
import subprocess
import sys
import zipfile
from fnmatch import fnmatchcase

from test_raw_landing import render_binding, setting
from test_sec_lake_policies import LAKE, LAKE_HCL, LIVE_HCL, ROOT, console, resources

ACCOUNT = "111111111111"
RAW_ARN = "arn:aws:s3:::sec-live-raw-offline"
KMS_ARN = f"arn:aws:kms:us-east-1:{ACCOUNT}:key/offline-test"
OPS_ARN = f"arn:aws:sns:us-east-1:{ACCOUNT}:sec-live-ops"
LOG_ARN = f"arn:aws:logs:us-east-1:{ACCOUNT}:log-group:/aws/lambda/sec-live-geoip-refresh"
SECRET_ARN = f"arn:aws:secretsmanager:us-east-1:{ACCOUNT}:secret:sec-live-maxmind-geolite2-AbCdEf"

SCHEMA_FILES = {
    "geoip_city_blocks_ipv4": ROOT / "ingestion/geoip_refresh/city_blocks_schema.json",
    "geoip_city_locations_en": ROOT / "ingestion/geoip_refresh/city_locations_schema.json",
    "geoip_asn_blocks_ipv4": ROOT / "ingestion/geoip_refresh/asn_blocks_schema.json",
}


def test_geoip_refresh_execution_policy_least_privilege(tmp_path):
    policy = render_binding(
        tmp_path,
        "aws_iam_role_policy",
        "geoip_refresh",
        "policy",
        {
            "aws_secretsmanager_secret.maxmind_geolite2[0].arn": SECRET_ARN,
            "aws_s3_bucket.raw.arn": RAW_ARN,
            "var.kms_key_arn": KMS_ARN,
            "aws_sns_topic.ops.arn": OPS_ARN,
            "aws_cloudwatch_log_group.geoip_refresh[0].arn": LOG_ARN,
        },
    )
    statements = {stmt["Sid"]: stmt for stmt in policy["Statement"]}
    assert set(statements) == {
        "ReadMaxMindSecret",
        "WriteRawGeoip",
        "LakeKey",
        "OpsAlert",
        "Logs",
    }
    assert statements["ReadMaxMindSecret"] == {
        "Sid": "ReadMaxMindSecret",
        "Effect": "Allow",
        "Action": "secretsmanager:GetSecretValue",
        "Resource": SECRET_ARN,
    }
    assert statements["WriteRawGeoip"] == {
        "Sid": "WriteRawGeoip",
        "Effect": "Allow",
        "Action": ["s3:PutObject", "s3:AbortMultipartUpload"],
        "Resource": f"{RAW_ARN}/geoip/*",
    }
    assert statements["LakeKey"]["Action"] == [
        "kms:Decrypt",
        "kms:GenerateDataKey",
        "kms:DescribeKey",
    ]
    assert statements["LakeKey"]["Resource"] == KMS_ARN
    assert statements["OpsAlert"]["Resource"] == OPS_ARN
    assert statements["Logs"]["Resource"] == f"{LOG_ARN}:log-stream:*"
    assert "managed_policy_arns" not in resources("aws_iam_role")["geoip_refresh"]
    for kind in ["aws_iam_role_policy_attachment", "aws_iam_policy_attachment"]:
        assert not resources(kind)


def test_geoip_glue_tables_always_created_and_match_schemas(tmp_path):
    table = resources("aws_glue_catalog_table")["geoip"]
    setting(table, "for_each", "local.geoip_tables")
    setting(table, "name", "each.key")
    setting(table, "database_name", "aws_glue_catalog_database.landing.name")
    setting(table, "table_type", '"EXTERNAL_TABLE"')
    setting(table, "compressed", "true")
    setting(table, '"compressionType"', '"gzip"')
    setting(table, "serialization_library", '"org.openx.data.jsonserde.JsonSerDe"')
    setting(
        table,
        '"storage.location.template"',
        '"s3://${aws_s3_bucket.raw.id}/${each.value.prefix}/ingest_date=$${ingest_date}/"',
    )
    assert re.findall(
        r'partition_keys\s*{\s*name\s*=\s*"(.*?)"\s*type\s*=\s*"string"\s*}',
        table,
    ) == ["ingest_date"]

    for table_name, schema_path in SCHEMA_FILES.items():
        expected = json.loads(schema_path.read_text())
        result = console(tmp_path, LAKE, f'jsonencode(jsondecode(file("{schema_path}")))')
        assert result.returncode == 0, f"{table_name}: {result.stderr}"
        assert json.loads(json.loads(result.stdout)) == expected


def test_secret_lambda_schedule_and_environment_wiring(tmp_path):
    secret = resources("aws_secretsmanager_secret")["maxmind_geolite2"]
    setting(secret, "count", "var.enable_geoip_refresh ? 1 : 0")
    setting(secret, "name", "local.geoip_secret_name")
    setting(secret, "kms_key_id", "var.kms_key_arn")
    setting(secret, "recovery_window_in_days", "var.force_destroy ? 0 : 7")

    fn = resources("aws_lambda_function")["geoip_refresh"]
    for key, value in {
        "count": "var.enable_geoip_refresh ? 1 : 0",
        "function_name": "local.geoip_refresh_name",
        "role": "aws_iam_role.geoip_refresh[0].arn",
        "handler": '"handler.lambda_handler"',
        "runtime": '"python3.13"',
        "architectures": '["arm64"]',
        "memory_size": "1769",
        "timeout": "600",
        "filename": "data.archive_file.geoip_refresh[0].output_path",
        "source_code_hash": "data.archive_file.geoip_refresh[0].output_base64sha256",
        "RAW_BUCKET": "aws_s3_bucket.raw.id",
        "KMS_KEY_ARN": "var.kms_key_arn",
        "SECRET_ARN": "aws_secretsmanager_secret.maxmind_geolite2[0].arn",
        "DATA_ORIGIN": "var.data_origin",
        "OPS_TOPIC_ARN": "aws_sns_topic.ops.arn",
    }.items():
        setting(fn, key, value)

    schedule = resources("aws_cloudwatch_event_rule")["geoip_refresh_schedule"]
    setting(
        schedule, "count", "var.enable_geoip_refresh && var.geoip_refresh_schedule_enabled ? 1 : 0"
    )
    setting(schedule, "schedule_expression", "var.geoip_refresh_schedule_expression")

    # Default off in module (keeps security-replay off), enabled by default in security-live.
    module_default = console(tmp_path, LAKE, "var.enable_geoip_refresh")
    assert module_default.returncode == 0
    assert json.loads(module_default.stdout) is False
    assert re.search(r'variable "enable_geoip_refresh"\s*{[^}]*default\s*=\s*true', LIVE_HCL, re.S)

    # CLI synchronous invoke read timeout must exceed Lambda timeout with AWS retries disabled
    cli_src = (ROOT / "tools/geoip_refresh.py").read_text()
    read_timeout = int(re.search(r'"--cli-read-timeout",\s*"(\d+)"', cli_src)[1])
    assert read_timeout > 600
    assert "AWS_MAX_ATTEMPTS" in cli_src

    bad_expr = console(
        tmp_path,
        LAKE,
        "var.geoip_refresh_schedule_expression",
        {"geoip_refresh_schedule_expression": "every wednesday"},
    )
    assert bad_expr.returncode != 0


def test_geoip_refresh_archive_packages_cleanly_and_imports_isolated(tmp_path):
    body = re.search(r'^data "archive_file" "geoip_refresh" {(.*?)^}', LAKE_HCL, re.M | re.S)[1]
    setting(body, "type", '"zip"')
    setting(body, "source_dir", '"${path.module}/../../../ingestion/geoip_refresh"')
    excludes = json.loads(re.search(r"excludes\s*=\s*(\[.*?\])", body)[1])

    source_dir = ROOT / "ingestion/geoip_refresh"
    zip_path = tmp_path / "geoip_refresh.zip"
    with zipfile.ZipFile(zip_path, "w") as package:
        for path in sorted(source_dir.rglob("*")):
            if not path.is_file():
                continue
            rel = path.relative_to(source_dir).as_posix()
            if any(fnmatchcase(rel, pat) for pat in excludes):
                continue
            package.write(path, rel)
        assert {
            "handler.py",
            "city_blocks_schema.json",
            "city_locations_schema.json",
            "asn_blocks_schema.json",
        } <= set(package.namelist())
        package.extractall(tmp_path / "lambda")

    result = subprocess.run(  # noqa: S603 -- isolated interpreter, fixed code, offline
        [
            sys.executable,
            "-I",
            "-c",
            "import sys; sys.path.insert(0, sys.argv[1]); "
            "from handler import lambda_handler, process_refresh; "
            "print(callable(lambda_handler))",
            str(tmp_path / "lambda"),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "True"
