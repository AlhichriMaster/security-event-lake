"""Provider-free proofs of the normaliser's frozen Terraform contract."""

import json
import re
import shutil
import subprocess
import sys
import zipfile
from fnmatch import fnmatchcase

import pytest
from test_raw_landing import render_binding, setting
from test_sec_lake_policies import LAKE, LAKE_HCL, LIVE_HCL, ROOT, console, resources

from ingestion.normaliser.handler import SCHEMAS

ACCOUNT = "111111111111"
RAW_ARN = "arn:aws:s3:::sec-live-raw-offline"
LANDING_ARN = "arn:aws:s3:::sec-live-landing-offline"
KMS_ARN = f"arn:aws:kms:us-east-1:{ACCOUNT}:key/offline-test"
QUEUE_ARN = f"arn:aws:sqs:us-east-1:{ACCOUNT}:sec-live-raw-objects"
LOG_ARN = f"arn:aws:logs:us-east-1:{ACCOUNT}:log-group:/aws/lambda/sec-live-normaliser"
# AWS's public layer publisher is intentionally the sole non-fixture account ID.
LAYER = "arn:aws:lambda:us-east-1:336392948345:layer:AWSSDKPandas-Python313-Arm64:17"


def test_execution_policy_exact_frozen_permissions(tmp_path):
    policy = render_binding(
        tmp_path,
        "aws_iam_role_policy",
        "normaliser",
        "policy",
        {
            "aws_s3_bucket.raw.arn": RAW_ARN,
            "aws_s3_bucket.landing.arn": LANDING_ARN,
            "var.kms_key_arn": KMS_ARN,
            "aws_sqs_queue.raw_objects.arn": QUEUE_ARN,
            "aws_cloudwatch_log_group.normaliser.arn": LOG_ARN,
        },
    )
    assert policy == {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:GetObjectVersion"],
                "Resource": [f"{RAW_ARN}/cloudtrail/*", f"{RAW_ARN}/guardduty/AWSLogs/*"],
            },
            {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"{LANDING_ARN}/landing/*"},
            {
                "Effect": "Allow",
                "Action": ["kms:Decrypt", "kms:GenerateDataKey"],
                "Resource": KMS_ARN,
            },
            {
                "Effect": "Allow",
                "Action": [
                    "sqs:ReceiveMessage",
                    "sqs:DeleteMessage",
                    "sqs:GetQueueAttributes",
                    "sqs:ChangeMessageVisibility",
                ],
                "Resource": QUEUE_ARN,
            },
            {
                "Effect": "Allow",
                "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
                "Resource": f"{LOG_ARN}:log-stream:*",
            },
        ],
    }
    setting(resources("aws_iam_role_policy")["normaliser"], "role", "aws_iam_role.normaliser.id")
    assert "managed_policy_arns" not in resources("aws_iam_role")["normaliser"]
    for kind in ["aws_iam_role_policy_attachment", "aws_iam_policy_attachment"]:
        assert not resources(kind)


def test_trust_policy_allows_only_lambda_from_current_account(tmp_path):
    assert render_binding(
        tmp_path,
        "aws_iam_role",
        "normaliser",
        "assume_role_policy",
        {"data.aws_caller_identity.current.account_id": ACCOUNT},
    ) == {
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


def test_function_configuration_and_log_group():
    function = resources("aws_lambda_function")["normaliser"]
    for name, value in {
        "function_name": '"${var.name_prefix}-${var.env}-normaliser"',
        "role": "aws_iam_role.normaliser.arn",
        "handler": '"handler.lambda_handler"',
        "runtime": '"python3.13"',
        "architectures": '["arm64"]',
        "memory_size": "var.normaliser_memory_mb",
        "timeout": "var.normaliser_timeout_seconds",
        "layers": "var.normaliser_layer_arns",
        "filename": "data.archive_file.normaliser.output_path",
        "source_code_hash": "data.archive_file.normaliser.output_base64sha256",
    }.items():
        setting(function, name, value)
    environment = re.search(r"environment\s*{\s*variables\s*=\s*{([^}]+)}\s*}", function)
    assert environment
    for name, value in {
        "LANDING_BUCKET": "aws_s3_bucket.landing.id",
        "DATA_ORIGIN": "var.data_origin",
        "NORMALISER_VERSION": "data.archive_file.normaliser.output_base64sha256",
    }.items():
        setting(environment[1], name, value)
    dependencies = re.search(r"depends_on\s*=\s*\[([^]]+)\]", function)
    assert dependencies
    assert "aws_cloudwatch_log_group.normaliser" in dependencies[1]
    assert "aws_iam_role_policy.normaliser" in dependencies[1]
    logs = resources("aws_cloudwatch_log_group")["normaliser"]
    setting(logs, "name", '"/aws/lambda/${var.name_prefix}-${var.env}-normaliser"')
    setting(logs, "retention_in_days", "var.normaliser_log_retention_days")
    setting(
        resources("aws_iam_role")["normaliser"],
        "name",
        '"${var.name_prefix}-${var.env}-normaliser"',
    )


def test_queue_trigger_settings():
    mapping = resources("aws_lambda_event_source_mapping")["normaliser"]
    for name, value in {
        "event_source_arn": "aws_sqs_queue.raw_objects.arn",
        "function_name": "aws_lambda_function.normaliser.arn",
        "batch_size": "10",
        "maximum_batching_window_in_seconds": "0",
        "function_response_types": '["ReportBatchItemFailures"]',
        "enabled": "true",
    }.items():
        setting(mapping, name, value)
    assert re.search(r"scaling_config\s*{\s*maximum_concurrency\s*=\s*2\s*}", mapping)
    dependencies = re.search(r"depends_on\s*=\s*\[([^]]+)\]", mapping)
    assert dependencies
    for dependency in [
        "aws_iam_role_policy.normaliser",
        "aws_s3_bucket_policy.landing",
        "aws_s3_bucket_ownership_controls.landing",
        "aws_s3_bucket_server_side_encryption_configuration.landing",
    ]:
        assert dependency in dependencies[1]


def test_defaults(tmp_path):
    result = console(
        tmp_path,
        LAKE,
        "jsonencode([var.landing_retention_days, var.normaliser_log_retention_days, "
        "var.normaliser_memory_mb, var.normaliser_timeout_seconds, "
        "var.normaliser_layer_arns, var.raw_queue_visibility_timeout_seconds])",
    )
    assert result.returncode == 0, result.stderr
    assert not result.stderr
    assert json.loads(json.loads(result.stdout)) == [30, 30, 512, 60, [LAYER], 360]
    assert re.search(
        r'variable "normaliser_layer_arns" {[^}]*type\s*=\s*list\(string\)',
        (LAKE / "variables.tf").read_text(),
    )


@pytest.mark.parametrize(
    "timeout, visibility, valid", [(60, 360, True), (61, 360, False), (61, 366, True)]
)
def test_visibility_validation(tmp_path, timeout, visibility, valid):
    result = console(
        tmp_path,
        LAKE,
        "var.normaliser_timeout_seconds",
        {
            "normaliser_timeout_seconds": timeout,
            "raw_queue_visibility_timeout_seconds": visibility,
        },
    )
    if valid:
        assert result.returncode == 0, result.stderr
        assert not result.stderr
    else:
        assert "Invalid value for variable" in result.stderr
        assert "at least 6 * normaliser_timeout_seconds" in " ".join(result.stderr.split())


def test_landing_storage_and_tls_policy(tmp_path):
    bucket = resources("aws_s3_bucket")["landing"]
    setting(bucket, "bucket", '"${var.name_prefix}-${var.env}-landing-${random_id.suffix.hex}"')
    setting(bucket, "force_destroy", "var.force_destroy")
    ownership = resources("aws_s3_bucket_ownership_controls")["landing"]
    setting(ownership, "object_ownership", '"BucketOwnerEnforced"')
    encryption = resources("aws_s3_bucket_server_side_encryption_configuration")["landing"]
    setting(encryption, "bucket_key_enabled", "true")
    setting(encryption, "sse_algorithm", '"aws:kms"')
    setting(encryption, "kms_master_key_id", "var.kms_key_arn")
    for body in resources("aws_s3_bucket_versioning").values():
        assert "aws_s3_bucket.landing" not in body
    lifecycle = resources("aws_s3_bucket_lifecycle_configuration")["landing"]
    setting(lifecycle, "bucket", "aws_s3_bucket.landing.id")
    setting(lifecycle, "status", '"Enabled"')
    assert re.search(r"\bfilter\s*{\s*}", lifecycle)
    assert re.search(r"\bexpiration\s*{\s*days\s*=\s*var.landing_retention_days\s*}", lifecycle)
    assert re.search(
        r"abort_incomplete_multipart_upload\s*{\s*days_after_initiation\s*=\s*7\s*}", lifecycle
    )
    assert render_binding(
        tmp_path,
        "aws_s3_bucket_policy",
        "landing",
        "policy",
        {"aws_s3_bucket.landing.arn": LANDING_ARN},
    ) == {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "DenyInsecureTransport",
                "Effect": "Deny",
                "Principal": "*",
                "Action": "s3:*",
                "Resource": [LANDING_ARN, f"{LANDING_ARN}/*"],
                "Condition": {"Bool": {"aws:SecureTransport": "false"}},
            }
        ],
    }


def test_archive_provider_paths_and_ignore():
    archive = re.search(r'^data "archive_file" "normaliser" {\n(.*?)^}', LAKE_HCL, re.M | re.S)
    assert archive
    setting(archive[1], "type", '"zip"')
    setting(archive[1], "source_dir", '"${path.module}/../../../ingestion/normaliser"')
    setting(archive[1], "output_path", '"${path.root}/.build/normaliser.zip"')
    excludes = re.search(r"excludes\s*=\s*(\[[^]]*\])", archive[1])
    assert excludes
    assert {"__pycache__", "__pycache__/**"} <= set(json.loads(excludes[1]))
    assert re.search(
        r'archive\s*=\s*{\s*source\s*=\s*"hashicorp/archive"\s*version\s*=\s*"~> 2.7"\s*}',
        (LAKE / "versions.tf").read_text(),
    )
    git = shutil.which("git")
    assert git
    result = subprocess.run(  # noqa: S603 -- fixed executable and arguments, no shell
        [git, "check-ignore", "infra/envs/security-live/.build/normaliser.zip"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr


def test_normaliser_archive_includes_shared_schema_and_imports(tmp_path):
    archive = re.search(r'^data "archive_file" "normaliser" {\n(.*?)^}', LAKE_HCL, re.M | re.S)[1]
    excludes = json.loads(re.search(r"excludes\s*=\s*(\[[^]]*\])", archive)[1])
    source = re.search(r'source_dir\s*=\s*"([^"]+)"', archive)[1]
    source = LAKE / source.removeprefix("${path.module}/")
    with zipfile.ZipFile(tmp_path / "normaliser.zip", "w") as package:
        for path in source.rglob("*"):
            relative = path.relative_to(source).as_posix()
            if path.is_file() and not any(fnmatchcase(relative, pattern) for pattern in excludes):
                package.write(path, relative)
        assert {"handler.py", "schemas.json"} <= set(package.namelist())
        package.extractall(tmp_path / "lambda")
    result = subprocess.run(  # noqa: S603 -- isolated interpreter, fixed code, offline
        [
            sys.executable,
            "-I",
            "-c",
            "import sys; sys.path.insert(0, sys.argv[1]); import handler; "
            "print({k: str(v) for k, v in handler.SCHEMAS.items()})",
            str(tmp_path / "lambda"),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == str({name: str(schema) for name, schema in SCHEMAS.items()})


def test_resources_exist_in_every_lake_env_and_outputs_are_wired():
    for kind, name in [
        ("aws_s3_bucket", "landing"),
        ("aws_iam_role", "normaliser"),
        ("aws_iam_role_policy", "normaliser"),
        ("aws_cloudwatch_log_group", "normaliser"),
        ("aws_lambda_function", "normaliser"),
        ("aws_lambda_event_source_mapping", "normaliser"),
    ]:
        assert not re.search(r"\b(count|for_each)\s*=", resources(kind)[name])
    for name, reference in {
        "landing_bucket": "aws_s3_bucket.landing.id",
        "normaliser_function_name": "aws_lambda_function.normaliser.function_name",
        "landing_database_name": "aws_glue_catalog_database.landing.name",
    }.items():
        for hcl, value in [(LAKE_HCL, reference), (LIVE_HCL, f"module.sec_lake.{name}")]:
            output = re.search(rf'^output "{name}" {{\n(.*?)^}}', hcl, re.MULTILINE | re.DOTALL)
            assert output
            setting(output[1], "value", value)


@pytest.fixture
def landing_tables(tmp_path):
    # Evaluate the actual HCL literal with Terraform, without loading providers.
    catalog = (LAKE / "landing-catalog.tf").read_text()
    tables = re.search(r"^  landing_tables\s*=\s*(\{.*?^  })", catalog, re.M | re.S)
    assert tables
    expression = tables[1].replace(
        "local.event_columns",
        f'jsondecode(file("{ROOT / "ingestion/normaliser/schemas.json"}"))',
    )
    result = console(tmp_path, LAKE, f"jsonencode({expression})")
    assert result.returncode == 0, result.stderr
    assert not result.stderr
    return json.loads(json.loads(result.stdout))


def test_catalog_columns_match_arrow_schemas_and_json_contracts(landing_tables):
    assert set(landing_tables) == {*SCHEMAS, "receipts", "rejects"}
    hive_types = {
        "string": "string",
        "bool": "boolean",
        "int32": "int",
        "int64": "bigint",
        "double": "double",
        "timestamp[us, tz=UTC]": "timestamp",
    }
    for name, schema in SCHEMAS.items():
        assert landing_tables[name] == {
            "prefix": name,
            "format": "parquet",
            "columns": [{"name": f.name, "type": hive_types[str(f.type)]} for f in schema],
        }
    receipt_columns = {
        "object_hash": "string",
        "source_file": "string",
        "source_bucket": "string",
        "source_key": "string",
        "source_version_id": "string",
        "etag": "string",
        "source_kind": "string",
        "source_record_count": "bigint",
        "rows_per_table": "map<string,bigint>",
        "rejected_count": "bigint",
        "rejects_by_reason": "map<string,bigint>",
        "_ingested_at": "timestamp",
        "_run_id": "string",
        "data_origin": "string",
        "normaliser_version": "string",
    }
    for name, columns in {
        "receipts": receipt_columns,
        "rejects": {"reason": "string", "index": "bigint", "record": "string"},
    }.items():
        assert landing_tables[name] == {
            "prefix": f"_{name}",
            "format": "json",
            "columns": [{"name": name, "type": kind} for name, kind in columns.items()],
        }


def test_every_landing_table_uses_projection_and_correct_storage(landing_tables):
    database = resources("aws_glue_catalog_database")["landing"]
    setting(database, "name", '"${var.name_prefix}_${var.env}_landing"')
    assert set(resources("aws_glue_catalog_table")) == {
        "landing",
        "staged",
        "projection",
        "projection_batch",
        "iam_inventory",
        "geoip",
    }
    table = resources("aws_glue_catalog_table")["landing"]
    setting(table, "for_each", "local.landing_tables")
    setting(table, "name", "each.key")
    setting(table, "database_name", "aws_glue_catalog_database.landing.name")
    setting(table, "table_type", '"EXTERNAL_TABLE"')
    for name, value in {
        "EXTERNAL": "TRUE",
        "projection.enabled": "true",
        "projection.arrival_date.type": "date",
        "projection.arrival_date.format": "yyyy-MM-dd",
        "projection.arrival_date.range": "2026-12-01,NOW",
        "projection.arrival_date.interval": "1",
        "projection.arrival_date.interval.unit": "DAYS",
        "projection.arrival_hour.type": "integer",
        "projection.arrival_hour.range": "0,23",
        "projection.arrival_hour.digits": "2",
        "storage.location.template": (
            "s3://${aws_s3_bucket.landing.id}/landing/${each.value.prefix}/"
            "arrival_date=$${arrival_date}/arrival_hour=$${arrival_hour}/"
        ),
    }.items():
        setting(table, re.escape(f'"{name}"'), json.dumps(value))
    assert re.findall(
        r'partition_keys\s*{\s*name\s*=\s*"(.*?)"\s*type\s*=\s*"string"\s*}', table
    ) == ["arrival_date", "arrival_hour"]
    setting(table, "location", '"s3://${aws_s3_bucket.landing.id}/landing/${each.value.prefix}/"')
    for attr, parquet, json_format in [
        (
            "input_format",
            "org.apache.hadoop.hive.ql.io.parquet.MapredParquetInputFormat",
            "org.apache.hadoop.mapred.TextInputFormat",
        ),
        (
            "output_format",
            "org.apache.hadoop.hive.ql.io.parquet.MapredParquetOutputFormat",
            "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
        ),
        (
            "serialization_library",
            "org.apache.hadoop.hive.ql.io.parquet.serde.ParquetHiveSerDe",
            "org.openx.data.jsonserde.JsonSerDe",
        ),
    ]:
        setting(table, attr, f'each.value.format == "parquet" ? "{parquet}" : "{json_format}"')
    setting(
        table,
        '"compressionType"',
        'each.key == "rejects" ? "gzip" : each.value.format == "parquet" ? "snappy" : "none"',
    )
    setting(table, "compressed", 'each.value.format == "parquet" || each.key == "rejects"')
    assert re.search(
        r'dynamic "columns"\s*{\s*for_each\s*=\s*each.value.columns\s*content\s*{'
        r"\s*name\s*=\s*columns.value.name\s*type\s*=\s*columns.value.type",
        table,
    )
    assert "timestamp.formats" in table
    assert "open_table_format_input" not in table
    assert len(landing_tables) == 5


@pytest.mark.parametrize("origin", ["live", "capture", "synthetic", "import", "invalid"])
def test_data_origin_validation(tmp_path, origin):
    result = console(tmp_path, LAKE, "var.data_origin", {"data_origin": origin})
    if origin == "invalid":
        assert "data_origin must be live, capture, synthetic, or import" in result.stderr
    else:
        assert result.returncode == 0, result.stderr
        assert not result.stderr
        assert json.loads(result.stdout) == origin


def test_data_origin_default_and_environment_wiring(tmp_path):
    result = console(tmp_path, LAKE, "var.data_origin")
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == "live"
    for env, label in [("security-live", "live")]:
        root = ROOT / "infra/envs" / env
        main = (root / "main.tf").read_text()
        for module in ["platform", "sec_lake"]:
            block = re.search(rf'^module "{module}" {{\n(.*?)^}}', main, re.M | re.S)
            assert block
            setting(block[1], "source", f'"../../modules/{module}"')
            setting(block[1], "env", json.dumps(label))
        setting(block[1], "kms_key_arn", "module.platform.kms_key_arn")
        output = re.search(
            r'^output "landing_database_name" {{?\n(.*?)^}',
            (root / "outputs.tf").read_text(),
            re.M | re.S,
        )
        assert output
        setting(output[1], "value", "module.sec_lake.landing_database_name")
