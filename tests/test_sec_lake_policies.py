"""Offline proofs of the actual policy bindings, rendered without providers or AWS."""

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
LAKE = ROOT / "infra/modules/sec_lake"
LIVE = ROOT / "infra/envs/security-live"
LAKE_HCL = "\n".join(path.read_text() for path in sorted(LAKE.glob("*.tf")))
LIVE_HCL = "\n".join(path.read_text() for path in sorted(LIVE.glob("*.tf")))
TRAIL = {
    "name": "test-org-trail",
    "management_account_id": "000000000000",
    "organization_id": "o-exampleorgid",
}
LIVE_INPUTS = {
    "state_bucket_name": "sec-tfstate-offline-test",
    "aws_profile": "unused-offline-test",
    "region": "us-east-1",
    "security_account_id": "111111111111",
    "management_account_id": TRAIL["management_account_id"],
    "organization_id": TRAIL["organization_id"],
    "organization_trail_name": TRAIL["name"],
}
BUCKET_ARN = "arn:aws:s3:::sec-live-raw-offline"
TRAIL_ARN = "arn:aws:cloudtrail:us-east-1:000000000000:trail/test-org-trail"
DETECTOR_ARN = "arn:aws:guardduty:us-east-1:111111111111:detector/0123456789abcdef0123456789abcdef"
GD_CONFIG = {
    "sandbox_account_id": "222222222222",
    "sandbox_account_email": "sandbox@example.com",
}
LAKE_INPUTS = {
    "env": "live",
    "kms_key_arn": "arn:aws:kms:us-east-1:111111111111:key/offline-test",
    "organization_trail": TRAIL,
}


def resources(resource_type):
    # Like test_management_policies: blocks end at column zero; make validate
    # separately checks the complete configuration with Terraform's parser.
    return dict(
        re.findall(
            rf'^resource "{resource_type}" "([^"]+)" {{\n(.*?)^}}',
            LAKE_HCL,
            flags=re.MULTILINE | re.DOTALL,
        )
    )


def console(tmp_path, module, expression, overrides=None):
    shutil.copyfile(module / "variables.tf", tmp_path / "variables.tf")
    inputs = LAKE_INPUTS if module == LAKE else LIVE_INPUTS
    (tmp_path / "terraform.tfvars.json").write_text(json.dumps(inputs | (overrides or {})))
    (tmp_path / "expression.tf").write_text("locals {\n  result = " + expression + "\n}\n")
    terraform = shutil.which("terraform")
    assert terraform, "Terraform is required for the offline policy tests"
    return subprocess.run(  # noqa: S603 -- fixed executable, no shell or user command
        [terraform, f"-chdir={tmp_path}", "console", "-no-color"],
        input="local.result\n",
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )


def rendered(result):
    assert result.returncode == 0, result.stderr
    assert not result.stderr, result.stderr
    policy = json.loads(json.loads(result.stdout))
    assert policy["Version"] == "2012-10-17"
    return policy["Statement"]


@pytest.fixture(
    params=[(None, None), (TRAIL, None), (TRAIL, GD_CONFIG)],
    ids=["without-trail", "with-trail", "with-trail-and-guardduty"],
)
def bucket_policy(request, tmp_path):
    trail, gd = request.param
    body = resources("aws_s3_bucket_policy")["raw"]
    binding = re.search(r"policy\s*=\s*(templatefile\(.*?\n  }\))", body, re.DOTALL)
    assert binding, "Raw bucket policy must use a readable template"
    arn = re.search(r"^  organization_trail_arn\s*=\s*(.+)$", LAKE_HCL, re.MULTILINE)
    assert arn
    arn_expression = arn[1].replace("${data.aws_region.current.region}", "us-east-1")
    expression = binding[1].replace("${path.module}", str(LAKE))
    expression = expression.replace("aws_s3_bucket.raw.arn", json.dumps(BUCKET_ARN))
    expression = expression.replace("local.organization_trail_arn", f"({arn_expression})")
    expression = expression.replace("aws_guardduty_detector.main[0].arn", json.dumps(DETECTOR_ARN))
    expression = expression.replace(
        "data.aws_caller_identity.current.account_id", json.dumps("111111111111")
    )
    expression = f"jsonencode(jsondecode({expression}))"
    return (
        trail,
        gd,
        rendered(
            console(tmp_path, LAKE, expression, {"organization_trail": trail, "guardduty": gd})
        ),
    )


def test_raw_policy_tls_and_exact_cloudtrail_permissions(bucket_policy):
    trail, gd, statements = bucket_policy
    assert statements[0] == {
        "Sid": "DenyInsecureTransport",
        "Effect": "Deny",
        "Principal": "*",
        "Action": "s3:*",
        "Resource": [BUCKET_ARN, f"{BUCKET_ARN}/*"],
        "Condition": {"Bool": {"aws:SecureTransport": "false"}},
    }
    if trail is None:
        assert len(statements) == 1
        assert "cloudtrail.amazonaws.com" not in json.dumps(statements)
        assert "guardduty.amazonaws.com" not in json.dumps(statements)
        return

    cloudtrail_allows = [
        s for s in statements[1:] if s["Principal"] == {"Service": "cloudtrail.amazonaws.com"}
    ]
    assert len(cloudtrail_allows) == 3
    for statement in cloudtrail_allows:
        assert statement["Effect"] == "Allow"
        assert "NotAction" not in statement
        assert "NotResource" not in statement
        assert "NotPrincipal" not in statement
    acl = [s for s in cloudtrail_allows if s["Action"] == "s3:GetBucketAcl"]
    assert len(acl) == 1
    assert acl[0]["Resource"] == BUCKET_ARN
    assert acl[0]["Condition"] == {"StringEquals": {"aws:SourceArn": TRAIL_ARN}}
    writes = [s for s in cloudtrail_allows if s["Action"] == "s3:PutObject"]
    assert len(writes) == 2
    assert {s["Resource"] for s in writes} == {
        f"{BUCKET_ARN}/cloudtrail/AWSLogs/000000000000/*",
        f"{BUCKET_ARN}/cloudtrail/AWSLogs/o-exampleorgid/*",
    }
    for statement in writes:
        assert statement["Condition"] == {
            "StringEquals": {
                "s3:x-amz-acl": "bucket-owner-full-control",
                "aws:SourceArn": TRAIL_ARN,
            }
        }

    gd_allows = [
        s for s in statements[1:] if s["Principal"] == {"Service": "guardduty.amazonaws.com"}
    ]
    if gd is None:
        assert not gd_allows
        assert len(statements) == 4
        return
    assert len(statements) == 6
    assert len(gd_allows) == 2
    gd_loc = next(s for s in gd_allows if s["Action"] == "s3:GetBucketLocation")
    assert gd_loc["Effect"] == "Allow"
    assert gd_loc["Resource"] == BUCKET_ARN
    assert gd_loc["Condition"] == {
        "StringEquals": {"aws:SourceAccount": "111111111111", "aws:SourceArn": DETECTOR_ARN}
    }
    gd_put = next(s for s in gd_allows if s["Action"] == "s3:PutObject")
    assert gd_put["Effect"] == "Allow"
    assert gd_put["Resource"] == f"{BUCKET_ARN}/guardduty/AWSLogs/*"
    assert gd_put["Condition"] == {
        "StringEquals": {"aws:SourceAccount": "111111111111", "aws:SourceArn": DETECTOR_ARN}
    }


def test_kms_binding_and_permissions(tmp_path):
    block = re.search(
        r"additional_kms_policy_documents\s*=\s*\[(.*?)\n  \]",
        LIVE_HCL,
        re.DOTALL,
    )
    assert block, "Platform KMS extension must pass a list of templatefile calls"
    templates = re.findall(r"templatefile\(.*?\n    \}\)", block[1], re.DOTALL)
    assert len(templates) == 2

    ct_expr = templates[0].replace("${path.module}", str(LIVE))
    assert re.findall(r"^\s+\w+\s*=\s*(.+)$", templates[0], re.MULTILINE) == [
        "var.region",
        "var.management_account_id",
        "var.organization_trail_name",
    ]
    ct_statements = rendered(console(tmp_path, LIVE, f"jsonencode(jsondecode({ct_expr}))"))
    assert len(ct_statements) == 2
    assert {s["Action"] for s in ct_statements} == {"kms:GenerateDataKey*", "kms:DescribeKey"}
    for statement in ct_statements:
        assert statement["Effect"] == "Allow"
        assert statement["Principal"] == {"Service": "cloudtrail.amazonaws.com"}
        assert statement["Resource"] == "*"
        assert "NotAction" not in statement
        assert "NotPrincipal" not in statement
        condition = {"StringEquals": {"aws:SourceArn": TRAIL_ARN}}
        if statement["Action"] == "kms:GenerateDataKey*":
            condition["StringLike"] = {
                "kms:EncryptionContext:aws:cloudtrail:arn": (
                    "arn:aws:cloudtrail:*:000000000000:trail/*"
                )
            }
        assert statement["Condition"] == condition
    assert "kms:Decrypt" not in json.dumps(ct_statements)

    gd_expr = templates[1].replace("${path.module}", str(LIVE))
    assert re.findall(r"^\s+\w+\s*=\s*(.+)$", templates[1], re.MULTILINE) == [
        "var.region",
        "var.security_account_id",
    ]
    gd_statements = rendered(console(tmp_path, LIVE, f"jsonencode(jsondecode({gd_expr}))"))
    assert gd_statements == [
        {
            "Sid": "GuardDutyGenerateDataKey",
            "Effect": "Allow",
            "Principal": {"Service": "guardduty.amazonaws.com"},
            "Action": "kms:GenerateDataKey",
            "Resource": "*",
            "Condition": {
                "StringEquals": {"aws:SourceAccount": "111111111111"},
                "ArnLike": {"aws:SourceArn": "arn:aws:guardduty:us-east-1:111111111111:detector/*"},
            },
        }
    ]


def test_trail_configuration_and_live_wiring():
    trails = resources("aws_cloudtrail")
    assert set(trails) == {"organization"}
    body = trails["organization"]
    for setting in [
        "is_organization_trail",
        "is_multi_region_trail",
        "include_global_service_events",
        "enable_log_file_validation",
        "enable_logging",
    ]:
        assert re.search(rf"\b{setting}\s*=\s*true", body)
    assert re.search(r"kms_key_id\s*=\s*var.kms_key_arn", body)
    assert re.search(r"s3_bucket_name\s*=\s*aws_s3_bucket.raw.id", body)
    assert re.search(r's3_key_prefix\s*=\s*"cloudtrail"', body)
    selector = re.findall(r"event_selector\s*{([^}]+)}", body)
    assert len(selector) == 1
    assert selector[0].split() == [
        "read_write_type",
        "=",
        '"All"',
        "include_management_events",
        "=",
        "true",
    ]
    for forbidden in [
        "data_resource",
        "insight_selector",
        "advanced_event_selector",
        "cloud_watch_logs",
        "sns_topic",
    ]:
        assert forbidden not in body
    assert re.search(r"depends_on\s*=\s*\[[^\]]*aws_s3_bucket_policy.raw", body)
    live = re.search(r'^module "sec_lake" {\n(.*?)^}', LIVE_HCL, re.MULTILINE | re.DOTALL)
    assert live
    assert re.search(r'env\s*=\s*"live"', live[1])
    assert re.search(r"kms_key_arn\s*=\s*module.platform.kms_key_arn", live[1])
    for field, variable in [
        ("name", "organization_trail_name"),
        ("management_account_id", "management_account_id"),
        ("organization_id", "organization_id"),
    ]:
        assert re.search(rf"\b{field}\s*=\s*var\.{variable}\b", live[1])


@pytest.mark.parametrize("trail, expected", [(None, 0), (TRAIL, 1)])
def test_trail_is_optional(tmp_path, trail, expected):
    body = resources("aws_cloudtrail")["organization"]
    count = re.search(r"\bcount\s*=\s*([^\n]+)", body)
    assert count
    result = console(tmp_path, LAKE, count[1], {"organization_trail": trail})
    assert result.returncode == 0, result.stderr
    assert not result.stderr
    assert json.loads(result.stdout) == expected
    assert re.search(r"value\s*=\s*one\(aws_cloudtrail.organization\[\*\].arn\)", LAKE_HCL)


def test_raw_storage_retains_current_objects():
    bucket = resources("aws_s3_bucket")["raw"]
    assert '"${var.name_prefix}-${var.env}-raw-${random_id.suffix.hex}"' in bucket
    assert re.search(r"force_destroy\s*=\s*var.force_destroy", bucket)
    ownership = resources("aws_s3_bucket_ownership_controls")["raw"]
    assert re.search(r'object_ownership\s*=\s*"BucketOwnerEnforced"', ownership)
    encryption = resources("aws_s3_bucket_server_side_encryption_configuration")["raw"]
    assert re.search(r"bucket_key_enabled\s*=\s*true", encryption)
    assert re.search(r'sse_algorithm\s*=\s*"aws:kms"', encryption)
    assert re.search(r"kms_master_key_id\s*=\s*var.kms_key_arn", encryption)
    versioning = resources("aws_s3_bucket_versioning")["raw"]
    assert re.search(r"bucket\s*=\s*aws_s3_bucket.raw.id", versioning)
    assert re.search(r'status\s*=\s*"Enabled"', versioning)
    lifecycle = resources("aws_s3_bucket_lifecycle_configuration")["raw"]
    assert not re.search(r"\bexpiration\s*{", lifecycle)
    assert re.search(r"noncurrent_days\s*=\s*var.raw_noncurrent_version_retention_days", lifecycle)
    assert re.search(r"days_after_initiation\s*=\s*7\b", lifecycle)
    assert re.search(r"depends_on\s*=\s*\[aws_s3_bucket_versioning.raw\]", lifecycle)


@pytest.mark.parametrize(
    "overrides",
    [
        {"env": "production"},
        {"organization_trail": TRAIL | {"management_account_id": "r-abcd"}},
        {"organization_trail": TRAIL | {"organization_id": "o-short"}},
        {"organization_trail": TRAIL | {"organization_id": "o-EXAMPLEORGID"}},
        {"organization_trail": TRAIL | {"name": "test*"}},
        {"organization_trail": TRAIL | {"name": "test..trail"}},
        {"organization_trail": TRAIL | {"name": "192.0.2.1"}},
        {"organization_trail": TRAIL | {"name": "ab"}},
        {"raw_noncurrent_version_retention_days": 0},
        {"raw_noncurrent_version_retention_days": 1.5},
    ],
)
def test_invalid_lake_inputs_are_rejected(tmp_path, overrides):
    result = console(
        tmp_path,
        LAKE,
        "[var.env, var.organization_trail, var.raw_noncurrent_version_retention_days]",
        overrides,
    )
    assert "Invalid value for variable" in result.stderr


@pytest.mark.parametrize(
    "overrides",
    [
        {"management_account_id": "r-abcd"},
        {"management_account_id": LIVE_INPUTS["security_account_id"]},
        {"organization_id": "o-short"},
        {"organization_trail_name": "test*"},
        {"organization_trail_name": "test..trail"},
        {"organization_trail_name": "192.0.2.1"},
    ],
)
def test_invalid_live_inputs_are_rejected(tmp_path, overrides):
    result = console(
        tmp_path,
        LIVE,
        "[var.management_account_id, var.organization_id, var.organization_trail_name]",
        overrides,
    )
    assert "Invalid value for variable" in result.stderr
