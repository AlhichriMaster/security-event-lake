"""Offline proofs for GuardDuty delegation, S3 export, and sandbox membership (#25)."""

import json
import re

import pytest
from test_sec_lake_policies import (
    GD_CONFIG,
    LAKE,
    LAKE_HCL,
    LIVE,
    LIVE_HCL,
    ROOT,
    console,
    resources,
)


def setting(body, name, expression):
    assert re.search(rf"^\s*{name}\s*=\s*{re.escape(expression)}\s*$", body, re.MULTILINE)


@pytest.mark.parametrize("config, expected", [(None, 0), (GD_CONFIG, 1)])
def test_guardduty_resources_are_gated_by_var_guardduty(tmp_path, config, expected):
    for resource_type, name in [
        ("aws_guardduty_detector", "main"),
        ("aws_guardduty_organization_configuration", "main"),
        ("aws_guardduty_member", "sandbox"),
        ("aws_guardduty_publishing_destination", "raw"),
    ]:
        body = resources(resource_type)[name]
        count = re.search(r"\bcount\s*=\s*([^\n]+)", body)
        assert count, f"{resource_type}.{name} missing count"
        result = console(tmp_path, LAKE, count[1], {"guardduty": config})
        assert result.returncode == 0, result.stderr
        assert not result.stderr
        assert json.loads(result.stdout) == expected

    features = resources("aws_guardduty_detector_feature")["disabled_plans"]
    assert "var.guardduty != null" in features
    org_features = resources("aws_guardduty_organization_configuration_feature")["disabled_plans"]
    assert "var.guardduty != null" in org_features
    mem_features = resources("aws_guardduty_member_detector_feature")["sandbox_disabled_plans"]
    assert "var.guardduty != null" in mem_features
    assert len(resources("aws_s3_object")) == 0


def test_guardduty_detector_org_member_and_export_settings():
    detector = resources("aws_guardduty_detector")["main"]
    setting(detector, "enable", "true")
    setting(detector, "finding_publishing_frequency", "var.guardduty.finding_publishing_frequency")

    features = resources("aws_guardduty_detector_feature")["disabled_plans"]
    setting(features, "detector_id", "aws_guardduty_detector.main[0].id")
    setting(features, "name", "each.value")
    setting(features, "status", '"DISABLED"')
    for plan_name in [
        "S3_DATA_EVENTS",
        "EKS_AUDIT_LOGS",
        "RDS_LOGIN_EVENTS",
        "LAMBDA_NETWORK_LOGS",
        "EBS_MALWARE_PROTECTION",
        "RUNTIME_MONITORING",
    ]:
        assert f'"{plan_name}"' in LAKE_HCL

    org = resources("aws_guardduty_organization_configuration")["main"]
    setting(org, "detector_id", "aws_guardduty_detector.main[0].id")
    setting(org, "auto_enable_organization_members", '"NONE"')

    org_features = resources("aws_guardduty_organization_configuration_feature")["disabled_plans"]
    setting(org_features, "detector_id", "aws_guardduty_detector.main[0].id")
    setting(org_features, "name", "each.value")
    setting(org_features, "auto_enable", '"NONE"')

    member = resources("aws_guardduty_member")["sandbox"]
    setting(member, "account_id", "var.guardduty.sandbox_account_id")
    setting(member, "detector_id", "aws_guardduty_detector.main[0].id")
    setting(member, "email", "var.guardduty.sandbox_account_email")
    setting(member, "invite", "false")
    assert re.search(r"lifecycle\s*{\s*ignore_changes\s*=\s*\[email,\s*invite\]\s*}", member)
    assert re.search(
        r"depends_on\s*=\s*\[[^\]]*aws_guardduty_organization_configuration\.main",
        member,
    )

    mem_features = resources("aws_guardduty_member_detector_feature")["sandbox_disabled_plans"]
    setting(mem_features, "detector_id", "aws_guardduty_detector.main[0].id")
    setting(mem_features, "account_id", "var.guardduty.sandbox_account_id")
    setting(mem_features, "name", "each.value")
    setting(mem_features, "status", '"DISABLED"')

    dest = resources("aws_guardduty_publishing_destination")["raw"]
    setting(dest, "detector_id", "aws_guardduty_detector.main[0].id")
    setting(dest, "destination_arn", '"${aws_s3_bucket.raw.arn}/guardduty"')
    setting(dest, "destination_type", '"S3"')
    setting(dest, "kms_key_arn", "var.kms_key_arn")
    for dep in [
        "aws_s3_bucket_policy.raw",
        "aws_s3_bucket_ownership_controls.raw",
        "aws_s3_bucket_server_side_encryption_configuration.raw",
    ]:
        assert dep in dest

    # No infra module manages S3 objects, keeping CI plan's deny-object-reads valid.
    for path in (ROOT / "infra").rglob("*.tf"):
        if ".terraform" not in path.parts:
            assert 'resource "aws_s3_object"' not in path.read_text(), str(path)


def test_live_and_replay_guardduty_wiring():
    live = re.search(r'^module "sec_lake" {\n(.*?)^}', LIVE_HCL, re.MULTILINE | re.DOTALL)
    assert live
    assert "guardduty = var.enable_guardduty ?" in live[1]
    assert "sandbox_account_id    = var.sandbox_account_id" in live[1]
    assert "sandbox_account_email = var.sandbox_account_email" in live[1]

    replay_hcl = (ROOT / "infra/envs/security-replay/main.tf").read_text()
    assert "guardduty" not in replay_hcl

    for name, reference in {
        "guardduty_detector_id": "one(aws_guardduty_detector.main[*].id)",
        "guardduty_detector_arn": "one(aws_guardduty_detector.main[*].arn)",
        "guardduty_publishing_destination_id": (
            "one(aws_guardduty_publishing_destination.raw[*].destination_id)"
        ),
    }.items():
        for hcl, value in [(LAKE_HCL, reference), (LIVE_HCL, f"module.sec_lake.{name}")]:
            output = re.search(rf'^output "{name}" {{\n(.*?)^}}', hcl, re.MULTILINE | re.DOTALL)
            assert output, name
            setting(output[1], "value", value)


@pytest.mark.parametrize(
    "overrides",
    [
        {"guardduty": GD_CONFIG | {"sandbox_account_id": "bad"}},
        {"guardduty": GD_CONFIG | {"sandbox_account_email": "not-an-email"}},
        {"guardduty": GD_CONFIG | {"finding_publishing_frequency": "FIVE_MINUTES"}},
    ],
)
def test_invalid_module_guardduty_inputs_rejected(tmp_path, overrides):
    result = console(tmp_path, LAKE, "var.guardduty", overrides)
    assert "Invalid value for variable" in result.stderr


@pytest.mark.parametrize(
    "overrides",
    [
        {"enable_guardduty": True},
        {"enable_guardduty": True, "sandbox_account_id": "222222222222"},
        {"sandbox_account_id": "111111111111"},
        {"sandbox_account_id": "000000000000"},
        {"sandbox_account_id": "bad"},
        {"sandbox_account_email": "not-an-email"},
    ],
)
def test_invalid_live_guardduty_inputs_rejected(tmp_path, overrides):
    result = console(
        tmp_path,
        LIVE,
        "[var.enable_guardduty, var.sandbox_account_id, var.sandbox_account_email]",
        overrides,
    )
    assert "Invalid value for variable" in result.stderr


def test_normaliser_read_policy_covers_every_raw_eventbridge_wildcard():
    raw_arn = "arn:aws:s3:::sec-live-raw-offline"
    normaliser_policy = json.loads(
        (ROOT / "infra/modules/sec_lake/policies/normaliser.json.tftpl")
        .read_text()
        .replace("${raw_bucket_arn}", raw_arn)
        .replace("${landing_bucket_arn}", "arn:aws:s3:::sec-live-landing-offline")
        .replace("${kms_key_arn}", "arn:aws:kms:us-east-1:111111111111:key/test")
        .replace("${queue_arn}", "arn:aws:sqs:us-east-1:111111111111:sec-live-raw-objects")
        .replace("${log_group_arn}", "arn:aws:logs:us-east-1:111111111111:log-group:/aws/lambda/n")
    )
    read_stmt = next(s for s in normaliser_policy["Statement"] if "s3:GetObject" in s["Action"])
    prefixes = [res.removeprefix(f"{raw_arn}/").removesuffix("*") for res in read_stmt["Resource"]]
    pattern_files = sorted(
        (ROOT / "infra/modules/sec_lake/policies").glob("raw-*-pattern.json.tftpl")
    )
    assert len(pattern_files) >= 2
    for path in pattern_files:
        doc = json.loads(path.read_text().replace("${bucket_name}", "sec-live-raw-offline"))
        wildcard = doc["detail"]["object"]["key"][0]["wildcard"]
        assert any(wildcard.startswith(prefix) for prefix in prefixes), (
            f"{path.name} wildcard {wildcard!r} not covered by normaliser read prefixes {prefixes}"
        )
