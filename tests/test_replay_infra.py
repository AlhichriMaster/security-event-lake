"""Offline checks for the security-replay stack and ADR-5 IAM isolation."""

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
REPLAY_DIR = ROOT / "infra/envs/security-replay"
LAKE = ROOT / "infra/modules/sec_lake"
LIVE_OUTPUTS = (ROOT / "infra/envs/security-live/outputs.tf").read_text()
LAKE_OUTPUTS = (LAKE / "outputs.tf").read_text()
REPLAY_MAIN = (REPLAY_DIR / "main.tf").read_text()
REPLAY_OUTPUTS = (REPLAY_DIR / "outputs.tf").read_text()


def _log_group(name):
    return f"arn:aws:logs:us-east-1:111111111111:log-group:/aws/lambda/{name}"


REPLAY_POLICY_CONTEXTS = {
    "normaliser.json.tftpl": {
        "raw_bucket_arn": "arn:aws:s3:::sec-replay-raw-abcd1234",
        "landing_bucket_arn": "arn:aws:s3:::sec-replay-landing-abcd1234",
        "queue_arn": "arn:aws:sqs:us-east-1:111111111111:sec-replay-raw-objects",
        "kms_key_arn": "arn:aws:kms:us-east-1:111111111111:key/replay-key",
        "log_group_arn": _log_group("sec-replay-normaliser"),
    },
    "merge.json.tftpl": {
        "workgroup_arn": "arn:aws:athena:us-east-1:111111111111:workgroup/sec-replay-writer",
        "glue_arn": "arn:aws:glue:us-east-1:111111111111",
        "landing_database": "sec_replay_landing",
        "staged_database": "sec_replay_staged",
        "ops_database": "sec_replay_ops",
        "landing_bucket_arn": "arn:aws:s3:::sec-replay-landing-abcd1234",
        "platform_bucket": "sec-replay-platform-abcd1234",
        "kms_key_arn": "arn:aws:kms:us-east-1:111111111111:key/replay-key",
        "state_table_arn": "arn:aws:dynamodb:us-east-1:111111111111:table/sec-replay-state",
        "ops_topic_arn": "arn:aws:sns:us-east-1:111111111111:sec-replay-ops",
        "log_group_arn": _log_group("sec-replay-merge"),
    },
    "cycle.json.tftpl": {
        "metric_namespace": "SecurityEventLake/sec-replay",
        "state_machine_arn": "arn:aws:states:us-east-1:111111111111:stateMachine:sec-replay-cycle",
        "execution_arn": "arn:aws:states:us-east-1:111111111111:execution:sec-replay-cycle:*",
        "workgroup_arn": "arn:aws:athena:us-east-1:111111111111:workgroup/sec-replay-writer",
        "glue_arn": "arn:aws:glue:us-east-1:111111111111",
        "ops_database": "sec_replay_ops",
        "platform_bucket": "sec-replay-platform-abcd1234",
        "kms_key_arn": "arn:aws:kms:us-east-1:111111111111:key/replay-key",
        "state_table_arn": "arn:aws:dynamodb:us-east-1:111111111111:table/sec-replay-state",
        "log_group_arn": _log_group("sec-replay-cycle"),
    },
    "cycle-start.json.tftpl": {
        "state_machine_arn": "arn:aws:states:us-east-1:111111111111:stateMachine:sec-replay-cycle",
        "log_group_arn": _log_group("sec-replay-cycle-start"),
    },
    "cycle-machine.json.tftpl": {
        "cycle_function_arn": "arn:aws:lambda:us-east-1:111111111111:function:sec-replay-cycle",
        "merge_function_arn": "arn:aws:lambda:us-east-1:111111111111:function:sec-replay-merge",
        "detect_function_arn": "arn:aws:lambda:us-east-1:111111111111:function:sec-replay-detect",
        "alerts_function_arn": "arn:aws:lambda:us-east-1:111111111111:function:sec-replay-alerts",
        "project_function_arn": "arn:aws:lambda:us-east-1:111111111111:function:sec-replay-project",
    },
    "detect.json.tftpl": {
        "workgroup_arn": "arn:aws:athena:us-east-1:111111111111:workgroup/sec-replay-writer",
        "glue_arn": "arn:aws:glue:us-east-1:111111111111",
        "staged_database": "sec_replay_staged",
        "platform_bucket": "sec-replay-platform-abcd1234",
        "kms_key_arn": "arn:aws:kms:us-east-1:111111111111:key/replay-key",
        "state_table_arn": "arn:aws:dynamodb:us-east-1:111111111111:table/sec-replay-state",
        "ops_topic_arn": "arn:aws:sns:us-east-1:111111111111:sec-replay-ops",
        "log_group_arn": _log_group("sec-replay-detect"),
    },
    "alerts.json.tftpl": {
        "state_table_arn": "arn:aws:dynamodb:us-east-1:111111111111:table/sec-replay-state",
        "kms_key_arn": "arn:aws:kms:us-east-1:111111111111:key/replay-key",
        "alerts_topic_arn": "arn:aws:sns:us-east-1:111111111111:sec-replay-alerts",
        "metric_namespace": "SecurityEventLake/sec-replay",
        "log_group_arn": _log_group("sec-replay-alerts"),
    },
    "project.json.tftpl": {
        "workgroup_arn": "arn:aws:athena:us-east-1:111111111111:workgroup/sec-replay-writer",
        "glue_arn": "arn:aws:glue:us-east-1:111111111111",
        "curated_database": "sec_replay_curated",
        "ops_database": "sec_replay_ops",
        "platform_bucket": "sec-replay-platform-abcd1234",
        "kms_key_arn": "arn:aws:kms:us-east-1:111111111111:key/replay-key",
        "state_table_arn": "arn:aws:dynamodb:us-east-1:111111111111:table/sec-replay-state",
        "ops_topic_arn": "arn:aws:sns:us-east-1:111111111111:sec-replay-ops",
        "log_group_arn": _log_group("sec-replay-project"),
    },
}


def module_block(hcl, name):
    match = re.search(rf'^module "{name}" {{\n(.*?)^}}', hcl, re.MULTILINE | re.DOTALL)
    assert match, f"missing module {name}"
    return match[1]


def test_security_replay_wires_disposable_isolated_lake():
    platform = module_block(REPLAY_MAIN, "platform")
    assert re.search(r'env\s*=\s*"replay"', platform)
    assert re.search(r"force_destroy\s*=\s*true", platform)

    lake = module_block(REPLAY_MAIN, "sec_lake")
    expected_settings = {
        "env": '"replay"',
        "kms_key_arn": "module.platform.kms_key_arn",
        "force_destroy": "true",
        "state_deletion_protection_enabled": "false",
        "data_origin": '"capture"',
        "enable_merge": "true",
        "cycle_schedule_enabled": "false",
        "ops_alert_emails": "var.ops_alert_emails",
        "alert_emails": "var.alert_emails",
        "writer_workgroup": "module.platform.writer_workgroup",
        "platform_bucket": "module.platform.platform_bucket",
        "run_log_table": "module.platform.run_log_table",
    }
    for key, value in expected_settings.items():
        assert re.search(rf"\b{key}\s*=\s*{re.escape(value)}", lake), f"missing {key}={value}"
    assert "organization_trail" not in lake


def test_replay_and_live_expose_cycle_and_alert_outputs():
    required_replay_outputs = {
        "platform",
        "raw_bucket",
        "raw_bucket_arn",
        "landing_bucket",
        "normaliser_function_name",
        "raw_queue_arn",
        "raw_queue_url",
        "raw_dlq_arn",
        "raw_dlq_url",
        "ops_topic_arn",
        "alerts_topic_arn",
        "raw_cloudtrail_rule_name",
        "landing_database_name",
        "merge_function_name",
        "state_table_name",
        "staged_database_name",
        "cycle_start_function_name",
        "cycle_state_machine_arn",
    }
    exported = set(re.findall(r'^output "([^"]+)"', REPLAY_OUTPUTS, re.MULTILINE))
    assert required_replay_outputs <= exported
    assert "organization_trail_arn" not in exported

    for name in ("cycle_state_machine_arn", "alerts_topic_arn"):
        assert re.search(rf'^output "{name}"', LAKE_OUTPUTS, re.MULTILINE)
        assert re.search(rf'^output "{name}"', LIVE_OUTPUTS, re.MULTILINE)


@pytest.mark.parametrize("template_name", sorted(REPLAY_POLICY_CONTEXTS))
def test_replay_iam_policies_are_strictly_scoped_to_replay(tmp_path, template_name):
    terraform = shutil.which("terraform")
    assert terraform, "Terraform is required for offline policy tests"
    template_path = LAKE / "policies" / template_name
    context = json.dumps(REPLAY_POLICY_CONTEXTS[template_name])
    expr = f'jsonencode(jsondecode(templatefile("{template_path}", {context})))'
    (tmp_path / "render.tf").write_text(f"locals {{\n  policy = {expr}\n}}\n")
    result = subprocess.run(  # noqa: S603 -- fixed executable, offline
        [terraform, f"-chdir={tmp_path}", "console", "-no-color"],
        input="local.policy\n",
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr
    rendered_text = json.loads(result.stdout)
    policy = json.loads(rendered_text)
    assert policy["Version"] == "2012-10-17"
    serialized = json.dumps(policy)
    assert "sec-live" not in serialized
    assert "sec_live" not in serialized
    assert "sec-replay" in serialized or "sec_replay" in serialized
    for statement in policy["Statement"]:
        assert statement["Effect"] == "Allow"
        resources = statement["Resource"]
        if isinstance(resources, str):
            resources = [resources]
        for resource in resources:
            if resource != "*":
                assert "sec-live" not in resource and "sec_live" not in resource
