"""Offline checks for the security-replay stack and ADR-5 IAM isolation."""

import json
import re
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPLAY_DIR = ROOT / "infra/envs/security-replay"
LAKE = ROOT / "infra/modules/sec_lake"
PLATFORM = ROOT / "infra/modules/platform"
LIVE_OUTPUTS = (ROOT / "infra/envs/security-live/outputs.tf").read_text()
LAKE_OUTPUTS = (LAKE / "outputs.tf").read_text()
REPLAY_MAIN = (REPLAY_DIR / "main.tf").read_text()
REPLAY_OUTPUTS = (REPLAY_DIR / "outputs.tf").read_text()
LAKE_HCL = "\n".join(path.read_text() for path in sorted(LAKE.glob("*.tf")))
PLATFORM_HCL = "\n".join(path.read_text() for path in sorted(PLATFORM.glob("*.tf")))

# Concrete replay values derived from security-replay/main.tf (env = "replay")
# and the resource naming patterns in modules/platform and modules/sec_lake.
REPLAY_EXPR_VALUES = {
    "data.aws_caller_identity.current.account_id": '"111111111111"',
    "data.aws_region.current.region": '"us-east-1"',
    "var.kms_key_arn": '"arn:aws:kms:us-east-1:111111111111:key/replay-key"',
    "var.writer_workgroup": '"sec-replay-writer"',
    "var.dbt_workgroup": '"sec-replay-dbt"',
    "var.platform_bucket": '"sec-replay-platform-abcd1234"',
    "var.organization_trail": "null",
    "local.organization_trail_arn": "null",
    "local.glue_arn": '"arn:aws:glue:us-east-1:111111111111"',
    "local.cycle_metric_namespace": '"SecurityEventLake/sec-replay"',
    "local.cycle_arn": '"arn:aws:states:us-east-1:111111111111:stateMachine:sec-replay-cycle"',
    "local.dbt_name": '"sec-replay-daily-dbt"',
    "local.dbt_arn": '"arn:aws:states:us-east-1:111111111111:stateMachine:sec-replay-daily-dbt"',
    "local.ops_database": '"sec_replay_ops"',
    "local.staged_database": '"sec_replay_staged"',
    "local.curated_database": '"sec_replay_curated"',
    "aws_s3_bucket.raw.id": '"sec-replay-raw-abcd1234"',
    "aws_s3_bucket.raw.arn": '"arn:aws:s3:::sec-replay-raw-abcd1234"',
    "aws_s3_bucket.landing.arn": '"arn:aws:s3:::sec-replay-landing-abcd1234"',
    "aws_sqs_queue.raw_objects.arn": '"arn:aws:sqs:us-east-1:111111111111:sec-replay-raw-objects"',
    "aws_sqs_queue.raw_objects_dlq.arn": (
        '"arn:aws:sqs:us-east-1:111111111111:sec-replay-raw-objects-dlq"'
    ),
    "aws_cloudwatch_event_rule.raw_cloudtrail.arn": (
        '"arn:aws:events:us-east-1:111111111111:rule/sec-replay-raw-cloudtrail"'
    ),
    "aws_cloudwatch_event_rule.raw_guardduty.arn": (
        '"arn:aws:events:us-east-1:111111111111:rule/sec-replay-raw-guardduty"'
    ),
    "aws_guardduty_detector.main[0].arn": (
        '"arn:aws:guardduty:us-east-1:111111111111:detector/replay"'
    ),
    "aws_cloudwatch_event_rule.cycle_failed[0].arn": (
        '"arn:aws:events:us-east-1:111111111111:rule/sec-replay-cycle-failed"'
    ),
    "aws_sns_topic.ops.arn": '"arn:aws:sns:us-east-1:111111111111:sec-replay-ops"',
    "aws_sns_topic.alerts[0].arn": '"arn:aws:sns:us-east-1:111111111111:sec-replay-alerts"',
    "aws_dynamodb_table.state[0].arn": (
        '"arn:aws:dynamodb:us-east-1:111111111111:table/sec-replay-state"'
    ),
    "aws_glue_catalog_database.landing.name": '"sec_replay_landing"',
    "aws_glue_catalog_database.staged[0].name": '"sec_replay_staged"',
    "aws_sfn_state_machine.cycle[0].arn": (
        '"arn:aws:states:us-east-1:111111111111:stateMachine:sec-replay-cycle"'
    ),
    "aws_lambda_function.cycle[0].arn": (
        '"arn:aws:lambda:us-east-1:111111111111:function:sec-replay-cycle"'
    ),
    "aws_lambda_function.merge[0].arn": (
        '"arn:aws:lambda:us-east-1:111111111111:function:sec-replay-merge"'
    ),
    "aws_lambda_function.detect[0].arn": (
        '"arn:aws:lambda:us-east-1:111111111111:function:sec-replay-detect"'
    ),
    "aws_lambda_function.alerts[0].arn": (
        '"arn:aws:lambda:us-east-1:111111111111:function:sec-replay-alerts"'
    ),
    "aws_lambda_function.project[0].arn": (
        '"arn:aws:lambda:us-east-1:111111111111:function:sec-replay-project"'
    ),
    "aws_lambda_function.maintain[0].arn": (
        '"arn:aws:lambda:us-east-1:111111111111:function:sec-replay-maintain"'
    ),
    "aws_lambda_function.dbt[0].arn": (
        '"arn:aws:lambda:us-east-1:111111111111:function:sec-replay-daily-dbt"'
    ),
    "aws_cloudwatch_log_group.normaliser.arn": (
        '"arn:aws:logs:us-east-1:111111111111:log-group:/aws/lambda/sec-replay-normaliser"'
    ),
    "aws_cloudwatch_log_group.merge[0].arn": (
        '"arn:aws:logs:us-east-1:111111111111:log-group:/aws/lambda/sec-replay-merge"'
    ),
    "aws_cloudwatch_log_group.cycle[0].arn": (
        '"arn:aws:logs:us-east-1:111111111111:log-group:/aws/lambda/sec-replay-cycle"'
    ),
    "aws_cloudwatch_log_group.cycle_start[0].arn": (
        '"arn:aws:logs:us-east-1:111111111111:log-group:/aws/lambda/sec-replay-cycle-start"'
    ),
    "aws_cloudwatch_log_group.detect[0].arn": (
        '"arn:aws:logs:us-east-1:111111111111:log-group:/aws/lambda/sec-replay-detect"'
    ),
    "aws_cloudwatch_log_group.alerts[0].arn": (
        '"arn:aws:logs:us-east-1:111111111111:log-group:/aws/lambda/sec-replay-alerts"'
    ),
    "aws_cloudwatch_log_group.project[0].arn": (
        '"arn:aws:logs:us-east-1:111111111111:log-group:/aws/lambda/sec-replay-project"'
    ),
    "aws_cloudwatch_log_group.maintain[0].arn": (
        '"arn:aws:logs:us-east-1:111111111111:log-group:/aws/lambda/sec-replay-maintain"'
    ),
    "aws_cloudwatch_log_group.dbt[0].arn": (
        '"arn:aws:logs:us-east-1:111111111111:log-group:/aws/lambda/sec-replay-daily-dbt"'
    ),
    "aws_cloudwatch_log_group.dbt_start[0].arn": (
        '"arn:aws:logs:us-east-1:111111111111:log-group:/aws/lambda/sec-replay-daily-dbt-start"'
    ),
    "aws_cloudwatch_log_group.iam_snapshot[0].arn": (
        '"arn:aws:logs:us-east-1:111111111111:log-group:/aws/lambda/sec-replay-iam-snapshot"'
    ),
    "aws_cloudwatch_log_group.geoip_refresh[0].arn": (
        '"arn:aws:logs:us-east-1:111111111111:log-group:/aws/lambda/sec-replay-geoip-refresh"'
    ),
    "aws_secretsmanager_secret.maxmind_geolite2[0].arn": (
        '"arn:aws:secretsmanager:us-east-1:111111111111:secret:sec-replay-maxmind-geolite2-AbCdEf"'
    ),
    "local.iam_snapshot_target_role_arns": "[]",
}


def module_block(hcl, name):
    match = re.search(rf'^module "{name}" {{\n(.*?)^}}', hcl, re.MULTILINE | re.DOTALL)
    assert match, f"missing module {name}"
    return match[1]


def iter_templatefile_calls():
    pattern = re.compile(
        r'templatefile\("\$\{path\.module\}/policies/([^"]+)",\s*(\{.*?\n\s*\})\)',
        re.DOTALL,
    )
    calls = []
    for tf_file in sorted(LAKE.glob("*.tf")):
        text = tf_file.read_text()
        for match in pattern.finditer(text):
            calls.append((tf_file.name, match.group(1), match.group(2)))
    return calls


def resolve_module_expressions(expr_map_text):
    resolved = expr_map_text
    # Substitute longer references first so prefix collisions cannot happen.
    for expr, literal in sorted(REPLAY_EXPR_VALUES.items(), key=lambda item: -len(item[0])):
        resolved = resolved.replace(expr, literal)
    # In security-replay, var.enable_merge is true; ops-topic uses var.enable_merge.
    resolved = re.sub(r"\bvar\.enable_merge\b", "true", resolved)
    # Cycle execution ARN uses local.cycle_name.
    resolved = resolved.replace("${local.cycle_name}", "sec-replay-cycle")
    # Remaining workgroup ARN builds from var.writer_workgroup.
    resolved = resolved.replace('${"sec-replay-writer"}', "sec-replay-writer")
    return resolved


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
        "enable_dbt_job": "true",
        "dbt_schedule_enabled": "false",
        "dbt_workgroup": "module.platform.dbt_workgroup",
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
        "maintain_function_name",
        "state_table_name",
        "staged_database_name",
        "cycle_start_function_name",
        "cycle_state_machine_arn",
        "merge_read_settle_seconds",
        "iam_inventory_table_name",
        "iam_snapshot_function_name",
        "iam_snapshot_role_arn",
        "geoip_table_names",
        "geoip_refresh_function_name",
        "geoip_secret_arn",
        "dbt_ecr_repository_url",
        "dbt_function_name",
        "dbt_start_function_name",
        "dbt_state_machine_arn",
    }
    exported = set(re.findall(r'^output "([^"]+)"', REPLAY_OUTPUTS, re.MULTILINE))
    assert required_replay_outputs <= exported
    assert "organization_trail_arn" not in exported

    for name in ("cycle_state_machine_arn", "alerts_topic_arn", "merge_read_settle_seconds"):
        assert re.search(rf'^output "{name}"', LAKE_OUTPUTS, re.MULTILINE)
        assert re.search(rf'^output "{name}"', LIVE_OUTPUTS, re.MULTILINE)


def test_sec_lake_and_platform_parameterize_every_resource_by_env():
    # Prove that every resource/database/bucket/topic/queue name in sec_lake and
    # platform uses var.env (never a hardcoded "live" environment name).
    for hcl in (LAKE_HCL, PLATFORM_HCL):
        assert "sec-live" not in hcl
        assert "sec_live" not in hcl

    # Every named resource referenced in REPLAY_EXPR_VALUES must derive from var.env.
    for expr, label in [
        (r'bucket\s*=\s*"\$\{var\.name_prefix\}-\$\{var\.env\}-raw-', "raw bucket"),
        (r'bucket\s*=\s*"\$\{var\.name_prefix\}-\$\{var\.env\}-landing-', "landing bucket"),
        (r'name\s*=\s*"\$\{var\.name_prefix\}-\$\{var\.env\}-raw-objects"', "raw queue"),
        (r'name\s*=\s*"\$\{var\.name_prefix\}-\$\{var\.env\}-raw-objects-dlq"', "raw dlq"),
        (r'name\s*=\s*"\$\{var\.name_prefix\}-\$\{var\.env\}-raw-cloudtrail"', "raw rule"),
        (r'name\s*=\s*"\$\{var\.name_prefix\}_\$\{var\.env\}_landing"', "landing db"),
        (r'staged_database\s*=\s*"\$\{var\.name_prefix\}_\$\{var\.env\}_staged"', "staged db"),
        (r'curated_database\s*=\s*"\$\{var\.name_prefix\}_\$\{var\.env\}_curated"', "curated db"),
        (r'cycle_name\s*=\s*"\$\{var\.name_prefix\}-\$\{var\.env\}-cycle"', "cycle name"),
        (r'alerts_name\s*=\s*"\$\{var\.name_prefix\}-\$\{var\.env\}-alerts"', "alerts name"),
        (r'name\s*=\s*"\$\{var\.name_prefix\}-\$\{var\.env\}-state"', "state table"),
    ]:
        assert re.search(expr, LAKE_HCL), f"sec_lake missing var.env parameterization for {label}"


def test_all_policy_templates_are_covered_and_strictly_replay_scoped(tmp_path):
    terraform = shutil.which("terraform")
    assert terraform, "Terraform is required for offline policy tests"

    all_templates = {p.name for p in (LAKE / "policies").glob("*.json.tftpl")}
    calls = iter_templatefile_calls()
    rendered_templates = {tpl for _, tpl, _ in calls}
    assert rendered_templates == all_templates

    for idx, (source_file, template_name, raw_args) in enumerate(calls):
        case_dir = tmp_path / f"case_{idx}"
        case_dir.mkdir()
        shutil.copyfile(LAKE / "variables.tf", case_dir / "variables.tf")
        (case_dir / "terraform.tfvars.json").write_text(
            json.dumps(
                {
                    "env": "replay",
                    "kms_key_arn": "arn:aws:kms:us-east-1:111111111111:key/replay-key",
                    "writer_workgroup": "sec-replay-writer",
                    "dbt_workgroup": "sec-replay-dbt",
                    "platform_bucket": "sec-replay-platform-abcd1234",
                    "enable_merge": True,
                    "enable_dbt_job": True,
                }
            )
        )
        template_path = LAKE / "policies" / template_name
        resolved_args = resolve_module_expressions(raw_args)
        expr = f'jsonencode(jsondecode(templatefile("{template_path}", {resolved_args})))'
        (case_dir / "render.tf").write_text(f"locals {{\n  rendered = {expr}\n}}\n")
        result = subprocess.run(  # noqa: S603 -- fixed executable, offline
            [terraform, f"-chdir={case_dir}", "console", "-no-color"],
            input="local.rendered\n",
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
        assert result.returncode == 0, f"{source_file} -> {template_name}: {result.stderr}"
        assert not result.stderr, f"{source_file} -> {template_name}: {result.stderr}"
        doc = json.loads(json.loads(result.stdout))
        serialized = json.dumps(doc)
        assert "sec-live" not in serialized and "sec_live" not in serialized, template_name

        if template_name in {
            "raw-cloudtrail-pattern.json.tftpl",
            "raw-guardduty-pattern.json.tftpl",
        }:
            assert doc["detail"]["bucket"]["name"] == ["sec-replay-raw-abcd1234"]
            continue

        assert doc["Version"] == "2012-10-17", template_name
        if template_name == "raw-bucket.json.tftpl":
            assert "cloudtrail.amazonaws.com" not in serialized
            assert "guardduty.amazonaws.com" not in serialized
        if template_name not in {
            "normaliser-trust.json.tftpl",
            "landing-bucket.json.tftpl",
            "raw-bucket.json.tftpl",
            "ops-topic.json.tftpl",
            "raw-objects-queue.json.tftpl",
            "raw-objects-dlq.json.tftpl",
        }:
            assert "sec-replay" in serialized or "sec_replay" in serialized, template_name
        for statement in doc["Statement"]:
            resources = statement.get("Resource", [])
            if isinstance(resources, str):
                resources = [resources]
            for resource in resources:
                if resource != "*" and not resource.endswith(":catalog"):
                    assert "sec-live" not in resource and "sec_live" not in resource
                    assert (
                        "sec-replay" in resource
                        or "sec_replay" in resource
                        or "replay-key" in resource
                    )
