"""Offline proofs of raw landing bindings and policies; no providers or AWS calls."""

import json
import re
import shutil
import subprocess

import pytest
from test_sec_lake_policies import LAKE, LAKE_HCL, LIVE, LIVE_HCL, ROOT, console, resources

BUCKET = "sec-live-raw-offline"
ACCOUNT = "111111111111"
QUEUE_ARN = f"arn:aws:sqs:us-east-1:{ACCOUNT}:sec-live-raw-objects"
DLQ_ARN = f"{QUEUE_ARN}-dlq"
RULE_ARN = f"arn:aws:events:us-east-1:{ACCOUNT}:rule/sec-live-raw-cloudtrail"
GD_RULE_ARN = f"arn:aws:events:us-east-1:{ACCOUNT}:rule/sec-live-raw-guardduty"
TOPIC_ARN = f"arn:aws:sns:us-east-1:{ACCOUNT}:sec-live-ops"
WILDCARD = "cloudtrail/AWSLogs/*/CloudTrail/*.json.gz"
GD_WILDCARD = "guardduty/AWSLogs/*/GuardDuty/*.jsonl.gz"


def setting(body, name, expression):
    assert re.search(rf"^\s*{name}\s*=\s*{re.escape(expression)}\s*$", body, re.MULTILINE)


def render_binding(tmp_path, resource_type, name, attribute, replacements):
    body = resources(resource_type)[name]
    binding = re.search(rf"\b{attribute}\s*=\s*(templatefile\(.*?\n  }}\))", body, re.DOTALL)
    assert binding, "Use the resource's actual readable template binding"
    # Only queue/topic/rule attributes are substituted; unexpected dependencies
    # remain unresolved and fail in this provider-free console module.
    expression = binding[1].replace("${path.module}", str(LAKE))
    for reference, value in replacements.items():
        expression = expression.replace(reference, json.dumps(value))
    result = console(tmp_path, LAKE, f"jsonencode(jsondecode({expression}))")
    assert result.returncode == 0, result.stderr
    assert not result.stderr, result.stderr
    return json.loads(json.loads(result.stdout))


@pytest.fixture
def event_pattern(tmp_path):
    return render_binding(
        tmp_path,
        "aws_cloudwatch_event_rule",
        "raw_cloudtrail",
        "event_pattern",
        {"aws_s3_bucket.raw.id": BUCKET},
    )


def test_event_pattern_is_exact(event_pattern):
    assert event_pattern == {
        "source": ["aws.s3"],
        "detail-type": ["Object Created"],
        "detail": {
            "bucket": {"name": [BUCKET]},
            "object": {"key": [{"wildcard": WILDCARD}]},
        },
    }


def wildcard_matches(pattern, key):
    # EventBridge: '*' includes '/' and newlines, all other characters literal.
    regex = ".*".join(re.escape(part) for part in pattern.split("*"))
    return re.fullmatch(regex, key, flags=re.DOTALL) is not None


def test_rendered_wildcard_filters_objects(event_pattern):
    pattern = event_pattern["detail"]["object"]["key"][0]["wildcard"]
    for account in ["111111111111", "222222222222"]:
        assert wildcard_matches(
            pattern,
            f"cloudtrail/AWSLogs/o-exampleorgid/{account}/CloudTrail/us-east-1/2026/12/08/"
            f"{account}_CloudTrail_us-east-1_20261208T1830Z_abc.json.gz",
        )
    for key in [
        "cloudtrail/AWSLogs/o-exampleorgid/111111111111/CloudTrail-Digest/us-east-1/2026/12/08/"
        "111111111111_CloudTrail-Digest_us-east-1_sec-org-trail_us-east-1_20261208T1830Z.json.gz",
        "cloudtrail/AWSLogs/000000000000/CloudTrail/",
        "cloudtrail/AWSLogs/o-exampleorgid/111111111111/CloudTrail-Digest/",
        "guardduty/AWSLogs/111111111111/GuardDuty/us-east-1/2026/12/08/x.jsonl.gz",
        "cloudtrail/AWSLogs/o-exampleorgid/111111111111/CloudTrail/xXjsonYgz",
        "cloudtrail/AWSLogs/o-exampleorgid/111111111111/CloudTrail/x.json.gz.extra",
        "prefix/cloudtrail/AWSLogs/o-exampleorgid/111111111111/CloudTrail/x.json.gz",
    ]:
        assert not wildcard_matches(pattern, key), key


def test_guardduty_event_pattern_filters_objects(tmp_path):
    event_pattern = render_binding(
        tmp_path,
        "aws_cloudwatch_event_rule",
        "raw_guardduty",
        "event_pattern",
        {"aws_s3_bucket.raw.id": BUCKET},
    )
    assert event_pattern == {
        "source": ["aws.s3"],
        "detail-type": ["Object Created"],
        "detail": {
            "bucket": {"name": [BUCKET]},
            "object": {"key": [{"wildcard": GD_WILDCARD}]},
        },
    }
    pattern = event_pattern["detail"]["object"]["key"][0]["wildcard"]
    for account in ["111111111111", "222222222222"]:
        assert wildcard_matches(
            pattern,
            f"guardduty/AWSLogs/{account}/GuardDuty/us-east-1/2026/12/15/abcd1234.jsonl.gz",
        )
    for key in [
        "guardduty/",
        "guardduty/AWSLogs/111111111111/GuardDuty/us-east-1/2026/12/15/testing",
        "guardduty/AWSLogs/111111111111/GuardDuty/x.json.gz",
        "guardduty/AWSLogs/111111111111/GuardDuty/x.jsonl.gz.extra",
        "cloudtrail/AWSLogs/o-exampleorgid/111111111111/CloudTrail/us-east-1/2026/12/08/a.json.gz",
    ]:
        assert not wildcard_matches(pattern, key), key


@pytest.mark.parametrize("name, arn", [("raw_objects", QUEUE_ARN), ("raw_objects_dlq", DLQ_ARN)])
def test_queue_policies_are_scoped_and_tls_only(tmp_path, name, arn):
    policy = render_binding(
        tmp_path,
        "aws_sqs_queue_policy",
        name,
        "policy",
        {
            f"aws_sqs_queue.{name}.arn": arn,
            "aws_cloudwatch_event_rule.raw_cloudtrail.arn": RULE_ARN,
            "aws_cloudwatch_event_rule.raw_guardduty.arn": GD_RULE_ARN,
        },
    )
    assert_policy(
        policy,
        arn,
        "events.amazonaws.com",
        "sqs:SendMessage",
        "sqs:*",
        {"ArnEquals": {"aws:SourceArn": [RULE_ARN, GD_RULE_ARN]}},
    )
    setting(resources("aws_sqs_queue_policy")[name], "queue_url", f"aws_sqs_queue.{name}.id")


def assert_policy(policy, arn, service, allow_action, deny_action, condition):
    assert set(policy) == {"Version", "Statement"}
    assert policy["Version"] == "2012-10-17"
    statements = policy["Statement"]
    assert len(statements) == 2
    # Ignore only descriptive Sids, comparing the entire permission statements.
    statements = [{k: v for k, v in s.items() if k != "Sid"} for s in statements]
    assert {s["Effect"] for s in statements} == {"Allow", "Deny"}
    assert next(s for s in statements if s["Effect"] == "Allow") == {
        "Effect": "Allow",
        "Principal": {"Service": service},
        "Action": allow_action,
        "Resource": arn,
        "Condition": condition,
    }
    assert next(s for s in statements if s["Effect"] == "Deny") == {
        "Effect": "Deny",
        "Principal": "*",
        "Action": deny_action,
        "Resource": arn,
        "Condition": {"Bool": {"aws:SecureTransport": "false"}},
    }


def test_ops_policy_is_scoped_and_tls_only(tmp_path):
    policy = render_binding(
        tmp_path,
        "aws_sns_topic_policy",
        "ops",
        "policy",
        {
            "aws_sns_topic.ops.arn": TOPIC_ARN,
            "data.aws_caller_identity.current.account_id": ACCOUNT,
            "data.aws_region.current.region": "us-east-1",
        },
    )
    assert_policy(
        policy,
        TOPIC_ARN,
        "cloudwatch.amazonaws.com",
        "sns:Publish",
        ["sns:Publish", "sns:Subscribe"],
        {"StringEquals": {"aws:SourceAccount": ACCOUNT}},
    )
    setting(resources("aws_sns_topic_policy")["ops"], "arn", "aws_sns_topic.ops.arn")


def test_queue_retention_encryption_and_redrive():
    queues = resources("aws_sqs_queue")
    for name in ["raw_objects", "raw_objects_dlq"]:
        setting(queues[name], "sqs_managed_sse_enabled", "true")
        setting(queues[name], "message_retention_seconds", "1209600")
        assert "kms_master_key_id" not in queues[name]
    setting(
        queues["raw_objects"],
        "visibility_timeout_seconds",
        "var.raw_queue_visibility_timeout_seconds",
    )
    assert re.search(
        r"redrive_policy\s*=\s*jsonencode\({\s*"
        r"deadLetterTargetArn\s*=\s*aws_sqs_queue.raw_objects_dlq.arn\s*"
        r"maxReceiveCount\s*=\s*3\s*}\)",
        queues["raw_objects"],
    )
    allow = resources("aws_sqs_queue_redrive_allow_policy")["raw_objects_dlq"]
    setting(allow, "queue_url", "aws_sqs_queue.raw_objects_dlq.id")
    assert re.search(
        r'redrive_allow_policy\s*=\s*jsonencode\({\s*redrivePermission\s*=\s*"byQueue"\s*'
        r"sourceQueueArns\s*=\s*\[aws_sqs_queue.raw_objects.arn\]\s*}\)",
        allow,
    )


def test_bucket_notification_and_eventbridge_target():
    notification = resources("aws_s3_bucket_notification")["raw"]
    assert notification.split() == [
        "bucket",
        "=",
        "aws_s3_bucket.raw.id",
        "eventbridge",
        "=",
        "true",
    ]
    rule = resources("aws_cloudwatch_event_rule")["raw_cloudtrail"]
    setting(rule, "event_bus_name", '"default"')
    assert "depends_on" not in rule
    target = resources("aws_cloudwatch_event_target")["raw_objects"]
    setting(target, "rule", "aws_cloudwatch_event_rule.raw_cloudtrail.name")
    setting(target, "event_bus_name", '"default"')
    assert re.search(r"^  arn\s*=\s*aws_sqs_queue.raw_objects.arn$", target, re.MULTILINE)
    assert re.search(
        r"retry_policy\s*{\s*maximum_event_age_in_seconds\s*=\s*86400\s*"
        r"maximum_retry_attempts\s*=\s*185\s*}",
        target,
    )
    assert re.search(
        r"dead_letter_config\s*{\s*arn\s*=\s*aws_sqs_queue.raw_objects_dlq.arn\s*}", target
    )
    dependencies = re.search(r"depends_on\s*=\s*\[([^]]+)\]", target)
    assert dependencies
    assert {item.strip() for item in dependencies[1].split(",") if item.strip()} == {
        "aws_sqs_queue_policy.raw_objects",
        "aws_sqs_queue_policy.raw_objects_dlq",
    }


def test_dlq_alarm_and_ops_subscriptions():
    alarm = resources("aws_cloudwatch_metric_alarm")["raw_objects_dlq_not_empty"]
    for name, expression in {
        "namespace": '"AWS/SQS"',
        "metric_name": '"ApproximateNumberOfMessagesVisible"',
        "statistic": '"Maximum"',
        "period": "300",
        "evaluation_periods": "1",
        "threshold": "0",
        "comparison_operator": '"GreaterThanThreshold"',
        "treat_missing_data": '"notBreaching"',
        "alarm_actions": "[aws_sns_topic.ops.arn]",
        "ok_actions": "[aws_sns_topic.ops.arn]",
    }.items():
        setting(alarm, name, expression)
    assert re.search(
        r"dimensions\s*=\s*{\s*QueueName\s*=\s*aws_sqs_queue.raw_objects_dlq.name\s*}", alarm
    )
    assert "kms_master_key_id" not in resources("aws_sns_topic")["ops"]
    subscription = resources("aws_sns_topic_subscription")["ops_email"]
    for name, expression in {
        "for_each": "toset(var.ops_alert_emails)",
        "topic_arn": "aws_sns_topic.ops.arn",
        "protocol": '"email"',
        "endpoint": "each.value",
    }.items():
        setting(subscription, name, expression)


def test_target_delivers_full_unmodified_event():
    target = resources("aws_cloudwatch_event_target")["raw_objects"]
    # Preserve etag, size, sequencer and event time for normalisation without racy HEAD requests.
    assert not re.search(r"\b(?:input_transformer|input|input_path)\b", target)


def test_names_and_resources_are_unconditional_for_both_environments():
    for kind, name, attribute, suffix in [
        ("aws_sqs_queue", "raw_objects", "name", "raw-objects"),
        ("aws_sqs_queue", "raw_objects_dlq", "name", "raw-objects-dlq"),
        ("aws_cloudwatch_event_rule", "raw_cloudtrail", "name", "raw-cloudtrail"),
        ("aws_cloudwatch_event_rule", "raw_guardduty", "name", "raw-guardduty"),
        ("aws_cloudwatch_event_target", "raw_objects", "target_id", "raw-objects"),
        ("aws_cloudwatch_event_target", "raw_guardduty", "target_id", "raw-guardduty-objects"),
        ("aws_sns_topic", "ops", "name", "ops"),
        (
            "aws_cloudwatch_metric_alarm",
            "raw_objects_dlq_not_empty",
            "alarm_name",
            "raw-objects-dlq-not-empty",
        ),
    ]:
        body = resources(kind)[name]
        setting(body, attribute, '"${var.name_prefix}-${var.env}-' + suffix + '"')
        assert not re.search(r"\b(count|for_each)\s*=", body)


@pytest.mark.parametrize("module", [LAKE, LIVE], ids=["module", "security-live"])
def test_ops_defaults_and_visibility_timeout(tmp_path, module):
    expression = "jsonencode(var.ops_alert_emails)"
    if module == LAKE:
        expression = "jsonencode([var.ops_alert_emails, var.raw_queue_visibility_timeout_seconds])"
    result = console(tmp_path, module, expression)
    assert result.returncode == 0, result.stderr
    assert not result.stderr
    assert json.loads(json.loads(result.stdout)) == ([[], 360] if module == LAKE else [])
    variables = (module / "variables.tf").read_text()
    assert re.search(r'variable "ops_alert_emails" {[^}]*type\s*=\s*list\(string\)', variables)


def test_live_wiring_and_outputs():
    live = re.search(r'^module "sec_lake" {\n(.*?)^}', LIVE_HCL, re.MULTILINE | re.DOTALL)
    assert live
    setting(live[1], "ops_alert_emails", "var.ops_alert_emails")
    assert (
        '# ops_alert_emails = ["you@example.com"]'
        in (LIVE / "terraform.tfvars.example").read_text()
    )
    for name, reference in {
        "raw_queue_arn": "aws_sqs_queue.raw_objects.arn",
        "raw_queue_url": "aws_sqs_queue.raw_objects.id",
        "raw_dlq_arn": "aws_sqs_queue.raw_objects_dlq.arn",
        "raw_dlq_url": "aws_sqs_queue.raw_objects_dlq.id",
        "ops_topic_arn": "aws_sns_topic.ops.arn",
        "raw_cloudtrail_rule_name": "aws_cloudwatch_event_rule.raw_cloudtrail.name",
        "raw_guardduty_rule_name": "aws_cloudwatch_event_rule.raw_guardduty.name",
    }.items():
        for hcl, value in [(LAKE_HCL, reference), (LIVE_HCL, f"module.sec_lake.{name}")]:
            output = re.search(rf'^output "{name}" {{\n(.*?)^}}', hcl, re.MULTILINE | re.DOTALL)
            assert output
            setting(output[1], "value", value)


def test_no_real_email_addresses_in_repository_files():
    git = shutil.which("git")
    assert git
    result = subprocess.run(  # noqa: S603 -- fixed executable and arguments, no shell
        [git, "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
        cwd=ROOT,
        capture_output=True,
        check=True,
        timeout=30,
    )
    email_pattern = re.compile(rb"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")
    for name in result.stdout.decode().split("\0"):
        if not name:
            continue
        path = ROOT / name
        if path.is_file():
            for match in email_pattern.finditer(path.read_bytes()):
                assert match[1].lower() in {
                    b"example.com",
                    b"example.org",
                    b"example.net",
                }, f"real-looking email in {name}"
