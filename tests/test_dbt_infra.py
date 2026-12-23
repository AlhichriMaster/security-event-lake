"""Infrastructure tests for daily dbt Lambda, workgroup, ADR-4 guardrails, and DAG parity."""

from __future__ import annotations

import json
import re

from test_merge_infra import ACCOUNT
from test_raw_landing import render_binding, setting
from test_sec_lake_policies import LAKE, LAKE_HCL, ROOT, resources

from orchestration.airflow.dags.daily_dbt import DAILY_DBT_STEPS

DBT_BINDINGS = {
    "data.aws_caller_identity.current.account_id": ACCOUNT,
    "data.aws_region.current.region": "us-east-1",
    "var.dbt_workgroup": "sec-live-dbt",
    "local.glue_arn": f"arn:aws:glue:us-east-1:{ACCOUNT}",
    "aws_glue_catalog_database.landing.name": "sec_live_landing",
    "local.staged_database": "sec_live_staged",
    "local.curated_database": "sec_live_curated",
    "local.ops_database": "sec_live_ops",
    "aws_s3_bucket.raw.id": "sec-live-raw-example",
    "var.platform_bucket": "platform-offline",
    "var.kms_key_arn": f"arn:aws:kms:us-east-1:{ACCOUNT}:key/offline",
    "aws_dynamodb_table.state[0].arn": f"arn:aws:dynamodb:us-east-1:{ACCOUNT}:table/sec-live-state",
    "aws_cloudwatch_log_group.dbt[0].arn": (
        f"arn:aws:logs:us-east-1:{ACCOUNT}:log-group:/aws/lambda/sec-live-daily-dbt"
    ),
    "aws_lambda_function.dbt[0].arn": (
        f"arn:aws:lambda:us-east-1:{ACCOUNT}:function:sec-live-daily-dbt"
    ),
}


def test_dbt_workgroup_configured_with_5gib_limit():
    athena = (ROOT / "infra/modules/platform/athena.tf").read_text()
    assert re.search(r"dbt\s*=\s*var\.dbt_scan_limit_bytes", athena)
    variables = (ROOT / "infra/modules/platform/variables.tf").read_text()
    assert "5368709120" in variables
    outputs = (ROOT / "infra/modules/platform/outputs.tf").read_text()
    assert 'aws_athena_workgroup.this["dbt"].name' in outputs
    for env in ("security-live", "security-replay"):
        env_outputs = (ROOT / "infra/envs" / env / "outputs.tf").read_text()
        assert "dbt_workgroup    = module.platform.dbt_workgroup" in env_outputs


def test_dbt_policy_enforces_adr4_single_writer_and_least_privilege(tmp_path):
    policy = render_binding(tmp_path, "aws_iam_role_policy", "dbt", "policy", DBT_BINDINGS)
    statements = {row["Sid"]: row for row in policy["Statement"]}

    assert (
        statements["DbtQueries"]["Resource"]
        == f"arn:aws:athena:us-east-1:{ACCOUNT}:workgroup/sec-live-dbt"
    )
    assert statements["ReadRawLandingObjects"]["Resource"] == [
        "arn:aws:s3:::sec-live-raw-example/iam/inventory/*",
        "arn:aws:s3:::sec-live-raw-example/geoip/*",
    ]
    assert "AWSLogs" not in json.dumps(statements["ReadRawLandingObjects"])

    assert statements["DenyCuratedProjections"]["Effect"] == "Deny"
    assert set(statements["DenyCuratedProjections"]["Action"]) == {
        "s3:PutObject",
        "s3:DeleteObject",
        "s3:AbortMultipartUpload",
    }
    assert statements["DenyCuratedProjections"]["Resource"] == [
        "arn:aws:s3:::platform-offline/warehouse/sec_live_curated/detections/*",
        "arn:aws:s3:::platform-offline/warehouse/sec_live_curated/alerts/*",
        "arn:aws:s3:::platform-offline/warehouse/sec_live_curated/detections_batch/*",
        "arn:aws:s3:::platform-offline/warehouse/sec_live_curated/alerts_batch/*",
    ]

    assert statements["ListCatalogDatabases"] == {
        "Sid": "ListCatalogDatabases",
        "Effect": "Allow",
        "Action": "glue:GetDatabases",
        "Resource": [
            f"arn:aws:glue:us-east-1:{ACCOUNT}:catalog",
            f"arn:aws:glue:us-east-1:{ACCOUNT}:database/sec_live_curated",
        ],
    }
    assert statements["CuratedCatalogList"] == {
        "Sid": "CuratedCatalogList",
        "Effect": "Allow",
        "Action": "glue:GetTables",
        "Resource": [
            f"arn:aws:glue:us-east-1:{ACCOUNT}:catalog",
            f"arn:aws:glue:us-east-1:{ACCOUNT}:database/sec_live_curated",
            f"arn:aws:glue:us-east-1:{ACCOUNT}:table/sec_live_curated/*",
        ],
    }
    curated_res = statements["CuratedCatalog"]["Resource"]
    assert "glue:GetTables" not in statements["CuratedCatalog"]["Action"]
    assert not any(
        res.endswith(("/detections", "/alerts", "/detections_batch", "/alerts_batch"))
        for res in curated_res
    )
    assert f"arn:aws:glue:us-east-1:{ACCOUNT}:userDefinedFunction/sec_live_curated/*" in curated_res
    assert "StateMarker" not in statements
    assert statements["StateMarkerRead"] == {
        "Sid": "StateMarkerRead",
        "Effect": "Allow",
        "Action": "dynamodb:GetItem",
        "Resource": f"arn:aws:dynamodb:us-east-1:{ACCOUNT}:table/sec-live-state",
        "Condition": {
            "ForAllValues:StringEquals": {"dynamodb:LeadingKeys": ["STATE"]},
            "Null": {"dynamodb:LeadingKeys": "false"},
        },
    }
    assert statements["StateMarkerWrite"] == {
        "Sid": "StateMarkerWrite",
        "Effect": "Allow",
        "Action": "dynamodb:UpdateItem",
        "Resource": f"arn:aws:dynamodb:us-east-1:{ACCOUNT}:table/sec-live-state",
        "Condition": {
            "ForAllValues:StringEquals": {
                "dynamodb:LeadingKeys": ["STATE"],
                "dynamodb:Attributes": [
                    "PK",
                    "SK",
                    "obs_built_through",
                    "obs_staged_through",
                    "obs_build_status",
                ],
            },
            "StringEqualsIfExists": {"dynamodb:ReturnValues": "NONE"},
            "Null": {"dynamodb:LeadingKeys": "false", "dynamodb:Attributes": "false"},
        },
    }


def test_dbt_machine_policy_only_invokes_dbt_lambda(tmp_path):
    policy = render_binding(tmp_path, "aws_iam_role_policy", "dbt_machine", "policy", DBT_BINDINGS)
    assert len(policy["Statement"]) == 1
    assert policy["Statement"][0]["Action"] == "lambda:InvokeFunction"
    assert policy["Statement"][0]["Resource"] == DBT_BINDINGS["aws_lambda_function.dbt[0].arn"]


def test_dbt_lambda_and_state_machine_settings():
    dbt_fn = resources("aws_lambda_function")["dbt"]
    setting(dbt_fn, "count", "var.enable_dbt_job ? 1 : 0")
    setting(dbt_fn, "package_type", '"Image"')
    setting(dbt_fn, "architectures", '["x86_64"]')
    setting(dbt_fn, "memory_size", "var.dbt_memory_mb")
    setting(dbt_fn, "timeout", "var.dbt_timeout_seconds")
    assert "@${data.aws_ecr_image.dbt[0].image_digest}" in dbt_fn
    setting(dbt_fn, "DBT_SEND_ANONYMOUS_USAGE_STATS", '"false"')
    setting(dbt_fn, "STATE_TABLE", "aws_dynamodb_table.state[0].name")

    alarms = resources("aws_cloudwatch_metric_alarm")
    for name in (
        "dbt_failed",
        "dbt_lambda_errors",
        "dbt_timed_out",
        "dbt_aborted",
        "dbt_start_errors",
        "dbt_missed_schedule",
    ):
        assert name in alarms, name
    assert "var.enable_dbt_job && var.dbt_schedule_enabled ? 1 : 0" in alarms["dbt_missed_schedule"]
    assert 'treat_missing_data  = "breaching"' in alarms["dbt_missed_schedule"]

    starter_fn = resources("aws_lambda_function")["dbt_start"]
    setting(starter_fn, "handler", '"pipeline.dbt_job.start_handler"')
    setting(starter_fn, "runtime", '"python3.13"')
    setting(starter_fn, "architectures", '["arm64"]')

    ecr = resources("aws_ecr_repository")["dbt"]
    assert "scan_on_push = true" in ecr
    assert "kms_key         = var.kms_key_arn" in ecr

    live_main = (ROOT / "infra/envs/security-live/main.tf").read_text()
    replay_main = (ROOT / "infra/envs/security-replay/main.tf").read_text()
    assert "enable_dbt_job                 = true" in live_main
    assert "dbt_schedule_enabled           = true" in live_main
    assert "enable_dbt_job                    = true" in replay_main
    assert "dbt_schedule_enabled              = false" in replay_main
    assert (LAKE / "dbt.tf").is_file()
    assert "enable_dbt_job" in LAKE_HCL


def test_step_functions_asl_matches_airflow_dag_1_to_1():
    asl = json.loads(
        (ROOT / "orchestration/stepfunctions/daily_dbt.asl.json.tftpl")
        .read_text()
        .replace("${dbt_function_arn}", "arn:aws:lambda:us-east-1:111111111111:function:dbt")
    )
    ordered_states = []
    cur = asl["StartAt"]
    while cur:
        ordered_states.append(cur)
        cur = asl["States"][cur].get("Next")

    assert ordered_states == [step["asl_state"] for step in DAILY_DBT_STEPS]
    for step in DAILY_DBT_STEPS:
        payload = asl["States"][step["asl_state"]]["Parameters"]["Payload"]
        assert payload["step"] == step["step"]
        if step["step"] == "build":
            assert tuple(payload["select"]) == step["select"]
            catch = asl["States"][step["asl_state"]]["Catch"]
            assert catch[0]["Next"] == "AuditFailure"
    assert asl["States"]["AuditFailure"]["Parameters"]["Payload"]["status"] == "failed"
    assert asl["States"]["AuditFailure"]["Next"] == "JobFailed"
    assert asl["States"]["JobFailed"]["Type"] == "Fail"
    task = asl["States"]["MaintainCurated"]
    assert task["Catch"] == asl["States"]["BuildObservations"]["Catch"]
    assert task["Retry"] == asl["States"]["BuildObservations"]["Retry"]
    assert task["Next"] == "AuditRun"
    assert task["ResultPath"] == "$.maintain_result"
    payload = asl["States"]["AuditRun"]["Parameters"]["Payload"]
    assert payload["maintain_result.$"] == "$.maintain_result.value"
    assert "observations_result.$" in asl["States"]["AuditRun"]["Parameters"]["Payload"]
    for audit_state in ("AuditRun", "AuditFailure"):
        retries = asl["States"][audit_state]["Retry"]
        assert any(entry["ErrorEquals"] == ["MergeFailure"] for entry in retries), audit_state
        assert all("States.TaskFailed" not in entry["ErrorEquals"] for entry in retries), (
            audit_state
        )
