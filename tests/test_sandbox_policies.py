"""Render sandbox policy bindings offline, without providers, backend or AWS calls."""

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

MODULE = Path(__file__).resolve().parents[1] / "infra/envs/sandbox"
HCL = "\n".join(path.read_text() for path in sorted(MODULE.glob("*.tf")))
INPUTS = {
    "aws_profile": "unused-offline-test",
    "region": "us-east-1",
    "sandbox_account_id": "222222222222",
}


def resources(resource_type):
    # Root resources end at column zero, matching the management policy tests.
    # make validate separately checks the complete HCL with Terraform's parser.
    return dict(
        re.findall(
            rf'^resource "{resource_type}" "([^"]+)" {{\n(.*?)^}}',
            HCL,
            flags=re.MULTILINE | re.DOTALL,
        )
    )


def console(tmp_path, expression, overrides=None):
    shutil.copyfile(MODULE / "variables.tf", tmp_path / "variables.tf")
    (tmp_path / "terraform.tfvars.json").write_text(json.dumps(INPUTS | (overrides or {})))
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


@pytest.fixture(
    scope="module",
    params=[
        {},
        {
            "sandbox_account_id": "333333333333",
            "stratus_runner_role_name": "custom-stratus-runner",
            "ci_plan_role_name": "custom-ci-plan",
            "region": "us-west-2",
            "normal_activity_enabled": False,
            "normal_activity_function_name": "custom-activity",
            "sso_admin_role_name_pattern": "AWSReservedSSO_AdministratorAccess_test*",
        },
    ],
)
def policies(request, tmp_path_factory):
    overrides = request.param
    expressions = {}
    bindings = [
        ("aws_iam_role", "assume_role_policy", "stratus_runner"),
        ("aws_iam_role_policy", "policy", "protect_identity"),
    ]
    for resource_type, attribute, name in bindings:
        found = resources(resource_type)
        assert set(found) == {
            name,
            "normal_activity",
            "ci_plan" if resource_type == "aws_iam_role" else "ci_plan_deny_object_reads",
            (
                "iam_snapshot_read"
                if resource_type == "aws_iam_role"
                else "iam_snapshot_read_policy"
            ),
        }
        match = re.search(
            rf"\b{attribute}\s*=\s*(templatefile\(.*?\n  }}\))",
            found[name],
            flags=re.DOTALL,
        )
        assert match, f"{resource_type}.{name} must use a readable policy template"
        expression = match[1].replace("${path.module}", str(MODULE))
        # Substitute only the provider-computed ARN, preserving variable wiring.
        expression = expression.replace(
            "aws_iam_role.stratus_runner.arn",
            '"arn:aws:iam::${var.sandbox_account_id}:role/${var.stratus_runner_role_name}"',
        )
        expressions[name] = f"jsondecode({expression})"
    expression = "jsonencode({" + ",".join(f"{k}={v}" for k, v in expressions.items()) + "})"
    result = console(tmp_path_factory.mktemp("sandbox-policies"), expression, overrides)
    assert result.returncode == 0, result.stderr
    rendered = json.loads(json.loads(result.stdout))
    assert rendered["stratus_runner"]["Version"] == "2012-10-17"
    assert len(rendered["stratus_runner"]["Statement"]) == 1
    return rendered, INPUTS | overrides


def test_trust_is_only_sandbox_sso_admin_with_labelled_session(policies):
    rendered, inputs = policies
    account = inputs["sandbox_account_id"]
    pattern = inputs.get("sso_admin_role_name_pattern", "AWSReservedSSO_AdministratorAccess_*")
    # Exact equality also excludes extra principals, actions and condition paths.
    assert rendered["stratus_runner"]["Statement"][0] == {
        "Effect": "Allow",
        "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
        "Condition": {
            "ArnLike": {
                "aws:PrincipalArn": (
                    f"arn:aws:iam::{account}:role/aws-reserved/sso.amazonaws.com/{pattern}"
                ),
            },
            "StringLike": {"sts:RoleSessionName": "stratus-*"},
        },
    }


def test_protection_denies_changes_to_identities_and_normal_activity(policies):
    rendered, inputs = policies
    account = inputs["sandbox_account_id"]
    role_name = inputs.get("stratus_runner_role_name", "sec-stratus-runner")
    ci_role_name = inputs.get("ci_plan_role_name", "sec-ci-plan-sandbox")
    activity_role = inputs.get("normal_activity_function_name", "sec-sandbox-normal-activity")
    identity = {
        "Effect": "Deny",
        "NotAction": ["iam:Get*", "iam:List*"],
        "Resource": [
            f"arn:aws:iam::{account}:role/{role_name}",
            f"arn:aws:iam::{account}:role/aws-reserved/sso.amazonaws.com/*",
            f"arn:aws:iam::{account}:saml-provider/AWSSSO_*",
            f"arn:aws:iam::{account}:role/{ci_role_name}",
            f"arn:aws:iam::{account}:role/sec-iam-snapshot-read",
            f"arn:aws:iam::{account}:role/{activity_role}",
            f"arn:aws:iam::{account}:oidc-provider/token.actions.githubusercontent.com",
        ],
    }
    region = inputs["region"]
    log_group = f"arn:aws:logs:{region}:{account}:log-group:/aws/lambda/{activity_role}"
    assert rendered["protect_identity"] == {
        "Version": "2012-10-17",
        "Statement": [
            identity,
            {
                "Sid": "ProtectNormalActivity",
                "Effect": "Deny",
                "Action": [
                    "lambda:Update*",
                    "lambda:Delete*",
                    "lambda:Put*",
                    "lambda:AddPermission",
                    "lambda:RemovePermission",
                    "events:Delete*",
                    "events:Disable*",
                    "events:Put*",
                    "events:Remove*",
                    "logs:Delete*",
                    "logs:Put*",
                ],
                "Resource": [
                    f"arn:aws:lambda:{region}:{account}:function:{activity_role}",
                    f"arn:aws:lambda:{region}:{account}:function:{activity_role}:*",
                    f"arn:aws:events:{region}:{account}:rule/{activity_role}-schedule",
                    log_group,
                    f"{log_group}:*",
                ],
            },
        ],
    }


def test_role_settings_attachments_and_output():
    role = resources("aws_iam_role")["stratus_runner"]
    assert re.search(r"^\s*name\s*=\s*var.stratus_runner_role_name\s*$", role, re.MULTILINE)
    assert re.search(r"^\s*max_session_duration\s*=\s*3600\s*$", role, re.MULTILINE)
    assert re.search(r'description\s*=\s*"[^"\n]*Stratus Red Team[^"\n]*stratus-', role)
    attachments = resources("aws_iam_role_policy_attachment")
    assert set(attachments) == {"stratus_runner_admin", "ci_plan_read_only"}
    assert attachments["stratus_runner_admin"].split() == [
        "role",
        "=",
        "aws_iam_role.stratus_runner.name",
        "policy_arn",
        "=",
        '"arn:aws:iam::aws:policy/AdministratorAccess"',
    ]
    protection = resources("aws_iam_role_policy")["protect_identity"]
    assert re.search(r'^\s*name\s*=\s*"protect-identity"\s*$', protection, re.MULTILINE)
    assert re.search(
        r"^\s*role\s*=\s*aws_iam_role.stratus_runner.name\s*$", protection, re.MULTILINE
    )
    for name, default in [
        ("stratus_runner_role_name", "sec-stratus-runner"),
        ("sso_admin_role_name_pattern", "AWSReservedSSO_AdministratorAccess_*"),
    ]:
        variable = re.search(rf'variable "{name}" {{(.*?)^}}', HCL, re.MULTILINE | re.DOTALL)
        assert variable
        assert re.search(rf'default\s*=\s*"{re.escape(default)}"', variable[1])
    output = re.search(r'output "stratus_runner_role_arn" {(.*?)^}', HCL, re.MULTILINE | re.DOTALL)
    assert output
    assert re.search(r"value\s*=\s*aws_iam_role.stratus_runner.arn\b", output[1])


@pytest.mark.parametrize("name", ["invalid role", "", "a" * 65, "role/path", "role*"])
def test_invalid_role_names_are_rejected(tmp_path, name):
    result = console(tmp_path, "var.stratus_runner_role_name", {"stratus_runner_role_name": name})
    assert "Invalid value for variable" in result.stderr
    assert "stratus_runner_role_name must be" in result.stderr


@pytest.mark.parametrize("name", ["sec-stratus-runner", "a", "a" * 64, "Role_+=,.@-09"])
def test_valid_role_names_are_accepted(tmp_path, name):
    result = console(tmp_path, "var.stratus_runner_role_name", {"stratus_runner_role_name": name})
    assert result.returncode == 0, result.stderr
    assert "Invalid value for variable" not in result.stderr
    assert json.loads(result.stdout) == name


def test_default_sso_admin_role_name_pattern_is_accepted(tmp_path):
    result = console(tmp_path, "var.sso_admin_role_name_pattern")
    assert result.returncode == 0, result.stderr
    assert "Invalid value for variable" not in result.stderr
    assert json.loads(result.stdout) == "AWSReservedSSO_AdministratorAccess_*"


@pytest.mark.parametrize(
    "pattern",
    [
        "*",
        "AWSReservedSSO_*/x",
        "a/b",
        "AWSReservedSSO_",
        "AWSReservedSSO_*",
        "AWSReservedSSO_Admin**",
        "AWSReservedSSO_Ad*min",
        "AWSReservedSSO_Admin Role",
        "AWSReservedSSO_Admin?",
    ],
)
def test_invalid_sso_admin_role_name_patterns_are_rejected(tmp_path, pattern):
    result = console(
        tmp_path, "var.sso_admin_role_name_pattern", {"sso_admin_role_name_pattern": pattern}
    )
    assert "Invalid value for variable" in result.stderr
    assert "sso_admin_role_name_pattern must start with AWSReservedSSO_" in result.stderr


@pytest.mark.parametrize("pattern", ["AWSReservedSSO_Admin", "AWSReservedSSO_Role_+=,.@-09*"])
def test_valid_sso_admin_role_name_patterns_are_accepted(tmp_path, pattern):
    result = console(
        tmp_path, "var.sso_admin_role_name_pattern", {"sso_admin_role_name_pattern": pattern}
    )
    assert result.returncode == 0, result.stderr
    assert "Invalid value for variable" not in result.stderr
    assert json.loads(result.stdout) == pattern


def test_sandbox_iam_snapshot_read_role_and_validation(tmp_path):
    role_body = resources("aws_iam_role")["iam_snapshot_read"]
    assert "count = var.security_account_id != null ? 1 : 0" in role_body
    trust = re.search(r"assume_role_policy\s*=\s*(templatefile\(.*?\n  }\))", role_body, re.DOTALL)
    assert trust
    expr = trust[1].replace("${path.module}", str(MODULE))
    res = console(
        tmp_path,
        f"jsonencode(jsondecode({expr}))",
        {"security_account_id": "111111111111"},
    )
    assert res.returncode == 0, res.stderr
    assert json.loads(json.loads(res.stdout)) == {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": "arn:aws:iam::111111111111:root"},
                "Action": "sts:AssumeRole",
                "Condition": {
                    "ArnEquals": {
                        "aws:PrincipalArn": "arn:aws:iam::111111111111:role/sec-live-iam-snapshot"
                    },
                    "StringLike": {"sts:RoleSessionName": "iam-snapshot-*"},
                },
            }
        ],
    }
    bad = console(tmp_path, "var.security_account_id", {"security_account_id": "222222222222"})
    assert "Invalid value for variable" in bad.stderr
