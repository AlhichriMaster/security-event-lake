"""Offline policy proofs; make validate separately checks the complete Terraform roots.

Read the resource bindings from HCL and let Terraform console render their actual
file/templatefile expressions in a temporary, provider-free module. No backend,
user tfvars, credentials, init, plan, apply, or AWS calls are used by these tests.
"""

import json
import re
import shutil
import subprocess
from fnmatch import fnmatchcase
from pathlib import Path

import pytest

MODULE = Path(__file__).resolve().parents[1] / "infra/envs/management"
HCL = "\n".join(path.read_text() for path in sorted(MODULE.glob("*.tf")))
INPUTS = {
    "aws_profile": "unused-offline-test",
    "management_account_id": "000000000000",
    "security_account_id": "111111111111",
    "sandbox_account_id": "222222222222",
    "organization_trail_name": "test-org-trail",
    "github_repository": "AlhichriMaster/security-event-lake",
}
PROVIDER_ARN = "arn:aws:iam::000000000000:oidc-provider/token.actions.githubusercontent.com"


def resources(resource_type):
    # These root resources end at column zero. This deliberately small HCL
    # inspection is paired with Terraform's own parser in make validate.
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


@pytest.fixture(scope="module")
def policies(tmp_path_factory):
    expressions = {}
    bindings = [
        ("aws_organizations_policy", "content"),
        ("aws_iam_role", "assume_role_policy"),
        ("aws_iam_role_policy", "policy"),
    ]
    for resource_type, attribute in bindings:
        for name, body in resources(resource_type).items():
            match = re.search(
                rf"\b{attribute}\s*=\s*(file\([^\n]+\)|templatefile\(.*?\n  }}\))",
                body,
                flags=re.DOTALL,
            )
            assert match, f"{resource_type}.{name} must use a readable policy file"
            expression = match[1].replace("${path.module}", str(MODULE))
            expression = expression.replace(
                "aws_iam_openid_connect_provider.github.arn", json.dumps(PROVIDER_ARN)
            )
            expressions[name] = f"jsondecode({expression})"
    assert set(expressions) == {
        "region_deny",
        "organization_trail",
        "guardduty_membership",
        "ci_plan",
        "organizations_read",
        "iam_snapshot_read",
        "iam_snapshot_read_policy",
    }
    expression = "jsonencode({" + ",".join(f"{k}={v}" for k, v in expressions.items()) + "})"
    result = console(tmp_path_factory.mktemp("management-policies"), expression)
    assert result.returncode == 0, result.stderr
    rendered = json.loads(json.loads(result.stdout))
    for policy in rendered.values():
        assert policy["Version"] == "2012-10-17"
        assert len(policy["Statement"]) == 1
    return rendered


def test_scp_attachments_are_only_direct_member_accounts():
    member_map = re.search(r"member_account_ids\s*=\s*{([^}]+)}", HCL)
    assert member_map
    assert member_map[1].split() == [
        "security",
        "=",
        "var.security_account_id",
        "sandbox",
        "=",
        "var.sandbox_account_id",
    ]
    attachments = resources("aws_organizations_policy_attachment")
    scps = resources("aws_organizations_policy")
    assert (
        set(attachments)
        == set(scps)
        == {"region_deny", "organization_trail", "guardduty_membership"}
    )
    for name, body in attachments.items():
        if name == "region_deny":
            expected = (
                "for_each = local.member_account_ids "
                f"policy_id = aws_organizations_policy.{name}.id target_id = each.value"
            )
        else:
            expected = (
                f"policy_id = aws_organizations_policy.{name}.id target_id = var.sandbox_account_id"
            )
        assert body.split() == expected.split()
        assert re.search(r'type\s*=\s*"SERVICE_CONTROL_POLICY"', scps[name])


def test_region_deny_exempts_global_services(policies):
    statement = policies["region_deny"]["Statement"][0]
    assert statement["Effect"] == "Deny"
    assert statement["Resource"] == "*"
    assert "Action" not in statement
    assert statement["Condition"] == {"StringNotEquals": {"aws:RequestedRegion": "us-east-1"}}
    exemptions = statement["NotAction"]
    assert {
        "iam:*",
        "sts:*",
        "organizations:*",
        "route53:*",
        "route53domains:*",
        "cloudfront:*",
        "budgets:*",
        "aws-portal:*",
        "billing:*",
        "ce:*",
        "cur:*",
        "consolidatedbilling:*",
        "invoicing:*",
        "payments:*",
        "tax:*",
        "pricing:*",
        "support:*",
        "health:*",
        "trustedadvisor:*",
        "waf:*",
        "shield:*",
        "globalaccelerator:*",
        "account:*",
        "aws-marketplace:*",
        "savingsplans:*",
    } <= set(exemptions)
    # Ordinary regional workloads and regional WAF must remain subject to the deny.
    for action in [
        "ec2:RunInstances",
        "s3:CreateBucket",
        "guardduty:CreateDetector",
        "cloudtrail:CreateTrail",
        "wafv2:CreateWebACL",
        "waf-regional:CreateWebACL",
    ]:
        assert not any(fnmatchcase(action, exemption) for exemption in exemptions)


def test_trail_protection_matches_only_the_named_trail(policies):
    statement = policies["organization_trail"]["Statement"][0]
    assert statement["Effect"] == "Deny"
    assert set(statement["Action"]) == {
        "cloudtrail:StopLogging",
        "cloudtrail:DeleteTrail",
        "cloudtrail:UpdateTrail",
        "cloudtrail:PutEventSelectors",
    }
    assert "Condition" not in statement
    assert "NotResource" not in statement
    assert statement["Resource"] == "arn:aws:cloudtrail:*:*:trail/test-org-trail"
    for account in INPUTS["management_account_id"], INPUTS["security_account_id"]:
        for region in ["us-east-1", "eu-west-2"]:
            assert fnmatchcase(
                f"arn:aws:cloudtrail:{region}:{account}:trail/test-org-trail",
                statement["Resource"],
            )
    for trail in ["stratus-red-team-trail", "test-org-trail-extra", "other-trail"]:
        assert not fnmatchcase(
            f"arn:aws:cloudtrail:us-east-1:{INPUTS['sandbox_account_id']}:trail/{trail}",
            statement["Resource"],
        )


def test_guardduty_membership_protection(policies):
    statement = policies["guardduty_membership"]["Statement"][0]
    assert statement["Effect"] == "Deny"
    assert statement["Resource"] == "*"
    assert "Condition" not in statement
    assert set(statement["Action"]) == {
        "guardduty:DisassociateFromAdministratorAccount",
        "guardduty:DisassociateFromMasterAccount",
        "guardduty:DeleteDetector",
        "guardduty:UpdateDetector",
        "guardduty:DeleteMembers",
        "guardduty:StopMonitoringMembers",
    }


def test_github_trust_and_read_only_permissions(policies):
    statement = policies["ci_plan"]["Statement"][0]
    assert statement["Effect"] == "Allow"
    assert statement["Action"] == "sts:AssumeRoleWithWebIdentity"
    assert statement["Principal"] == {"Federated": PROVIDER_ARN}
    assert statement["Condition"] == {
        "StringEquals": {
            "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
            "token.actions.githubusercontent.com:sub": [
                "repo:AlhichriMaster@74574079/security-event-lake@1486410767:pull_request",
                "repo:AlhichriMaster@74574079/security-event-lake@1486410767:ref:refs/heads/main",
            ],
        }
    }
    assert re.search(r'name\s*=\s*"sec-ci-plan-management"', resources("aws_iam_role")["ci_plan"])
    read_only = resources("aws_iam_role_policy_attachment")["read_only"]
    assert '"arn:aws:iam::aws:policy/ReadOnlyAccess"' in read_only
    assert re.search(r"role\s*=\s*aws_iam_role.ci_plan.name", read_only)
    assert policies["organizations_read"]["Statement"][0] == {
        "Sid": "ReadOrganizations",
        "Effect": "Allow",
        "Action": ["organizations:Describe*", "organizations:List*"],
        "Resource": "*",
    }


def test_delegation_is_to_security_without_auto_enable():
    cloudtrail = resources("aws_organizations_delegated_administrator")["cloudtrail"]
    assert not re.search(r"\b(count|for_each)\s*=", cloudtrail)
    assert re.search(r"account_id\s*=\s*var.security_account_id", cloudtrail)
    assert re.search(r'service_principal\s*=\s*"cloudtrail.amazonaws.com"', cloudtrail)
    guardduty = resources("aws_guardduty_organization_admin_account")["security"]
    assert re.search(r"admin_account_id\s*=\s*var.security_account_id", guardduty)
    assert not resources("aws_guardduty_organization_configuration")
    assert re.search(r"region\s*=\s*var.region", (MODULE / "providers.tf").read_text())


@pytest.mark.parametrize(
    ("overrides", "expected_count"),
    [
        ({}, 0),
        ({"enable_guardduty_delegation": False}, 0),
        ({"enable_guardduty_delegation": True}, 1),
    ],
)
def test_guardduty_delegation_is_opt_in(tmp_path, overrides, expected_count):
    variable = re.search(r'variable "enable_guardduty_delegation" {([^}]+)}', HCL)
    assert variable
    assert re.search(r"\btype\s*=\s*bool\b", variable[1])
    assert re.search(r"\bdefault\s*=\s*false\b", variable[1])
    guardduty = resources("aws_guardduty_organization_admin_account")["security"]
    count = re.search(r"\bcount\s*=\s*([^\n]+)", guardduty)
    assert count
    assert count[1].split() == ["var.enable_guardduty_delegation", "?", "1", ":", "0"]
    assert not re.search(r"\bfor_each\s*=", guardduty)
    result = console(tmp_path, count[1], overrides)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == expected_count
    example = (MODULE / "terraform.tfvars.example").read_text()
    assert re.search(r"^enable_guardduty_delegation\s*=\s*false\s*$", example, re.MULTILINE)


@pytest.mark.parametrize(
    "overrides",
    [
        {"security_account_id": "r-abcd"},
        {"sandbox_account_id": "ou-abcd-12345678"},
        {"security_account_id": INPUTS["management_account_id"]},
        {"sandbox_account_id": INPUTS["security_account_id"]},
        {"region": "eu-west-2"},
        {"organization_trail_name": "*"},
        {"organization_trail_name": "test-org-trail*"},
        {"github_repository": "AlhichriMaster/*"},
        {"github_owner_id": "not-numeric"},
        {"github_repository_id": "not-numeric"},
    ],
)
def test_unsafe_inputs_are_rejected(tmp_path, overrides):
    expression = "[var.region, var.security_account_id, var.sandbox_account_id, "
    expression += "var.organization_trail_name, var.github_repository, "
    expression += "var.github_owner_id, var.github_repository_id]"
    result = console(tmp_path, expression, overrides)
    assert "Invalid value for variable" in result.stderr


@pytest.mark.parametrize(
    "overrides, expected_subject",
    [
        ({}, "AlhichriMaster@74574079/security-event-lake@1486410767"),
        (
            {
                "github_repository": "example/other.repo",
                "github_owner_id": "123",
                "github_repository_id": "456",
            },
            "example@123/other.repo@456",
        ),
    ],
)
def test_immutable_subject_uses_repository_and_id_variables(tmp_path, overrides, expected_subject):
    role = resources("aws_iam_role")["ci_plan"]
    binding = re.search(r"assume_role_policy\s*=\s*(templatefile\(.*?\n  }\))", role, re.S)
    assert binding
    expression = binding[1].replace("${path.module}", str(MODULE))
    expression = expression.replace(
        "aws_iam_openid_connect_provider.github.arn", json.dumps(PROVIDER_ARN)
    )
    result = console(tmp_path, f"jsonencode(jsondecode({expression}))", overrides)
    assert result.returncode == 0, result.stderr
    assert not result.stderr
    policy = json.loads(json.loads(result.stdout))
    assert policy["Statement"][0]["Condition"]["StringEquals"][
        "token.actions.githubusercontent.com:sub"
    ] == [
        f"repo:{expected_subject}:pull_request",
        f"repo:{expected_subject}:ref:refs/heads/main",
    ]


def test_iam_snapshot_read_role_trust_and_least_privilege(policies):
    security_account = INPUTS["security_account_id"]
    assert policies["iam_snapshot_read"]["Statement"][0] == {
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:aws:iam::{security_account}:root"},
        "Action": "sts:AssumeRole",
        "Condition": {
            "ArnEquals": {
                "aws:PrincipalArn": (f"arn:aws:iam::{security_account}:role/sec-live-iam-snapshot"),
            },
            "StringLike": {"sts:RoleSessionName": "iam-snapshot-*"},
        },
    }
    assert policies["iam_snapshot_read_policy"]["Statement"][0] == {
        "Effect": "Allow",
        "Action": [
            "iam:GetAccountAuthorizationDetails",
            "iam:GetAccountSummary",
            "iam:GetLoginProfile",
            "iam:ListAccessKeys",
            "iam:ListMFADevices",
        ],
        "Resource": "*",
    }
    outputs = (MODULE / "outputs.tf").read_text()
    assert re.search(
        r'output "iam_snapshot_read_role_arn" \{[^}]*value\s*=\s*'
        r"aws_iam_role\.iam_snapshot_read\.arn",
        outputs,
        re.DOTALL,
    )
