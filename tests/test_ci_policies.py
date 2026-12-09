"""Offline proofs of both new CI roles, using their actual template bindings."""

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
STACKS = ("security-live", "sandbox")
PROVIDER_ARN = "arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com"
INPUTS = {
    "aws_profile": "unused-offline-test",
    "region": "us-east-1",
    "security_account_id": "111111111111",
    "management_account_id": "000000000000",
    "organization_id": "o-exampleorgid",
    "state_bucket_name": "sec-tfstate-offline-test",
    "sandbox_account_id": "222222222222",
}


def module(stack):
    return ROOT / "infra/envs" / stack


def blocks(text, kind):
    return dict(re.findall(rf'^{kind} "([^"]+)" {{\n(.*?)^}}', text, re.M | re.S))


def console(tmp_path, stack, expression, overrides=None):
    variables = (module(stack) / "variables.tf").read_text()
    (tmp_path / "variables.tf").write_text(variables)
    inputs = {k: v for k, v in INPUTS.items() if k in blocks(variables, "variable")}
    (tmp_path / "terraform.tfvars.json").write_text(json.dumps(inputs | (overrides or {})))
    (tmp_path / "expression.tf").write_text("locals {\n  result = " + expression + "\n}\n")
    terraform = shutil.which("terraform")
    assert terraform, "Terraform is required for offline policy tests"
    return subprocess.run(  # noqa: S603 -- fixed executable, no shell
        [terraform, f"-chdir={tmp_path}", "console", "-no-color"],
        input="local.result\n",
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )


@pytest.mark.parametrize("stack", STACKS)
@pytest.mark.parametrize("repository", ["AlhichriMaster/security-event-lake", "example/other.repo"])
@pytest.mark.parametrize("ids", [{}, {"github_owner_id": "123", "github_repository_id": "456"}])
def test_exact_rendered_policies(tmp_path, stack, repository, ids):
    hcl = (module(stack) / "ci.tf").read_text()
    expressions = {}
    for kind, name, attribute in [
        ('resource "aws_iam_role"', "ci_plan", "assume_role_policy"),
        ('resource "aws_iam_role_policy"', "ci_plan_deny_object_reads", "policy"),
    ]:
        body = blocks(hcl, kind)[name]
        binding = re.search(rf"\b{attribute}\s*=\s*(templatefile\(.*?\n  }}\))", body, re.S)
        assert binding, "CI policies must use readable template files"
        expression = binding[1].replace("${path.module}", str(module(stack)))
        expression = expression.replace(
            "aws_iam_openid_connect_provider.github.arn", json.dumps(PROVIDER_ARN)
        )
        expressions[name] = f"jsondecode({expression})"
    expression = "jsonencode({" + ",".join(f"{k}={v}" for k, v in expressions.items()) + "})"
    result = console(tmp_path, stack, expression, {"github_repository": repository, **ids})
    assert result.returncode == 0, result.stderr
    assert not result.stderr
    policies = json.loads(json.loads(result.stdout))
    owner, name = repository.split("/")
    owner_id = ids.get("github_owner_id", "74574079")
    repository_id = ids.get("github_repository_id", "1486410767")
    subject = f"repo:{owner}@{owner_id}/{name}@{repository_id}"
    assert policies["ci_plan"] == {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "GitHubPlan",
                "Effect": "Allow",
                "Action": "sts:AssumeRoleWithWebIdentity",
                "Principal": {"Federated": PROVIDER_ARN},
                "Condition": {
                    "StringEquals": {
                        "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
                        "token.actions.githubusercontent.com:sub": [
                            f"{subject}:pull_request",
                            f"{subject}:ref:refs/heads/main",
                        ],
                    }
                },
            }
        ],
    }
    scope = (
        {"NotResource": f"arn:aws:s3:::{INPUTS['state_bucket_name']}/*"}
        if stack == "security-live"
        else {"Resource": "*"}
    )
    assert policies["ci_plan_deny_object_reads"] == {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Deny",
                "Action": ["s3:GetObject", "s3:GetObjectVersion"],
                **scope,
            }
        ],
    }


@pytest.mark.parametrize("stack", STACKS)
def test_role_bindings_and_defaults(tmp_path, stack):
    hcl = "\n".join(p.read_text() for p in module(stack).glob("*.tf"))
    providers = blocks(hcl, 'resource "aws_iam_openid_connect_provider"')
    assert set(providers) == {"github"}
    assert providers["github"].split() == [
        "url",
        "=",
        '"https://token.actions.githubusercontent.com"',
        "client_id_list",
        "=",
        '["sts.amazonaws.com"]',
    ]
    role = blocks(hcl, 'resource "aws_iam_role"')["ci_plan"]
    assert re.search(r"^\s*name\s*=\s*var.ci_plan_role_name$", role, re.M)
    assert "managed_policy_arns" not in role and "inline_policy" not in role
    attachments = blocks(hcl, 'resource "aws_iam_role_policy_attachment"')
    expected = {"ci_plan_read_only"}
    if stack == "sandbox":
        expected.add("stratus_runner_admin")
    assert set(attachments) == expected
    assert attachments["ci_plan_read_only"].split() == [
        "role",
        "=",
        "aws_iam_role.ci_plan.name",
        "policy_arn",
        "=",
        '"arn:aws:iam::aws:policy/ReadOnlyAccess"',
    ]
    policies = blocks(hcl, 'resource "aws_iam_role_policy"')
    assert set(policies) == (
        {"ci_plan_deny_object_reads", "protect_identity"}
        if stack == "sandbox"
        else {"ci_plan_deny_object_reads"}
    )
    deny = policies["ci_plan_deny_object_reads"]
    assert re.search(r'^\s*name\s*=\s*"deny-object-reads"$', deny, re.M)
    assert re.search(r"^\s*role\s*=\s*aws_iam_role.ci_plan.name$", deny, re.M)
    output = blocks(hcl, "output")["ci_plan_role_arn"]
    assert re.search(r"^\s*value\s*=\s*aws_iam_role.ci_plan.arn$", output, re.M)
    result = console(tmp_path, stack, "jsonencode([var.ci_plan_role_name, var.github_repository])")
    assert not result.stderr
    assert result.returncode == 0
    role_suffix = "security" if stack == "security-live" else "sandbox"
    assert json.loads(json.loads(result.stdout)) == [
        f"sec-ci-plan-{role_suffix}",
        "AlhichriMaster/security-event-lake",
    ]
    if stack == "security-live":
        assert "default" not in blocks(hcl, "variable")["state_bucket_name"]


@pytest.mark.parametrize("stack", STACKS)
@pytest.mark.parametrize(
    "repository", ["*/*", "owner/*", "owner/repo*", "owner", "a/b/c", "a b/c", ""]
)
def test_bad_repository_rejected(tmp_path, stack, repository):
    result = console(tmp_path, stack, "var.github_repository", {"github_repository": repository})
    assert "Invalid value for variable" in result.stderr
    assert "github_repository must be" in result.stderr


@pytest.mark.parametrize(
    "bucket",
    [
        "other-bucket",
        "sec-tfstate-",
        "sec-tfstate-UPPER",
        "sec-tfstate-a_b",
        "sec-tfstate-*",
        "sec-tfstate-a/b",
        "sec-tfstate-a..b",
        "sec-tfstate-a-",
        "sec-tfstate-a.",
        "sec-tfstate-" + "a" * 52,
        "sec-tfstate-a-s3alias",
        "sec-tfstate-a--ol-s3",
        "sec-tfstate-a.mrap",
        "sec-tfstate-a--x-s3",
        "sec-tfstate-a--table-s3",
    ],
)
def test_bad_bucket_rejected(tmp_path, bucket):
    result = console(
        tmp_path, "security-live", "var.state_bucket_name", {"state_bucket_name": bucket}
    )
    assert "Invalid value for variable" in result.stderr
    assert "state_bucket_name must be" in result.stderr


@pytest.mark.parametrize(
    "bucket",
    [
        "sec-tfstate-a",
        "sec-tfstate-a.b-1",
        "sec-tfstate-a.-b",
        "sec-tfstate-a-.b",
        "sec-tfstate-" + "a" * 51,
    ],
)
def test_valid_bucket_accepted(tmp_path, bucket):
    result = console(
        tmp_path, "security-live", "var.state_bucket_name", {"state_bucket_name": bucket}
    )
    assert result.returncode == 0, result.stderr
    assert not result.stderr
    assert json.loads(result.stdout) == bucket


@pytest.mark.parametrize("stack", STACKS)
@pytest.mark.parametrize("variable", ["github_owner_id", "github_repository_id"])
@pytest.mark.parametrize("value", ["not-numeric", "", "123*", "-123", "12.3", "123\n"])
def test_bad_github_id_rejected(tmp_path, stack, variable, value):
    result = console(tmp_path, stack, f"var.{variable}", {variable: value})
    assert "Invalid value for variable" in result.stderr
    assert f"{variable} must contain only digits." in result.stderr
