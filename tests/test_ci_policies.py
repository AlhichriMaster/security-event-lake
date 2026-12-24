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
        {
            "ci_plan_deny_object_reads",
            "protect_identity",
            "iam_snapshot_read_policy",
            "normal_activity",
        }
        if stack == "sandbox"
        else {"ci_plan_deny_object_reads", "ci_rules"}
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


RULES_BINDINGS = {
    "aws_iam_openid_connect_provider.github.arn": PROVIDER_ARN,
    "module.platform.ci_workgroup": "sec-live-ci",
    "module.platform.platform_bucket": "sec-live-platform-example",
    "module.platform.kms_key_arn": "arn:aws:kms:us-east-1:111111111111:key/offline-test",
}
RULES_GOLDEN = ROOT / "tests/golden/ci_rules/policy.json"


def rendered_rules_role(tmp_path):
    hcl = (module("security-live") / "ci.tf").read_text()
    expressions = {}
    for kind, name, attribute in [
        ('resource "aws_iam_role"', "ci_rules", "assume_role_policy"),
        ('resource "aws_iam_role_policy"', "ci_rules", "policy"),
    ]:
        body = blocks(hcl, kind)[name]
        binding = re.search(rf"\b{attribute}\s*=\s*(templatefile\(.*?\n  }}\))", body, re.S)
        assert binding, "CI policies must use readable template files"
        expression = binding[1].replace("${path.module}", str(module("security-live")))
        for reference, value in RULES_BINDINGS.items():
            expression = expression.replace(reference, json.dumps(value))
        expressions[attribute] = f"jsondecode({expression})"
    expression = "jsonencode({" + ",".join(f"{k}={v}" for k, v in expressions.items()) + "})"
    result = console(tmp_path, "security-live", expression)
    assert result.returncode == 0, result.stderr
    assert not result.stderr
    return json.loads(json.loads(result.stdout))


def test_rules_role_trusts_github_like_the_plan_role(tmp_path):
    hcl = (module("security-live") / "ci.tf").read_text()
    roles = blocks(hcl, 'resource "aws_iam_role"')
    trust = re.compile(r"assume_role_policy = templatefile\(.*?\n  }\)", re.S)
    assert trust.search(roles["ci_rules"])[0] == trust.search(roles["ci_plan"])[0]
    assert re.search(r"^\s*name\s*=\s*var.ci_rules_role_name$", roles["ci_rules"], re.M)
    assert "managed_policy_arns" not in roles["ci_rules"]
    attachments = blocks(hcl, 'resource "aws_iam_role_policy_attachment"')
    assert all("aws_iam_role.ci_rules" not in body for body in attachments.values())
    result = console(tmp_path, "security-live", "var.ci_rules_role_name")
    assert json.loads(result.stdout) == "sec-ci-rules-security"
    output = blocks(hcl + (module("security-live") / "outputs.tf").read_text(), "output")
    assert re.search(r"value\s*=\s*aws_iam_role.ci_rules.arn", output["ci_rules_role_arn"])


def test_rules_role_policy_is_frozen_and_scoped_to_ci(tmp_path):
    policy = rendered_rules_role(tmp_path)["policy"]
    assert policy == json.loads(RULES_GOLDEN.read_text())
    statements = {row["Sid"]: row for row in policy["Statement"]}
    assert all(row["Effect"] == "Allow" for row in policy["Statement"])
    resources = [
        resource
        for row in policy["Statement"]
        for resource in (
            row["Resource"] if isinstance(row["Resource"], list) else [row["Resource"]]
        )
    ]
    # Never the lake: no live databases, writer workgroup, raw data or wildcards.
    assert "*" not in resources
    assert not any("sec_live" in resource or "writer" in resource for resource in resources)
    assert statements["CiQueries"]["Resource"] == (
        "arn:aws:athena:us-east-1:111111111111:workgroup/sec-live-ci"
    )
    glue = "arn:aws:glue:us-east-1:111111111111"
    assert statements["CiCatalog"]["Resource"] == [
        f"{glue}:catalog",
        f"{glue}:database/ci_*",
        f"{glue}:table/ci_*/*",
        f"{glue}:userDefinedFunction/ci_*/*",
    ]
    bucket = "arn:aws:s3:::sec-live-platform-example"
    assert statements["CiObjects"]["Resource"] == [
        f"{bucket}/warehouse/ci_*",
        f"{bucket}/athena-results/ci/*",
    ]
    assert statements["CiList"]["Condition"] == {
        "StringLike": {"s3:prefix": ["warehouse/ci_*", "athena-results/ci/*"]}
    }
    actions = {
        action
        for row in policy["Statement"]
        for action in (row["Action"] if isinstance(row["Action"], list) else [row["Action"]])
    }
    assert not any(action.endswith(":*") for action in actions)
    # GetTables (DROP DATABASE checks the tables) is scoped to ci_* above;
    # dbt-athena's list_schemas() requires GetDatabases scoped strictly to :catalog.
    assert "glue:GetTables" in statements["CiCatalog"]["Action"]
    assert statements["CiListDatabases"] == {
        "Sid": "CiListDatabases",
        "Effect": "Allow",
        "Action": "glue:GetDatabases",
        "Resource": [f"{glue}:catalog", f"{glue}:database/ci_*"],
    }
    assert "s3:ListAllMyBuckets" not in actions


def test_ci_workgroup_is_separate_from_the_writer():
    athena = (ROOT / "infra/modules/platform/athena.tf").read_text()
    assert re.search(r"^\s*ci\s*=\s*var.ci_scan_limit_bytes$", athena, re.M)
    outputs = (ROOT / "infra/modules/platform/outputs.tf").read_text()
    assert 'aws_athena_workgroup.this["ci"].name' in outputs


def test_replay_role_and_scoped_policy(tmp_path):
    stack = "security-replay"
    hcl = (module(stack) / "ci.tf").read_text()
    queue = "arn:aws:sqs:us-east-1:111111111111:sec-replay-raw-objects"
    bindings = {
        "module.sec_lake.raw_cloudtrail_rule_name": "sec-replay-raw-cloudtrail",
        "module.sec_lake.raw_bucket_arn": "arn:aws:s3:::sec-replay-raw-test",
        "module.sec_lake.landing_bucket": "sec-replay-landing-test",
        "module.platform.kms_key_arn": "arn:aws:kms:us-east-1:111111111111:key/test",
        "module.sec_lake.raw_queue_arn": queue,
        "module.sec_lake.raw_dlq_arn": queue + "-dlq",
        "module.sec_lake.normaliser_function_name": "sec-replay-normaliser",
        "module.sec_lake.merge_function_name": "sec-replay-merge",
        "module.sec_lake.cycle_start_function_name": "sec-replay-cycle-start",
        "module.sec_lake.dbt_start_function_name": "sec-replay-daily-dbt-start",
        "module.sec_lake.state_table_name": "sec-replay-state",
    }
    expressions = ["name=var.ci_replay_role_name"]
    for kind, attr in [("aws_iam_role", "assume_role_policy"), ("aws_iam_role_policy", "policy")]:
        body = blocks(hcl, f'resource "{kind}"')["ci_replay"]
        template = re.search(rf"\b{attr}\s*=\s*(templatefile\(.*?\n  }}\))", body, re.S)[1]
        template = template.replace("${path.module}", str(module(stack)))
        for ref, value in bindings.items():
            template = template.replace(ref, json.dumps(value))
        expressions.append(f"{attr}=jsondecode({template})")
    result = console(tmp_path, stack, "jsonencode({" + ",".join(expressions) + "})")
    assert result.returncode == 0 and not result.stderr, result.stderr
    rendered = json.loads(json.loads(result.stdout))
    assert rendered["name"] == "sec-ci-replay-security"
    subject = "repo:AlhichriMaster@74574079/security-event-lake@1486410767"
    assert rendered["assume_role_policy"] == {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "GitHubReplay",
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
    policy = rendered["policy"]
    assert policy == json.loads((ROOT / "tests/golden/ci_replay/policy.json").read_text())
    assert not re.search("sec[-_]live|s3:DeleteObject", json.dumps(policy))
    for row in policy["Statement"]:
        resources = row["Resource"]
        assert "*" not in ([resources] if isinstance(resources, str) else resources)
        assert "*" not in str(row["Action"])
    assert "role = aws_iam_role.ci_replay.name" in hcl
    assert "aws_iam_role.ci_replay.arn" in (module(stack) / "outputs.tf").read_text()
