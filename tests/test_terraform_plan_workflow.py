"""Workflow contract inspection and offline execution with a fake Terraform CLI."""

import json
import os
import re
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = (ROOT / ".github/workflows/terraform-plan.yml").read_text()


def steps():
    return re.split(r"^      - ", WORKFLOW, flags=re.M)[1:]


def script(step):
    match = re.search(r"^        run: \|\n((?:          .*\n|\n)*)", step, re.M)
    return textwrap.dedent(match[1]) if match else ""


def test_triggers_matrix_and_job_permissions():
    assert WORKFLOW.startswith("name: terraform-plan\n")
    assert re.findall(r"^  (\w+):", WORKFLOW.split("permissions:")[0], re.M) == [
        "pull_request",
        "workflow_dispatch",
    ]
    assert re.findall(r"^      - '([^']+)'$", WORKFLOW, re.M) == [
        "infra/**",
        "ingestion/**",
        ".github/workflows/**",
    ]
    jobs = WORKFLOW.split("jobs:\n", 1)[1]
    assert re.findall(r"^  (\w+):", jobs, re.M) == ["plan"]
    assert re.findall(r"^      id-token: (.+)$", jobs, re.M) == ["write"]
    assert "id-token" not in WORKFLOW.split("jobs:\n", 1)[0]
    assert re.search(r"permissions:\n      contents: read\n      id-token: write", jobs)
    assert "fail-fast: false" in jobs
    assert "stack: [management, security-live, sandbox]" in jobs
    assert (
        "if: (github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main') || "
        "(github.event_name == 'pull_request' && "
        "github.event.pull_request.head.repo.full_name == github.repository)\n" in jobs
    )
    for path in (ROOT / ".github/workflows").glob("*.yml"):
        # rules-athena.yml (test_rules_athena.py) and dbt-ci.yml (test_dbt_job.py) use OIDC too.
        if path.name not in {"terraform-plan.yml", "rules-athena.yml", "dbt-ci.yml", "replay.yml"}:
            assert "id-token:" not in path.read_text()


def test_credentials_configuration_and_no_public_plan():
    assert 'terraform_version: "~1.15"' in WORKFLOW
    assert "terraform_wrapper: false" in WORKFLOW
    assumptions = [s for s in steps() if "uses: aws-actions/configure-aws-credentials@" in s]
    assert len(assumptions) == 2
    for step in assumptions:
        major = re.search(r"configure-aws-credentials@v(\d+)\n", step)
        assert major and int(major[1]) >= 5
        for setting in [
            "output-credentials: true",
            "output-env-credentials: false",
            "aws-region: us-east-1",
            "mask-aws-account-id: true",
            "role-session-name: ci-plan-${{ matrix.stack }}-${{ github.run_id }}",
        ]:
            assert setting in step
    assert (
        "arn:aws:iam::${{ secrets.AWS_SECURITY_ACCOUNT_ID }}:role/sec-ci-plan-security" in WORKFLOW
    )
    # Output references are required; a static access-key INPUT is forbidden.
    assert not re.search(r"^\s*aws-access-key-id:", WORKFLOW, re.M)
    assert "upload-artifact" not in WORKFLOW
    assert "backend.hcl" not in WORKFLOW
    for step in steps():
        assert "${{ secrets." not in script(step)
    plan = next(script(s) for s in steps() if s.startswith("name: Plan and publish summary"))
    assert "terraform plan -lock=false -input=false" in plan
    assert "-compact-warnings" in plan
    assert '> "$work/plan.stdout" 2> "$work/plan.stderr"' in plan
    assert 'cat "$work/plan.stderr" >&2' in plan
    assert plan.count("plan.stdout") == 1
    assert 'tee -a "$GITHUB_STEP_SUMMARY"' in plan
    assert "-detailed-exitcode" not in plan


def test_tfvars_secret_selection_contract():
    for expression in re.findall(r"\$\{\{(.*?)\}\}", WORKFLOW, re.S):
        if "secrets." in expression:
            assert "&&" not in expression and "||" not in expression
    write = next(s for s in steps() if s.startswith("name: Write named credential profiles"))
    for secret in ("TFVARS_MANAGEMENT", "TFVARS_SECURITY_LIVE", "TFVARS_SANDBOX"):
        assert f"{secret}: ${{{{ secrets.{secret} }}}}" in write
    assert 'case "$STACK" in' in script(write)
    assert script(write).index("mask_tfvars_emails.py") < script(write).index("umask 077")


@pytest.mark.parametrize("stack", ["management", "security-live", "sandbox"])
@pytest.mark.parametrize("tfvars_state", ["present", "empty", "unset"])
def test_tfvars_masks_registered_before_terraform(tmp_path, stack, tfvars_state):
    workflow_steps = steps()
    write = next(s for s in workflow_steps if s.startswith("name: Write named credential profiles"))
    assert workflow_steps.index(write) < next(
        i for i, s in enumerate(workflow_steps) if "terraform init" in script(s)
    )
    assert (
        'printf \'%s\' "$TFVARS" | python3 "$GITHUB_WORKSPACE/tools/mask_tfvars_emails.py"'
        in script(write)
    )
    assert "set -euo pipefail" in script(write)
    stack_dir = tmp_path / "infra/envs" / stack
    stack_dir.mkdir(parents=True)
    tfvars = 'ops = ["person@example.com", "other@example.com"]\nprivate = "HIDDEN"'
    env = os.environ | {
        "TEST_HOME": str(tmp_path),
        "STACK": stack,
        "GITHUB_WORKSPACE": str(ROOT),
        "TFVARS_MANAGEMENT": "UNSELECTED_MANAGEMENT",
        "TFVARS_SECURITY_LIVE": "UNSELECTED_SECURITY_LIVE",
        "TFVARS_SANDBOX": "UNSELECTED_SANDBOX",
        **dict.fromkeys(
            (
                "STATE_ACCESS_KEY",
                "STATE_SECRET_KEY",
                "STATE_SESSION_TOKEN",
                "TARGET_ACCESS_KEY",
                "TARGET_SECRET_KEY",
                "TARGET_SESSION_TOKEN",
            ),
            "offline-placeholder",
        ),
    }
    selected_secret = "TFVARS_" + stack.upper().replace("-", "_")
    if tfvars_state == "unset":
        del env[selected_secret]
    else:
        env[selected_secret] = tfvars if tfvars_state == "present" else ""
    bash = shutil.which("bash")
    assert bash
    # Redirect only the credential paths into the fixture, preserving HOME.
    write_script = script(write).replace('"$HOME/.aws', '"$TEST_HOME/.aws')
    result = subprocess.run(  # noqa: S603 -- isolated runner files and offline helper
        [bash, "-c", write_script],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    if tfvars_state != "present":
        assert result.returncode != 0
        assert result.stdout == ""
        assert f"{selected_secret} must not be empty" in result.stderr
        assert "UNSELECTED" not in result.stderr
        assert not (stack_dir / "terraform.tfvars").exists()
        assert not (tmp_path / ".aws").exists()
        return
    assert result.returncode == 0, result.stderr
    assert result.stderr == ""
    assert result.stdout == ("::add-mask::person@example.com\n::add-mask::other@example.com\n")
    assert (stack_dir / "terraform.tfvars").read_text() == tfvars + "\n"


@pytest.mark.parametrize("stack", ["management", "security-live", "sandbox"])
@pytest.mark.parametrize("fail", [False, True])
def test_plan_shell_keeps_profiles_and_plan_private(tmp_path, stack, fail):
    """Run the actual shell, without backend init, real plans, credentials or AWS."""
    terraform = tmp_path / "terraform"
    terraform.write_text(
        f"#!{sys.executable}\n"
        + textwrap.dedent("""
        import json
        import os
        import sys
        from pathlib import Path

        for key in (
            "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE"
        ):
            assert key not in os.environ, key
        with Path(os.environ["CALLS"]).open("a") as f:
            f.write(json.dumps(sys.argv[1:]) + "\\n")
        command = sys.argv[1]
        if command == "plan":
            print("PRIVATE_PLAN_VALUES")
            if os.environ["FAIL_PLAN"] == "1":
                print("Only this plan error", file=sys.stderr)
                sys.exit(1)
        elif command == "show":
            print(json.dumps({"resource_changes": [{
                "address": "aws_test.example",
                "change": {"actions": ["update"], "after": {"value": "PRIVATE_JSON"}}
            }]}))
    """)
    )
    terraform.chmod(0o700)
    (tmp_path / "infra/envs" / stack).mkdir(parents=True)
    calls = tmp_path / "calls.jsonl"
    summary = tmp_path / "summary.md"
    env = os.environ | {
        "PATH": f"{tmp_path}:{os.environ['PATH']}",
        "STACK": stack,
        "RUNNER_TEMP": str(tmp_path),
        "GITHUB_WORKSPACE": str(ROOT),
        "GITHUB_STEP_SUMMARY": str(summary),
        "TF_STATE_BUCKET": "sec-tfstate-offline-test",
        "CALLS": str(calls),
        "FAIL_PLAN": "1" if fail else "0",
        "AWS_ACCESS_KEY_ID": "must-be-unset",
        "AWS_SECRET_ACCESS_KEY": "must-be-unset",
        "AWS_SESSION_TOKEN": "must-be-unset",
        "AWS_PROFILE": "must-be-unset",
    }
    bash = shutil.which("bash")
    assert bash
    plan = next(script(s) for s in steps() if s.startswith("name: Plan and publish summary"))
    result = subprocess.run(  # noqa: S603 -- repo script and fake CLI; no external calls
        [bash, "-c", plan], cwd=tmp_path, env=env, capture_output=True, text=True, timeout=30
    )
    assert "PRIVATE" not in result.stdout + result.stderr
    commands = [json.loads(line) for line in calls.read_text().splitlines()]
    assert commands[0] == [
        "init",
        "-input=false",
        "-backend-config=bucket=sec-tfstate-offline-test",
        f"-backend-config=key=security-event-lake/{stack}/terraform.tfstate",
        "-backend-config=region=us-east-1",
        "-backend-config=profile=ci-state",
        "-backend-config=use_lockfile=true",
        "-backend-config=encrypt=true",
    ]
    expected_plan = [
        "plan",
        "-lock=false",
        "-input=false",
        "-compact-warnings",
        "-no-color",
        f"-out={tmp_path}/terraform-plan-{stack}/plan.tfplan",
        "-var",
        "aws_profile=ci-target",
    ]
    if stack == "security-live":
        expected_plan += ["-var", "state_bucket_name=sec-tfstate-offline-test"]
    assert commands[1] == expected_plan
    if fail:
        assert result.returncode == 1
        assert result.stdout == ""
        assert result.stderr == "Only this plan error\n"
        assert len(commands) == 2
        assert not summary.exists()
    else:
        assert result.returncode == 0, result.stderr
        assert result.stderr == ""
        assert commands[2] == ["show", "-json", f"{tmp_path}/terraform-plan-{stack}/plan.tfplan"]
        assert (
            result.stdout
            == summary.read_text()
            == (
                "create: 0, update: 1, replace: 0, delete: 0, forget: 0\n"
                "- aws_test.example: update\n"
            )
        )
