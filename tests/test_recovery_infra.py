"""Render the actual replay bindings offline and exercise the exact zip contents."""

import json
import re
import subprocess
import sys
import zipfile
from pathlib import Path

from test_ci_policies import ROOT, blocks, console, module

REPLAY = module("security-replay")
HCL = (REPLAY / "recovery.tf").read_text()


def test_probe_policy(tmp_path):
    values = {
        "module.platform.writer_workgroup": "sec-replay-writer",
        "module.platform.platform_bucket": "sec-replay-platform-abcd1234",
        "module.platform.kms_key_arn": "arn:aws:kms:us-east-1:111111111111:key/replay-key",
        "aws_cloudwatch_log_group.orphan_probe.arn": (
            "arn:aws:logs:us-east-1:111111111111:log-group:/aws/lambda/sec-replay-orphan-probe"
        ),
    }
    bindings = []
    for resource, attribute in [
        ("aws_iam_role", "assume_role_policy"),
        ("aws_iam_role_policy", "policy"),
    ]:
        body = blocks(HCL, f'resource "{resource}"')["orphan_probe"]
        binding = re.search(rf"\b{attribute}\s*=\s*(templatefile\(.*?\n  }}\))", body, re.S)
        expression = binding[1].replace("${path.module}", str(REPLAY))
        for key, value in values.items():
            expression = expression.replace(key, json.dumps(value))
        bindings.append(f"jsondecode({expression})")
    rendered = console(tmp_path, "security-replay", "jsonencode([" + ",".join(bindings) + "])")
    assert rendered.returncode == 0, rendered.stderr
    trust, policy = json.loads(json.loads(rendered.stdout))
    assert trust["Statement"] == [
        {
            "Effect": "Allow",
            "Action": "sts:AssumeRole",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Condition": {"StringEquals": {"aws:SourceAccount": "111111111111"}},
        }
    ]
    assert policy == json.loads((ROOT / "tests/golden/recovery/orphan_probe.json").read_text())
    assert not re.search(r"sec[-_]live|glue:|dynamodb:|states:|warehouse", json.dumps(policy), re.I)
    for row in policy["Statement"]:
        assert row["Resource"] != "*"
        assert all("*" not in action for action in row["Action"])


def test_replay_only_package(tmp_path):
    for stack in ("security-live", "management", "sandbox"):
        for path in module(stack).rglob("*.tf"):
            if ".terraform" not in path.parts:
                assert not re.search("orphan[-_]probe", path.read_text())
    function = blocks(HCL, 'resource "aws_lambda_function"')["orphan_probe"]
    assert re.search(r"timeout\s*=\s*10\b", function)
    assert "WORKGROUP = module.platform.writer_workgroup" in function
    assert "tools.recovery.orphan_probe.lambda_handler" in function
    assert "aws_lambda_function.orphan_probe.function_name" in (REPLAY / "outputs.tf").read_text()
    archive = blocks(HCL, 'data "archive_file"')["orphan_probe"]
    assert "${path.root}/.build/orphan_probe.zip" in archive
    sources = re.findall(r'filename\s*=\s*"([^"]+)"\s+content\s*=\s*file\("([^"]+)"\)', archive)
    assert [name for name, _ in sources] == [
        "tools/__init__.py",
        "tools/recovery/__init__.py",
        "tools/recovery/orphan_probe.py",
    ]
    assert archive.count("source {") == len(sources)
    path = tmp_path / "orphan_probe.zip"
    with zipfile.ZipFile(path, "w") as package:
        for name, source in sources:
            original = Path(source.replace("${path.root}", str(REPLAY))).resolve()
            assert original == ROOT / name
            package.write(original, name)
    subprocess.run(  # noqa: S603
        [
            sys.executable,
            "-I",
            "-S",
            "-c",
            "import sys; sys.path.insert(0, 'orphan_probe.zip'); "
            "from tools.recovery.orphan_probe import lambda_handler as h; assert callable(h)",
        ],
        cwd=tmp_path,
        check=True,
    )
