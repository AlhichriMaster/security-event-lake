"""Host-only manual cycle CLI. Offline tests substitute the subprocess runner."""

import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VALID_ENVS = frozenset({"security-live", "security-replay"})


def invoke(env, run=subprocess.run):
    if env not in VALID_ENVS:
        raise ValueError("set ENV=security-live or ENV=security-replay")
    function = run(  # noqa: S603 -- fixed executable, validated environment, no shell
        [
            "terraform",
            f"-chdir={ROOT / 'infra/envs' / env}",
            "output",
            "-raw",
            "cycle_start_function_name",
        ],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", function):
        raise ValueError("Terraform did not return a Lambda function name")
    with tempfile.TemporaryDirectory(prefix="sec-lake-cycle-") as directory:
        output = Path(directory) / "result.json"
        result = run(  # noqa: S603 -- fixed executable and structured arguments
            [
                "aws",
                "lambda",
                "invoke",
                "--function-name",
                function,
                "--cli-binary-format",
                "raw-in-base64-out",
                "--payload",
                '{"manual": true}',
                "--cli-read-timeout",
                "310",
                "--output",
                "json",
                str(output),
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        metadata = json.loads(result.stdout)
        if not isinstance(metadata, dict) or metadata.get("FunctionError"):
            raise ValueError("starter Lambda invocation failed")
        if metadata.get("StatusCode") != 200:
            raise ValueError("starter Lambda did not return HTTP 200")
        payload = json.loads(output.read_text())
        if not isinstance(payload, dict) or not (
            (
                set(payload) == {"started", "reason", "name"}
                and payload["started"] is False
                and payload["reason"] == "duplicate"
                and isinstance(payload["name"], str)
                and re.fullmatch(r"manual-\d{8}T\d{6}Z", payload["name"])
            )
            or (
                set(payload) == {"started", "name"}
                and payload["started"] is True
                and isinstance(payload["name"], str)
                and re.fullmatch(r"manual-\d{8}T\d{6}Z", payload["name"])
            )
        ):
            raise ValueError("starter returned an invalid result")
        print(json.dumps(payload, sort_keys=True))
        return 0


def main():
    try:
        return invoke(os.environ.get("ENV", ""))
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"cycle invocation failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
