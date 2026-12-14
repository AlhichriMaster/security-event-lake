"""Host-only CLI entry point for make merge; never used by offline checks."""

import json
import os
import subprocess
import tempfile
from pathlib import Path

from pipeline.merge import parse_time

ROOT = Path(__file__).resolve().parents[1]
VALID_ENVS = frozenset({"security-live", "security-replay"})


def invoke(env, start, end, run=subprocess.run):
    if env not in VALID_ENVS:
        raise ValueError("set ENV=security-live or ENV=security-replay")
    if bool(start) != bool(end):
        raise ValueError("START and END must be supplied together")
    payload = {}
    if start:
        if parse_time(start) > parse_time(end):
            raise ValueError("START must not be after END")
        payload = {"start": start, "end": end}
    function = run(  # noqa: S603 -- fixed executable; env validated above; no shell
        [
            "terraform",
            f"-chdir={ROOT / 'infra/envs' / env}",
            "output",
            "-raw",
            "merge_function_name",
        ],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    with tempfile.TemporaryDirectory(prefix="sec-lake-merge-") as directory:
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
                json.dumps(payload),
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
        print(output.read_text())
        return 1 if json.loads(result.stdout).get("FunctionError") else 0


def main():
    try:
        return invoke(
            os.environ.get("ENV", ""), os.environ.get("START", ""), os.environ.get("END", "")
        )
    except (OSError, json.JSONDecodeError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"merge invocation failed: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
