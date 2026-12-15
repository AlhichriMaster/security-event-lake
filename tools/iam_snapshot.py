"""Host-only CLI entry point for make iam-snapshot (#26); never used by offline tests."""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VALID_ENVS = frozenset({"security-live"})


def invoke(env: str, run: object = subprocess.run) -> int:
    if env not in VALID_ENVS:
        raise ValueError("set ENV=security-live (iam-snapshot is enabled only in security-live)")
    function = run(  # type: ignore[operator] # noqa: S603 -- fixed executable; env validated above
        [
            "terraform",
            f"-chdir={ROOT / 'infra/envs' / env}",
            "output",
            "-raw",
            "iam_snapshot_function_name",
        ],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    if not function or function == "null":
        raise ValueError("iam_snapshot_function_name is null (enable_iam_snapshot may be false)")
    with tempfile.TemporaryDirectory(prefix="sec-lake-iam-snapshot-") as directory:
        output = Path(directory) / "result.json"
        result = run(  # type: ignore[operator] # noqa: S603 -- fixed executable and structured arguments
            [
                "aws",
                "lambda",
                "invoke",
                "--function-name",
                function,
                "--cli-binary-format",
                "raw-in-base64-out",
                "--payload",
                "{}",
                "--cli-read-timeout",
                "130",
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


def main() -> int:
    try:
        return invoke(os.environ.get("ENV", ""))
    except (OSError, json.JSONDecodeError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"iam-snapshot invocation failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
