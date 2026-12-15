"""Host-only CLI entry point for make geoip-refresh (#27); never used by offline tests."""

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VALID_ENVS = frozenset({"security-live"})
DEFAULT_REGION = "us-east-1"
PROFILE_RE = re.compile(r"^[A-Za-z0-9._-]+$")
REGION_RE = re.compile(r"^[a-z]{2}-[a-z-]+-\d+$")


def invoke(
    env: str,
    *,
    profile: str | None = None,
    region: str = DEFAULT_REGION,
    run: object = subprocess.run,
) -> int:
    if env not in VALID_ENVS:
        raise ValueError("set ENV=security-live (geoip-refresh is enabled only in security-live)")
    if profile and not PROFILE_RE.fullmatch(profile):
        raise ValueError(f"Invalid AWS profile name: {profile!r}")
    if not REGION_RE.fullmatch(region):
        raise ValueError(f"Invalid AWS region: {region!r}")

    function = run(  # type: ignore[operator] # noqa: S603 -- fixed executable; env validated above
        [
            "terraform",
            f"-chdir={ROOT / 'infra/envs' / env}",
            "output",
            "-raw",
            "geoip_refresh_function_name",
        ],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    if not function or function == "null":
        raise ValueError("geoip_refresh_function_name is null (enable_geoip_refresh may be false)")

    with tempfile.TemporaryDirectory(prefix="sec-lake-geoip-refresh-") as directory:
        output = Path(directory) / "result.json"
        cmd = [
            "aws",
            "lambda",
            "invoke",
            "--function-name",
            function,
            "--region",
            region,
            "--cli-binary-format",
            "raw-in-base64-out",
            "--payload",
            "{}",
            "--cli-read-timeout",
            "630",
            "--output",
            "json",
        ]
        if profile:
            cmd.extend(["--profile", profile])
        cmd.append(str(output))
        env_vars = {**os.environ, "AWS_MAX_ATTEMPTS": "1"}
        result = run(  # type: ignore[operator] # noqa: S603 -- fixed executable and structured arguments
            cmd,
            check=True,
            capture_output=True,
            text=True,
            env=env_vars,
        )
        print(output.read_text())
        return 1 if json.loads(result.stdout).get("FunctionError") else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Invoke the GeoLite2 refresh Lambda.")
    parser.add_argument("--env", default=os.environ.get("ENV", ""))
    parser.add_argument("--profile", default=os.environ.get("PROFILE") or None)
    parser.add_argument("--region", default=os.environ.get("AWS_REGION") or DEFAULT_REGION)
    args = parser.parse_args(argv)
    try:
        return invoke(args.env, profile=args.profile, region=args.region)
    except (OSError, json.JSONDecodeError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"geoip-refresh invocation failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
