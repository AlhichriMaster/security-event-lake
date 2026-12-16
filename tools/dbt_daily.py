"""Operator helpers for the daily dbt Lambda/ECR image, Step Functions job, and local runs (#32)."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import boto3

from pipeline import merge
from transform.handler import Config, audit_run, run_dbt_step

ROOT = Path(__file__).resolve().parents[1]
VALID_ENVS = frozenset({"security-live", "security-replay"})
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
TAG_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
ECR_URL_RE = re.compile(r"^([0-9]{12}\.dkr\.ecr\.[a-z0-9-]+\.amazonaws\.com)/([a-z0-9._-]+)$")


def terraform_outputs(env: str, *, run: Any = subprocess.run) -> dict[str, Any]:
    if env not in VALID_ENVS:
        raise ValueError(f"ENV must be one of {sorted(VALID_ENVS)}, got {env!r}")
    res = run(  # noqa: S603 -- fixed executable, validated env
        ["terraform", f"-chdir={ROOT / 'infra/envs' / env}", "output", "-json"],
        check=True,
        capture_output=True,
        text=True,
    )
    raw = json.loads(res.stdout or "{}")
    return {key: entry["value"] for key, entry in raw.items() if isinstance(entry, dict)}


def push_image(
    env: str,
    *,
    tag: str = "latest",
    profile: str | None = None,
    run: Any = subprocess.run,
) -> str:
    """Build transform/Dockerfile (linux/amd64) and push it to the env's ECR repo."""
    if not TAG_RE.fullmatch(tag):
        raise ValueError(f"invalid image tag: {tag!r}")
    outputs = terraform_outputs(env, run=run)
    repo_url = outputs.get("dbt_ecr_repository_url")
    if not isinstance(repo_url, str) or not ECR_URL_RE.fullmatch(repo_url):
        raise ValueError(f"missing or invalid dbt_ecr_repository_url: {repo_url!r}")
    registry = repo_url.split("/", 1)[0]
    image_uri = f"{repo_url}:{tag}"

    session = boto3.Session(profile_name=profile) if profile else boto3.Session()
    ecr = session.client("ecr", region_name="us-east-1")
    token_data = ecr.get_authorization_token()["authorizationData"][0]
    import base64  # noqa: PLC0415

    decoded = base64.b64decode(token_data["authorizationToken"]).decode("utf-8")
    username, _, password = decoded.partition(":")

    run(  # noqa: S603
        [
            "docker",
            "build",
            "--platform",
            "linux/amd64",
            "-f",
            str(ROOT / "transform/Dockerfile"),
            "-t",
            image_uri,
            str(ROOT),
        ],
        # Avoid Buildx provenance manifest lists on hosts with BuildKit, while
        # remaining compatible with legacy Docker builders lacking `--provenance`.
        env={**os.environ, "BUILDX_NO_DEFAULT_ATTESTATIONS": "1"},
        check=True,
    )
    run(  # noqa: S603
        ["docker", "login", "--username", username, "--password-stdin", registry],
        input=password,
        text=True,
        check=True,
    )
    run(["docker", "push", image_uri], check=True)  # noqa: S603
    return image_uri


def trigger_daily_job(
    env: str,
    *,
    run_date: str | None = None,
    profile: str | None = None,
    run: Any = subprocess.run,
) -> dict[str, Any]:
    outputs = terraform_outputs(env, run=run)
    fn_name = outputs.get("dbt_start_function_name")
    if not isinstance(fn_name, str) or not fn_name:
        raise ValueError("missing terraform output dbt_start_function_name")
    payload: dict[str, Any] = {"manual": True}
    if run_date:
        if not DATE_RE.fullmatch(run_date):
            raise ValueError(f"run_date must be YYYY-MM-DD, got {run_date!r}")
        payload["run_date"] = run_date

    session = boto3.Session(profile_name=profile) if profile else boto3.Session()
    lam = session.client("lambda", region_name="us-east-1")
    resp = lam.invoke(FunctionName=fn_name, Payload=json.dumps(payload).encode("utf-8"))
    body = json.loads(resp["Payload"].read().decode("utf-8"))
    if resp.get("FunctionError"):
        raise RuntimeError(f"starter failed: {body}")
    return body


def run_local(
    env: str,
    *,
    step: str = "all",
    select: list[str] | None = None,
    run_date: str | None = None,
    profile: str | None = None,
    run: Any = subprocess.run,
) -> dict[str, Any]:
    """Run daily dbt steps locally (used by `make dbt-local` and the Airflow DAG)."""
    outputs = terraform_outputs(env, run=run)
    platform = outputs["platform"]
    env_short = "live" if env == "security-live" else "replay"
    prefix = "sec"
    curated_db = f"{prefix}_{env_short}_curated"
    landing_db = outputs["landing_database_name"]
    staged_db = outputs["staged_database_name"]

    effective_date = run_date or datetime.now(UTC).strftime("%Y-%m-%d")
    if not DATE_RE.fullmatch(effective_date):
        raise ValueError(f"run_date must be YYYY-MM-DD, got {effective_date!r}")

    session = boto3.Session(profile_name=profile) if profile else boto3.Session()
    # dbt-athena reads AWS_PROFILE from env when aws_profile_name is omitted.
    if profile:
        os.environ["AWS_PROFILE"] = profile

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        cfg = Config(
            workgroup=platform["dbt_workgroup"],
            platform_bucket=platform["platform_bucket"],
            landing_db=landing_db,
            staged_db=staged_db,
            curated_db=curated_db,
            run_log_table=platform["run_log_table"],
            env_name=env_short,
            profiles_dir=tmp / "profiles",
            target_path=tmp / "target",
            log_path=tmp / "logs",
        )
        results: dict[str, Any] = {"env": env, "run_date": effective_date}
        if step in {"all", "build"}:
            if select:
                results["build"] = run_dbt_step({"step": "build", "select": select}, config=cfg)
            else:
                results["dimensions"] = run_dbt_step(
                    {"step": "build", "select": ["dim_principal", "geo_ranges"]}, config=cfg
                )
                results["views"] = run_dbt_step(
                    {"step": "build", "select": ["v_authentication", "v_api_activity"]},
                    config=cfg,
                )
        if step in {"all", "audit"}:
            athena = merge.Athena(
                session.client("athena", region_name="us-east-1"),
                cfg.workgroup,
                lambda: 300_000,
            )
            results["audit"] = audit_run(
                {
                    "step": "audit",
                    "run_date": effective_date,
                    "dimensions_result": results.get("dimensions", {}),
                    "views_result": results.get("views", {}),
                },
                config=cfg,
                athena=athena,
            )
        return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Daily dbt job operations CLI.")
    parser.add_argument("--env", default=os.environ.get("ENV") or "security-replay")
    parser.add_argument("--profile", default=os.environ.get("PROFILE") or None)
    parser.add_argument("--tag", default=os.environ.get("TAG") or "latest")
    parser.add_argument("--run-date", default=os.environ.get("RUN_DATE") or None)
    parser.add_argument(
        "--step", choices=["all", "build", "audit", "push", "trigger"], default="all"
    )
    parser.add_argument("--select", nargs="*", default=None)
    args = parser.parse_args(argv)

    if args.step == "push":
        uri = push_image(args.env, tag=args.tag, profile=args.profile)
        print(json.dumps({"pushed": uri}))
        return 0
    if args.step == "trigger":
        out = trigger_daily_job(args.env, run_date=args.run_date, profile=args.profile)
        print(json.dumps(out))
        return 0
    out = run_local(
        args.env,
        step=args.step,
        select=args.select,
        run_date=args.run_date,
        profile=args.profile,
    )
    print(json.dumps(out, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
