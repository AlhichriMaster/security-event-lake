"""Operator helpers for the daily dbt Lambda/ECR image, Step Functions job, and local runs (#32)."""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import boto3

from pipeline import merge
from transform.handler import OBSERVATION_MODELS, Config, audit_run, maintain_curated, run_dbt_step

ROOT = Path(__file__).resolve().parents[1]
VALID_ENVS = frozenset({"security-live", "security-replay"})
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
TAG_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
ECR_URL_RE = re.compile(r"^([0-9]{12}\.dkr\.ecr\.[a-z0-9-]+\.amazonaws\.com)/([a-z0-9._-]+)$")
REQUIRED_ENV_CONFIG = (
    "SEC_LAKE_DBT_WORKGROUP",
    "SEC_LAKE_PLATFORM_BUCKET",
    "SEC_LAKE_LANDING_DB",
    "SEC_LAKE_STAGED_DB",
    "SEC_LAKE_CURATED_DB",
    "SEC_LAKE_RUN_LOG_TABLE",
)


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


def _outputs_from_dict(raw: dict[str, Any]) -> dict[str, Any]:
    return {
        key: entry["value"] if isinstance(entry, dict) and "value" in entry else entry
        for key, entry in raw.items()
    }


def resolve_runtime_config(
    env: str,
    *,
    outputs_file: str | Path | None = None,
    run: Any = subprocess.run,
) -> dict[str, str]:
    """Resolve runtime dbt settings from env vars, an exported JSON file, or Terraform outputs."""
    if env not in VALID_ENVS:
        raise ValueError(f"ENV must be one of {sorted(VALID_ENVS)}, got {env!r}")
    env_short = "live" if env == "security-live" else "replay"

    if all(os.environ.get(key) for key in REQUIRED_ENV_CONFIG):
        cfg = {
            "workgroup": os.environ["SEC_LAKE_DBT_WORKGROUP"],
            "platform_bucket": os.environ["SEC_LAKE_PLATFORM_BUCKET"],
            "landing_db": os.environ["SEC_LAKE_LANDING_DB"],
            "staged_db": os.environ["SEC_LAKE_STAGED_DB"],
            "curated_db": os.environ["SEC_LAKE_CURATED_DB"],
            "run_log_table": os.environ["SEC_LAKE_RUN_LOG_TABLE"],
            "env_name": env_short,
        }
        if os.environ.get("SEC_LAKE_STATE_TABLE"):
            cfg["state_table"] = os.environ["SEC_LAKE_STATE_TABLE"]
        return cfg

    file_arg = outputs_file or os.environ.get("SEC_LAKE_TF_OUTPUTS_FILE")
    if file_arg:
        raw = json.loads(Path(file_arg).read_text(encoding="utf-8") or "{}")
        outputs = _outputs_from_dict(raw)
    else:
        outputs = terraform_outputs(env, run=run)

    platform = outputs["platform"]
    cfg = {
        "workgroup": platform["dbt_workgroup"],
        "platform_bucket": platform["platform_bucket"],
        "landing_db": outputs["landing_database_name"],
        "staged_db": outputs["staged_database_name"],
        "curated_db": f"sec_{env_short}_curated",
        "run_log_table": platform["run_log_table"],
        "env_name": env_short,
    }
    if outputs.get("state_table_name"):
        cfg["state_table"] = outputs["state_table_name"]
    return cfg


def push_image(
    env: str,
    *,
    tag: str = "latest",
    profile: str | None = None,
    update_lambda: bool = True,
    run: Any = subprocess.run,
) -> str:
    """Build transform/Dockerfile (linux/amd64), push to ECR, and redeploy Lambda by digest."""
    if not TAG_RE.fullmatch(tag):
        raise ValueError(f"invalid image tag: {tag!r}")
    outputs = terraform_outputs(env, run=run)
    repo_url = outputs.get("dbt_ecr_repository_url")
    if not isinstance(repo_url, str) or not ECR_URL_RE.fullmatch(repo_url):
        raise ValueError(f"missing or invalid dbt_ecr_repository_url: {repo_url!r}")
    registry, repo_name = repo_url.split("/", 1)
    image_uri = f"{repo_url}:{tag}"

    session = boto3.Session(profile_name=profile) if profile else boto3.Session()
    ecr = session.client("ecr", region_name="us-east-1")
    token_data = ecr.get_authorization_token()["authorizationData"][0]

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

    fn_name = outputs.get("dbt_function_name")
    if update_lambda and isinstance(fn_name, str) and fn_name:
        images = ecr.describe_images(repositoryName=repo_name, imageIds=[{"imageTag": tag}])
        digest = images["imageDetails"][0]["imageDigest"]
        pinned_uri = f"{repo_url}@{digest}"
        lam = session.client("lambda", region_name="us-east-1")
        lam.update_function_code(FunctionName=fn_name, ImageUri=pinned_uri)
        lam.get_waiter("function_updated_v2").wait(FunctionName=fn_name)
        return pinned_uri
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


def _summary_bucket(select: list[str] | None) -> str:
    if select and set(select) <= {"dim_principal", "geo_ranges"}:
        return "dimensions"
    if select and set(select) <= {"v_authentication", "v_api_activity"}:
        return "views"
    if select and set(select) <= set(OBSERVATION_MODELS):
        return "observations"
    return "build"


def run_local(
    env: str,
    *,
    step: str = "all",
    select: list[str] | None = None,
    run_date: str | None = None,
    run_id: str | None = None,
    started_at: str | None = None,
    state_dir: str | Path | None = None,
    outputs_file: str | Path | None = None,
    profile: str | None = None,
    run: Any = subprocess.run,
    session_factory: Any = None,
    dbt_invoke: Any = None,
) -> dict[str, Any]:
    """Run daily dbt steps locally (used by `make dbt-local` and the Airflow DAG)."""
    cfg_values = resolve_runtime_config(env, outputs_file=outputs_file, run=run)
    started_dt = (
        merge.parse_time(started_at) if started_at else datetime.now(UTC).replace(microsecond=0)
    )
    effective_date = run_date or started_dt.strftime("%Y-%m-%d")
    if not DATE_RE.fullmatch(effective_date):
        raise ValueError(f"run_date must be YYYY-MM-DD, got {effective_date!r}")
    effective_run_id = run_id or f"local-{started_dt:%Y%m%dT%H%M%SZ}"
    effective_started_at = started_at or started_dt.isoformat().replace("+00:00", "Z")

    factory = session_factory or boto3.Session
    session = factory(profile_name=profile) if profile else factory()
    # dbt-athena reads AWS_PROFILE from env when aws_profile_name is omitted.
    if profile:
        os.environ["AWS_PROFILE"] = profile

    athena = merge.Athena(
        session.client("athena", region_name="us-east-1"),
        cfg_values["workgroup"],
        lambda: 300_000,
    )
    glue = session.client("glue", region_name="us-east-1")
    s3 = session.client("s3", region_name="us-east-1")
    state_tbl = (
        session.resource("dynamodb", region_name="us-east-1").Table(cfg_values["state_table"])
        if cfg_values.get("state_table")
        else None
    )
    state_path = Path(state_dir) if state_dir else None

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        cfg = Config(
            workgroup=cfg_values["workgroup"],
            platform_bucket=cfg_values["platform_bucket"],
            landing_db=cfg_values["landing_db"],
            staged_db=cfg_values["staged_db"],
            curated_db=cfg_values["curated_db"],
            run_log_table=cfg_values["run_log_table"],
            state_table=cfg_values.get("state_table"),
            env_name=cfg_values["env_name"],
            profiles_dir=tmp / "profiles",
            target_path=tmp / "target",
            log_path=tmp / "logs",
        )
        results: dict[str, Any] = {
            "env": env,
            "run_date": effective_date,
            "run_id": effective_run_id,
            "started_at": effective_started_at,
        }
        if step in {"all", "build"}:
            if select:
                summary = run_dbt_step(
                    {"step": "build", "select": select, "run_date": effective_date},
                    config=cfg,
                    invoke=dbt_invoke,
                    glue=glue,
                    s3=s3,
                    athena=athena,
                    state=state_tbl,
                )
                bucket = _summary_bucket(select)
                results[bucket] = summary
                if state_path is not None:
                    state_path.mkdir(parents=True, exist_ok=True)
                    (state_path / f"{bucket}.json").write_text(
                        json.dumps(summary), encoding="utf-8"
                    )
            else:
                results["dimensions"] = run_dbt_step(
                    {"step": "build", "select": ["dim_principal", "geo_ranges"]},
                    config=cfg,
                    invoke=dbt_invoke,
                    glue=glue,
                    s3=s3,
                    athena=athena,
                )
                results["views"] = run_dbt_step(
                    {"step": "build", "select": ["v_authentication", "v_api_activity"]},
                    config=cfg,
                    invoke=dbt_invoke,
                    glue=glue,
                    s3=s3,
                    athena=athena,
                )
                results["observations"] = run_dbt_step(
                    {
                        "step": "build",
                        "select": list(OBSERVATION_MODELS),
                        "run_date": effective_date,
                    },
                    config=cfg,
                    invoke=dbt_invoke,
                    glue=glue,
                    s3=s3,
                    athena=athena,
                    state=state_tbl,
                )
        if step in {"all", "maintain"}:
            results["maintain"] = maintain_curated(
                {"step": "maintain", "run_id": effective_run_id, "run_date": effective_date},
                config=cfg,
                athena=athena,
                glue=glue,
            )
            if state_path is not None:
                state_path.mkdir(parents=True, exist_ok=True)
                (state_path / "maintain.json").write_text(
                    json.dumps(results["maintain"]), encoding="utf-8"
                )
        if step in {"all", "audit"}:
            maintain_res = results.get("maintain") or {}
            dim_res = results.get("dimensions") or {}
            views_res = results.get("views") or {}
            obs_res = results.get("observations") or {}
            if state_path is not None:
                maintain_file = state_path / "maintain.json"
                if not maintain_res and maintain_file.is_file():
                    maintain_res = json.loads(maintain_file.read_text(encoding="utf-8"))
                dim_file = state_path / "dimensions.json"
                views_file = state_path / "views.json"
                obs_file = state_path / "observations.json"
                if not dim_res and dim_file.is_file():
                    dim_res = json.loads(dim_file.read_text(encoding="utf-8"))
                if not views_res and views_file.is_file():
                    views_res = json.loads(views_file.read_text(encoding="utf-8"))
                if not obs_res and obs_file.is_file():
                    obs_res = json.loads(obs_file.read_text(encoding="utf-8"))
            results["audit"] = audit_run(
                {
                    "step": "audit",
                    "run_id": effective_run_id,
                    "run_date": effective_date,
                    "started_at": effective_started_at,
                    "dimensions_result": dim_res,
                    "views_result": views_res,
                    "observations_result": obs_res,
                    "maintain_result": maintain_res,
                },
                config=cfg,
                athena=athena,
            )
            if state_path is not None:
                shutil.rmtree(state_path, ignore_errors=True)
        return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Daily dbt job operations CLI.")
    parser.add_argument("--env", default=os.environ.get("ENV") or "security-replay")
    parser.add_argument("--profile", default=os.environ.get("PROFILE") or None)
    parser.add_argument("--tag", default=os.environ.get("TAG") or "latest")
    parser.add_argument("--run-date", default=os.environ.get("RUN_DATE") or None)
    parser.add_argument("--run-id", default=None)
    parser.add_argument("--started-at", default=None)
    parser.add_argument("--state-dir", default=None)
    parser.add_argument(
        "--tf-outputs-file", default=os.environ.get("SEC_LAKE_TF_OUTPUTS_FILE") or None
    )
    parser.add_argument("--no-update-lambda", action="store_true")
    parser.add_argument(
        "--step", choices=["all", "build", "maintain", "audit", "push", "trigger"], default="all"
    )
    parser.add_argument("--select", nargs="*", default=None)
    args = parser.parse_args(argv)

    if args.step == "push":
        uri = push_image(
            args.env,
            tag=args.tag,
            profile=args.profile,
            update_lambda=not args.no_update_lambda,
        )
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
        run_id=args.run_id,
        started_at=args.started_at,
        state_dir=args.state_dir,
        outputs_file=args.tf_outputs_file,
        profile=args.profile,
    )
    print(json.dumps(out, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
