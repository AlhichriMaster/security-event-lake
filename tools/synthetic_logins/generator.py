"""Replay-only uploader and CLI for synthetic CloudTrail ConsoleLogin records (#28)."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from tools.synthetic_logins.scenarios import (
    DEFAULT_ACCOUNT_ID,
    DEFAULT_REGION,
    RUN_ID_RE,
    SCENARIOS,
    generate_scenario,
)

ROOT = Path(__file__).resolve().parents[2]
REPLAY_ENV = "security-replay"

BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
KMS_ARN_RE = re.compile(r"^arn:aws:kms:[a-z0-9-]+:[0-9]{12}:key/[A-Za-z0-9-]+$")
PROFILE_RE = re.compile(r"^[A-Za-z0-9._-]+$")
REGION_RE = re.compile(r"^[a-z]{2}-[a-z-]+-\d+$")
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")


def replay_targets(
    env: str = REPLAY_ENV,
    *,
    run: Any = subprocess.run,
) -> tuple[str, str]:
    """Return validated (raw_bucket, kms_key_arn) exclusively for security-replay."""
    if env != REPLAY_ENV:
        raise ValueError(f"synthetic_logins writes only to {REPLAY_ENV}; refusing env={env!r}")

    result = run(  # noqa: S603 -- fixed executable, hardcoded replay env
        ["terraform", f"-chdir={ROOT / 'infra/envs' / REPLAY_ENV}", "output", "-json"],
        check=True,
        capture_output=True,
        text=True,
    )
    raw = json.loads(result.stdout or "{}")
    values = {key: entry["value"] for key, entry in raw.items() if isinstance(entry, dict)}

    raw_bucket = values.get("raw_bucket")
    if not isinstance(raw_bucket, str) or not BUCKET_RE.fullmatch(raw_bucket):
        raise ValueError(f"Invalid or missing Terraform output 'raw_bucket': {raw_bucket!r}")
    if "-replay-" not in raw_bucket or "-live" in raw_bucket or "sec_live" in raw_bucket:
        raise ValueError(f"Refusing non-replay raw_bucket: {raw_bucket!r}")

    platform = values.get("platform")
    kms_key_arn = platform.get("kms_key_arn") if isinstance(platform, dict) else None
    if not isinstance(kms_key_arn, str) or not KMS_ARN_RE.fullmatch(kms_key_arn):
        raise ValueError(f"Invalid or missing platform.kms_key_arn: {kms_key_arn!r}")

    return raw_bucket, kms_key_arn


def build_object_key(
    scenario: str,
    run_id: str,
    *,
    upload_time: datetime,
    account_id: str = DEFAULT_ACCOUNT_ID,
    region: str = DEFAULT_REGION,
) -> str:
    """Return a CloudTrail raw key matching raw-cloudtrail-pattern and normaliser dispatch."""
    if not SLUG_RE.fullmatch(scenario):
        raise ValueError(f"Invalid scenario slug: {scenario!r}")
    if not RUN_ID_RE.fullmatch(run_id):
        raise ValueError(f"Invalid run_id: {run_id!r}")
    utc_now = upload_time.astimezone(UTC)
    return (
        f"cloudtrail/AWSLogs/o-replay000000/{account_id}/CloudTrail/{region}/"
        f"{utc_now:%Y/%m/%d}/synthetic-{scenario}-{run_id}.json.gz"
    )


def upload_records(
    *,
    raw_bucket: str,
    kms_key_arn: str,
    key: str,
    records: list[dict[str, Any]],
    region: str = DEFAULT_REGION,
    profile: str | None = None,
    run: Any = subprocess.run,
) -> dict[str, Any]:
    """Gzip {"Records": records} and upload to security-replay raw bucket with SSE-KMS."""
    if "-replay-" not in raw_bucket or "-live" in raw_bucket or "sec_live" in raw_bucket:
        raise ValueError(f"Refusing non-replay raw_bucket: {raw_bucket!r}")
    if profile and not PROFILE_RE.fullmatch(profile):
        raise ValueError(f"Invalid AWS profile: {profile!r}")
    if not REGION_RE.fullmatch(region):
        raise ValueError(f"Invalid AWS region: {region!r}")

    payload = json.dumps({"Records": records}, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )
    compressed = gzip.compress(payload, mtime=0)

    with tempfile.TemporaryDirectory(prefix="sec-replay-synth-logins-") as directory:
        body_path = Path(directory) / "payload.json.gz"
        body_path.write_bytes(compressed)
        cmd = [
            "aws",
            "--region",
            region,
            "--no-cli-pager",
            "s3api",
            "put-object",
            "--bucket",
            raw_bucket,
            "--key",
            key,
            "--body",
            str(body_path),
            "--content-type",
            "application/json",
            "--content-encoding",
            "gzip",
            "--server-side-encryption",
            "aws:kms",
            "--ssekms-key-id",
            kms_key_arn,
            "--output",
            "json",
        ]
        if profile:
            cmd.extend(["--profile", profile])
        result = run(  # noqa: S603 -- fixed executable and validated args
            cmd,
            check=True,
            capture_output=True,
            text=True,
        )

    response = json.loads(result.stdout or "{}")
    etag = str(response.get("ETag", "")).strip('"')
    if not etag:
        raise RuntimeError("s3api put-object did not return an ETag")
    object_hash = hashlib.sha256((key + etag).encode()).hexdigest()
    return {
        "bucket": raw_bucket,
        "key": key,
        "etag": etag,
        "object_hash": object_hash,
        "bytes_gzip": len(compressed),
    }


def generate_and_upload(
    *,
    scenario: str = "all",
    env: str = REPLAY_ENV,
    stage: str = "all",
    base_time: str | datetime | None = None,
    ip_a: str | None = None,
    ip_b: str | None = None,
    account_id: str = DEFAULT_ACCOUNT_ID,
    region: str = DEFAULT_REGION,
    run_id: str | None = None,
    now: datetime | None = None,
    dry_run: bool = False,
    out_path: Path | None = None,
    profile: str | None = None,
    run: Any = subprocess.run,
) -> dict[str, Any]:
    """Generate synthetic ConsoleLogin records and optionally upload them to security-replay."""
    if env != REPLAY_ENV:
        raise ValueError(f"synthetic_logins writes only to {REPLAY_ENV}; refusing env={env!r}")
    effective_run_id = run_id or uuid.uuid4().hex[:12]
    upload_time = (now or datetime.now(UTC)).astimezone(UTC)
    records = generate_scenario(
        scenario,
        base_time=base_time,
        stage=stage,
        ip_a=ip_a,
        ip_b=ip_b,
        account_id=account_id,
        region=region,
        run_id=effective_run_id,
    )
    key = build_object_key(
        scenario,
        effective_run_id,
        upload_time=upload_time,
        account_id=account_id,
        region=region,
    )
    event_times = [r["eventTime"] for r in records]
    summary: dict[str, Any] = {
        "env": REPLAY_ENV,
        "scenario": scenario,
        "stage": stage,
        "run_id": effective_run_id,
        "record_count": len(records),
        "min_event_time": min(event_times),
        "max_event_time": max(event_times),
        "key": key,
    }

    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            json.dumps({"Records": records}, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        summary["out_path"] = str(out_path)
        return summary

    if dry_run:
        summary["dry_run"] = True
        return summary

    raw_bucket, kms_key_arn = replay_targets(env=env, run=run)
    upload_meta = upload_records(
        raw_bucket=raw_bucket,
        kms_key_arn=kms_key_arn,
        key=key,
        records=records,
        region=region,
        profile=profile,
        run=run,
    )
    return summary | upload_meta


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate CloudTrail ConsoleLogin records for security-replay."
    )
    parser.add_argument("--env", default=os.environ.get("ENV") or REPLAY_ENV)
    parser.add_argument("--scenario", default=os.environ.get("SCENARIO") or "all")
    parser.add_argument("--stage", default=os.environ.get("STAGE") or "all")
    parser.add_argument("--base-time", default=os.environ.get("BASE_TIME") or None)
    parser.add_argument("--ip-a", default=os.environ.get("IP_A") or None)
    parser.add_argument("--ip-b", default=os.environ.get("IP_B") or None)
    parser.add_argument("--run-id", default=os.environ.get("RUN_ID") or None)
    parser.add_argument("--profile", default=os.environ.get("PROFILE") or None)
    parser.add_argument("--region", default=os.environ.get("AWS_REGION") or DEFAULT_REGION)
    parser.add_argument("--out", default=os.environ.get("OUT") or None)
    parser.add_argument(
        "--dry-run",
        action="store_true",
        default=os.environ.get("DRY_RUN", "").lower() in {"1", "true", "yes"},
    )
    parser.add_argument("--list", action="store_true", help="List available scenarios.")
    args = parser.parse_args(argv)

    if args.list:
        catalog = [
            {"name": spec.name, "rule": spec.rule, "description": spec.description}
            for spec in SCENARIOS.values()
        ]
        print(json.dumps(catalog, indent=2))
        return 0

    try:
        result = generate_and_upload(
            scenario=args.scenario,
            env=args.env,
            stage=args.stage,
            base_time=args.base_time,
            ip_a=args.ip_a,
            ip_b=args.ip_b,
            region=args.region,
            run_id=args.run_id,
            dry_run=args.dry_run,
            out_path=Path(args.out) if args.out else None,
            profile=args.profile,
        )
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    except (
        OSError,
        json.JSONDecodeError,
        ValueError,
        RuntimeError,
        subprocess.CalledProcessError,
    ) as exc:
        print(f"synthetic-logins failed: {exc}", file=sys.stderr)
        return 1
