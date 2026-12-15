"""Replay-only uploader and synthetic GeoIP fixture seeder (#28)."""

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

from ingestion.geoip_refresh.handler import _parse_ipv4_cidr
from tools.synthetic_logins.scenarios import (
    DEFAULT_ACCOUNT_ID,
    DEFAULT_REGION,
    RUN_ID_RE,
    SCENARIOS,
    _resolve_ip_slot,
    generate_scenario,
)

ROOT = Path(__file__).resolve().parents[2]
REPLAY_ENV = "security-replay"

BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
KMS_ARN_RE = re.compile(r"^arn:aws:kms:[a-z0-9-]+:[0-9]{12}:key/[A-Za-z0-9-]+$")
PROFILE_RE = re.compile(r"^[A-Za-z0-9._-]+$")
REGION_RE = re.compile(r"^[a-z]{2}-[a-z-]+-\d+$")
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")

# Non-overlapping RFC 5737 synthetic geography matching scenario defaults:
# - NYC (198.51.100.0/24) <-> Toronto (203.0.113.0/24) = 550.9 km (>= 500 km)
# - Ithaca midpoint (192.0.2.128/25, .200) is ~276 km from NYC and ~275 km from Toronto (< 500 km)
# - Newark (192.0.2.0/25) covers brute-force defaults (.10-.50)
SYNTHETIC_GEO_ZONES = (
    {
        "network": "198.51.100.0/24",
        "geoname_id": 900001,
        "country_iso_code": "US",
        "country_name": "United States",
        "city_name": "New York",
        "latitude": 40.7128,
        "longitude": -74.0060,
        "asn": 64512,
        "asn_org": "Synthetic Replay Net NY",
    },
    {
        "network": "203.0.113.0/24",
        "geoname_id": 900002,
        "country_iso_code": "CA",
        "country_name": "Canada",
        "city_name": "Toronto",
        "latitude": 43.6532,
        "longitude": -79.3832,
        "asn": 64513,
        "asn_org": "Synthetic Replay Net YYZ",
    },
    {
        "network": "192.0.2.128/25",
        "geoname_id": 900003,
        "country_iso_code": "US",
        "country_name": "United States",
        "city_name": "Ithaca",
        "latitude": 42.2000,
        "longitude": -76.6500,
        "asn": 64514,
        "asn_org": "Synthetic Replay Net Mid",
    },
    {
        "network": "192.0.2.0/25",
        "geoname_id": 900004,
        "country_iso_code": "US",
        "country_name": "United States",
        "city_name": "Newark",
        "latitude": 40.7357,
        "longitude": -74.1724,
        "asn": 64515,
        "asn_org": "Synthetic Replay Net BF",
    },
)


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
    stage: str = "all",
    upload_time: datetime,
    account_id: str = DEFAULT_ACCOUNT_ID,
    region: str = DEFAULT_REGION,
) -> str:
    """Return a CloudTrail raw key matching raw-cloudtrail-pattern and docs/plan.md 8.2."""
    del region  # AWS client region is separate; key layout pins CloudTrail/us-east-1/.
    if not SLUG_RE.fullmatch(scenario):
        raise ValueError(f"Invalid scenario slug: {scenario!r}")
    if not RUN_ID_RE.fullmatch(run_id):
        raise ValueError(f"Invalid run_id: {run_id!r}")
    if stage not in {"1", "2", "all"}:
        raise ValueError(f"Invalid stage: {stage!r}")
    utc_now = upload_time.astimezone(UTC)
    stage_suffix = f".stage{stage}" if stage in {"1", "2"} else ""
    return (
        f"cloudtrail/AWSLogs/o-replay000000/{account_id}/CloudTrail/{DEFAULT_REGION}/"
        f"{utc_now:%Y/%m/%d}/synthetic-{scenario}-{run_id}{stage_suffix}.json.gz"
    )


def _s3_put_gzip(
    *,
    raw_bucket: str,
    kms_key_arn: str,
    key: str,
    compressed: bytes,
    content_type: str,
    region: str,
    profile: str | None,
    run: Any,
) -> str:
    with tempfile.TemporaryDirectory(prefix="sec-replay-synth-") as directory:
        body_path = Path(directory) / "payload.gz"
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
            content_type,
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
    return etag


def upload_records(
    *,
    key: str,
    records: list[dict[str, Any]],
    raw_bucket: str | None = None,
    kms_key_arn: str | None = None,
    region: str = DEFAULT_REGION,
    profile: str | None = None,
    run: Any = subprocess.run,
) -> dict[str, Any]:
    """Gzip {"Records": records} and upload strictly to security-replay's Terraform raw bucket."""
    if profile and not PROFILE_RE.fullmatch(profile):
        raise ValueError(f"Invalid AWS profile: {profile!r}")
    if not REGION_RE.fullmatch(region):
        raise ValueError(f"Invalid AWS region: {region!r}")

    target_bucket, target_kms = replay_targets(env=REPLAY_ENV, run=run)
    if raw_bucket is not None and raw_bucket != target_bucket:
        raise ValueError(
            f"Refusing destination {raw_bucket!r}: does not match {REPLAY_ENV} raw_bucket"
        )
    if kms_key_arn is not None and kms_key_arn != target_kms:
        raise ValueError(f"Refusing KMS key {kms_key_arn!r}: does not match {REPLAY_ENV} KMS key")

    payload = json.dumps({"Records": records}, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )
    compressed = gzip.compress(payload, mtime=0)
    etag = _s3_put_gzip(
        raw_bucket=target_bucket,
        kms_key_arn=target_kms,
        key=key,
        compressed=compressed,
        content_type="application/json",
        region=region,
        profile=profile,
        run=run,
    )
    object_hash = hashlib.sha256((key + etag).encode()).hexdigest()
    return {
        "bucket": target_bucket,
        "key": key,
        "etag": etag,
        "object_hash": object_hash,
        "bytes_gzip": len(compressed),
    }


def build_synthetic_geo_datasets(
    *,
    ingest_date: str,
    ingested_at: str,
    run_id: str,
    geo_version: str = "city=synthetic-28;asn=synthetic-28",
) -> dict[str, list[dict[str, Any]]]:
    """Return deterministic GeoIP landing NDJSON records matching RFC 5737 scenario IPs."""
    city_blocks: list[dict[str, Any]] = []
    city_locations: list[dict[str, Any]] = []
    asn_blocks: list[dict[str, Any]] = []

    for zone in SYNTHETIC_GEO_ZONES:
        parsed = _parse_ipv4_cidr(zone["network"])
        if parsed is None:
            raise ValueError(f"Invalid synthetic geo CIDR: {zone['network']!r}")
        canon, start_int, end_int, start_b16, end_b16 = parsed
        city_blocks.append(
            {
                "geo_version": geo_version,
                "ingested_at": ingested_at,
                "refresh_run_id": run_id,
                "data_origin": "synthetic",
                "network": canon,
                "ip_start_int": start_int,
                "ip_end_int": end_int,
                "start_bucket_16": start_b16,
                "end_bucket_16": end_b16,
                "geoname_id": zone["geoname_id"],
                "registered_country_geoname_id": zone["geoname_id"],
                "represented_country_geoname_id": None,
                "latitude": zone["latitude"],
                "longitude": zone["longitude"],
                "accuracy_radius": 10,
            }
        )
        city_locations.append(
            {
                "geo_version": geo_version,
                "ingested_at": ingested_at,
                "refresh_run_id": run_id,
                "data_origin": "synthetic",
                "geoname_id": zone["geoname_id"],
                "locale_code": "en",
                "continent_code": "NA",
                "continent_name": "North America",
                "country_iso_code": zone["country_iso_code"],
                "country_name": zone["country_name"],
                "subdivision_1_iso_code": None,
                "subdivision_1_name": None,
                "city_name": zone["city_name"],
                "time_zone": "America/New_York",
            }
        )
        asn_blocks.append(
            {
                "geo_version": geo_version,
                "ingested_at": ingested_at,
                "refresh_run_id": run_id,
                "data_origin": "synthetic",
                "network": canon,
                "ip_start_int": start_int,
                "ip_end_int": end_int,
                "start_bucket_16": start_b16,
                "end_bucket_16": end_b16,
                "autonomous_system_number": zone["asn"],
                "autonomous_system_organization": zone["asn_org"],
            }
        )

    return {
        "city_blocks_ipv4": city_blocks,
        "city_locations_en": city_locations,
        "asn_blocks_ipv4": asn_blocks,
        "ingest_date": [ingest_date],  # internal metadata carried only if inspected
    }


def seed_replay_geography(
    *,
    env: str = REPLAY_ENV,
    region: str = DEFAULT_REGION,
    profile: str | None = None,
    run_id: str | None = None,
    now: datetime | None = None,
    dry_run: bool = False,
    run: Any = subprocess.run,
) -> dict[str, Any]:
    """Seed RFC 5737 geography into security-replay raw/geoip/ for impossible-travel scenarios."""
    if env != REPLAY_ENV:
        raise ValueError(f"seed_replay_geography writes only to {REPLAY_ENV}; refusing env={env!r}")
    if profile and not PROFILE_RE.fullmatch(profile):
        raise ValueError(f"Invalid AWS profile: {profile!r}")
    if not REGION_RE.fullmatch(region):
        raise ValueError(f"Invalid AWS region: {region!r}")

    raw_run_id = run_id or uuid.uuid4().hex[:12]
    if not RUN_ID_RE.fullmatch(raw_run_id):
        raise ValueError(f"Invalid run_id: {raw_run_id!r}")
    # Fixed-length injective namespace (33 chars <= 64) so max-length or prefixed run_ids
    # stay within geo_enrichment's 64-char limit and never collide with archived refresh IDs.
    geo_run_id = f"synthgeo-{hashlib.sha256(raw_run_id.encode('utf-8')).hexdigest()[:24]}"
    utc_now = (now or datetime.now(UTC)).astimezone(UTC).replace(microsecond=0)
    ingest_date = utc_now.strftime("%Y-%m-%d")
    ingested_at = utc_now.strftime("%Y-%m-%dT%H:%M:%SZ")
    datasets = build_synthetic_geo_datasets(
        ingest_date=ingest_date,
        ingested_at=ingested_at,
        run_id=geo_run_id,
    )
    prefixes = ("city_blocks_ipv4", "city_locations_en", "asn_blocks_ipv4")
    # Leading `seed.` (`.` is rejected by geoip_refresh.RUN_ID_INVALID_RE) guarantees synthetic
    # files never overwrite archived GeoIP objects sharing the same refresh_run_id and date.
    keys = {
        ds: f"geoip/{ds}/ingest_date={ingest_date}/seed.{geo_run_id}.jsonl.gz" for ds in prefixes
    }
    if dry_run:
        return {
            "env": REPLAY_ENV,
            "dry_run": True,
            "ingest_date": ingest_date,
            "refresh_run_id": geo_run_id,
            "geo_version": "city=synthetic-28;asn=synthetic-28",
            "keys": keys,
        }

    target_bucket, target_kms = replay_targets(env=env, run=run)
    for ds in prefixes:
        lines = "\n".join(
            json.dumps(row, separators=(",", ":"), ensure_ascii=False) for row in datasets[ds]
        )
        compressed = gzip.compress((lines + "\n").encode("utf-8"), mtime=0)
        _s3_put_gzip(
            raw_bucket=target_bucket,
            kms_key_arn=target_kms,
            key=keys[ds],
            compressed=compressed,
            content_type="application/x-ndjson",
            region=region,
            profile=profile,
            run=run,
        )
    return {
        "env": REPLAY_ENV,
        "bucket": target_bucket,
        "ingest_date": ingest_date,
        "refresh_run_id": geo_run_id,
        "geo_version": "city=synthetic-28;asn=synthetic-28",
        "zones": len(SYNTHETIC_GEO_ZONES),
        "keys": keys,
    }


def generate_and_upload(
    *,
    scenario: str = "all",
    env: str = REPLAY_ENV,
    stage: str = "all",
    base_time: str | datetime | None = None,
    ip_a: str | None = None,
    ip_b: str | None = None,
    ip_mid: str | None = None,
    account_id: str = DEFAULT_ACCOUNT_ID,
    region: str = DEFAULT_REGION,
    run_id: str | None = None,
    ip_slot: int | None = None,
    now: datetime | None = None,
    dry_run: bool = False,
    out_path: Path | None = None,
    seed_geo: bool = False,
    profile: str | None = None,
    run: Any = subprocess.run,
) -> dict[str, Any]:
    """Generate synthetic ConsoleLogin records and optionally upload them to security-replay."""
    if env != REPLAY_ENV:
        raise ValueError(f"synthetic_logins writes only to {REPLAY_ENV}; refusing env={env!r}")
    effective_run_id = run_id if stage in {"1", "2"} else (run_id or uuid.uuid4().hex[:12])
    upload_time = (now or datetime.now(UTC)).astimezone(UTC)
    records = generate_scenario(
        scenario,
        base_time=base_time,
        stage=stage,
        ip_a=ip_a,
        ip_b=ip_b,
        ip_mid=ip_mid,
        account_id=account_id,
        region=region,
        run_id=effective_run_id,
        ip_slot=ip_slot,
    )
    resolved_run_id = effective_run_id or ""
    key = build_object_key(
        scenario,
        resolved_run_id,
        stage=stage,
        upload_time=upload_time,
        account_id=account_id,
        region=region,
    )
    event_times = [r["eventTime"] for r in records]
    summary: dict[str, Any] = {
        "env": REPLAY_ENV,
        "scenario": scenario,
        "stage": stage,
        "run_id": resolved_run_id,
        "ip_slot": _resolve_ip_slot(resolved_run_id, ip_slot),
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
        if seed_geo:
            summary["geo_seed"] = seed_replay_geography(
                env=env,
                region=region,
                profile=profile,
                run_id=effective_run_id,
                now=upload_time,
                dry_run=True,
                run=run,
            )
        return summary

    if seed_geo:
        summary["geo_seed"] = seed_replay_geography(
            env=env,
            region=region,
            profile=profile,
            run_id=effective_run_id,
            now=upload_time,
            dry_run=False,
            run=run,
        )

    upload_meta = upload_records(
        key=key,
        records=records,
        region=region,
        profile=profile,
        run=run,
    )
    return summary | upload_meta


def _parse_env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    norm = raw.strip().lower()
    if norm in {"1", "true", "yes"}:
        return True
    if norm in {"0", "false", "no"}:
        return False
    raise ValueError(f"Invalid {name}={raw!r}; expected one of 1, 0, true, false, yes, no")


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
    parser.add_argument("--ip-mid", default=os.environ.get("IP_MID") or None)
    parser.add_argument("--run-id", default=os.environ.get("RUN_ID") or None)
    parser.add_argument(
        "--ip-slot",
        default=os.environ.get("IP_SLOT") or None,
        help="Explicit brute-force IP pool slot (0..19) for disjoint concurrent runs.",
    )
    parser.add_argument("--profile", default=os.environ.get("PROFILE") or None)
    parser.add_argument("--region", default=os.environ.get("AWS_REGION") or DEFAULT_REGION)
    parser.add_argument("--out", default=os.environ.get("OUT") or None)
    parser.add_argument(
        "--seed-geo",
        action="store_true",
        default=False,
        help="Also seed synthetic RFC 5737 geography into security-replay raw/geoip/.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        default=False,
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
        ip_slot = int(args.ip_slot) if args.ip_slot is not None else None
        seed_geo = True if args.seed_geo else _parse_env_bool("SEED_GEO")
        dry_run = True if args.dry_run else _parse_env_bool("DRY_RUN")
        result = generate_and_upload(
            scenario=args.scenario,
            env=args.env,
            stage=args.stage,
            base_time=args.base_time,
            ip_a=args.ip_a,
            ip_b=args.ip_b,
            ip_mid=args.ip_mid,
            region=args.region,
            run_id=args.run_id,
            ip_slot=ip_slot,
            dry_run=dry_run,
            out_path=Path(args.out) if args.out else None,
            seed_geo=seed_geo,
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
