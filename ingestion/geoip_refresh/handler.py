"""Weekly MaxMind GeoLite2 CSV ingestion Lambda (#27, docs/plan.md 6.1 and 6.5)."""

from __future__ import annotations

import base64
import csv
import gzip
import hashlib
import io
import ipaddress
import json
import logging
import math
import os
import re
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

LOG = logging.getLogger(__name__)
LOG.setLevel(logging.INFO)

VALID_ORIGINS = frozenset({"live", "capture", "synthetic", "import"})
RUN_ID_INVALID_RE = re.compile(r"[^A-Za-z0-9_-]")
VERSION_DIR_RE = re.compile(r"^GeoLite2-(?:City|ASN)-CSV_(\d{8})/")
CITY_BLOCK_SHARDS = 8
MAX_ZIP_BYTES = 512 * 1024 * 1024
MAX_CSV_BYTES = 2 * 1024 * 1024 * 1024
MAX_REDIRECTS = 5
DOWNLOAD_CHUNK_BYTES = 64 * 1024
DEFAULT_HTTP_TIMEOUT = 60

ALLOWED_DOWNLOAD_HOST_SUFFIXES = (
    "download.maxmind.com",
    ".maxmind.com",
    ".r2.cloudflarestorage.com",
    ".amazonaws.com",
)
EDITION_URLS = {
    "GeoLite2-City-CSV": "https://download.maxmind.com/geoip/databases/GeoLite2-City-CSV/download?suffix=zip",
    "GeoLite2-ASN-CSV": "https://download.maxmind.com/geoip/databases/GeoLite2-ASN-CSV/download?suffix=zip",
}

DEFAULT_BOTO_CONFIG = Config(
    retries={"max_attempts": 3, "mode": "adaptive"},
    connect_timeout=5,
    read_timeout=60,
)

HERE = Path(__file__).resolve().parent
CITY_BLOCKS_COLUMNS = tuple(
    col["name"] for col in json.loads((HERE / "city_blocks_schema.json").read_text())
)
CITY_LOCATIONS_COLUMNS = tuple(
    col["name"] for col in json.loads((HERE / "city_locations_schema.json").read_text())
)
ASN_BLOCKS_COLUMNS = tuple(
    col["name"] for col in json.loads((HERE / "asn_blocks_schema.json").read_text())
)

Downloader = Callable[[str, str, str, Path], tuple[Path, str]]


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Disable urllib auto-redirects so every redirect hop is explicitly validated."""

    def redirect_request(  # type: ignore[override]
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        return None


def _sanitize_run_id(raw_run_id: Any) -> str:
    if raw_run_id is not None:
        cleaned = RUN_ID_INVALID_RE.sub("-", str(raw_run_id)).strip("-")[:64]
        if cleaned:
            return cleaned
    return uuid.uuid4().hex


def _format_timestamp(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_int(raw: Any) -> int | None:
    if raw is None:
        return None
    text = str(raw).strip()
    if not text:
        return None
    try:
        return int(text)
    except ValueError:
        return None


def _parse_float(raw: Any) -> float | None:
    if raw is None:
        return None
    text = str(raw).strip()
    if not text:
        return None
    try:
        val = float(text)
    except ValueError:
        return None
    return val if math.isfinite(val) else None


def _clean_str(raw: Any) -> str | None:
    if raw is None:
        return None
    text = str(raw).strip()
    return text if text else None


def _parse_ipv4_cidr(raw_network: Any) -> tuple[str, int, int, int, int] | None:
    """Parse an IPv4 CIDR string into (canonical, start_int, end_int, start_b16, end_b16)."""
    text = _clean_str(raw_network)
    if text is None or "/" not in text:
        return None
    ip_part, _, prefix_part = text.partition("/")
    octets = ip_part.split(".")
    if len(octets) != 4:
        return None
    try:
        o0, o1, o2, o3 = int(octets[0]), int(octets[1]), int(octets[2]), int(octets[3])
        prefix = int(prefix_part)
    except ValueError:
        return None
    if not (
        0 <= o0 <= 255
        and 0 <= o1 <= 255
        and 0 <= o2 <= 255
        and 0 <= o3 <= 255
        and 0 <= prefix <= 32
    ):
        return None
    ip_int = (o0 << 24) | (o1 << 16) | (o2 << 8) | o3
    mask = ((1 << 32) - (1 << (32 - prefix))) & 0xFFFFFFFF
    start_int = ip_int & mask
    end_int = start_int | (~mask & 0xFFFFFFFF)
    canon = (
        f"{(start_int >> 24) & 255}.{(start_int >> 16) & 255}."
        f"{(start_int >> 8) & 255}.{start_int & 255}/{prefix}"
    )
    return canon, start_int, end_int, start_int >> 16, end_int >> 16


def _is_allowed_download_host(hostname: str | None) -> bool:
    if not hostname:
        return False
    host = hostname.rstrip(".").lower()
    if not host or host in {"localhost", "metadata.google.internal"}:
        return False
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        return False
    return any(
        host == suffix.lstrip(".") or (suffix.startswith(".") and host.endswith(suffix))
        for suffix in ALLOWED_DOWNLOAD_HOST_SUFFIXES
    )


def parse_maxmind_secret(secret_response: dict[str, Any]) -> tuple[str, str]:
    """Parse and validate MaxMind {account_id, license_key} from Secrets Manager response."""
    raw_text = secret_response.get("SecretString")
    if raw_text is None and secret_response.get("SecretBinary") is not None:
        raw_binary = secret_response["SecretBinary"]
        raw_text = (
            raw_binary.decode("utf-8") if isinstance(raw_binary, (bytes, bytearray)) else raw_binary
        )
    if not isinstance(raw_text, str) or not raw_text.strip():
        raise ValueError("MaxMind secret value is empty")
    try:
        payload = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ValueError("MaxMind secret value must be JSON") from exc
    if not isinstance(payload, dict):
        raise ValueError("MaxMind secret value must be a JSON object")

    account_id = payload.get("account_id")
    license_key = payload.get("license_key")
    if not isinstance(account_id, str) or not account_id.strip():
        raise ValueError("MaxMind secret requires non-empty string account_id")
    if not isinstance(license_key, str) or not license_key.strip():
        raise ValueError("MaxMind secret requires non-empty string license_key")
    return account_id.strip(), license_key.strip()


def fetch_maxmind_secret(secrets_client: Any, secret_arn: str) -> tuple[str, str]:
    response = secrets_client.get_secret_value(SecretId=secret_arn)
    return parse_maxmind_secret(response)


def download_edition_zip(
    edition: str,
    account_id: str,
    license_key: str,
    workdir: Path,
    *,
    opener: Any = None,
    timeout: int = DEFAULT_HTTP_TIMEOUT,
) -> tuple[Path, str]:
    """Download a GeoLite2 CSV zip over HTTPS with safe redirect validation."""
    if edition not in EDITION_URLS:
        raise ValueError(f"Unsupported GeoLite2 edition: {edition!r}")

    http_opener = opener or urllib.request.build_opener(_NoRedirectHandler())
    current_url = EDITION_URLS[edition]
    token = base64.b64encode(f"{account_id}:{license_key}".encode()).decode("ascii")

    response_ctx = None
    for hop in range(MAX_REDIRECTS + 1):
        parsed = urllib.parse.urlparse(current_url)
        if parsed.scheme != "https" or not _is_allowed_download_host(parsed.hostname):
            raise ValueError(f"Disallowed download URL host or scheme for {edition}")

        headers = {"User-Agent": "security-event-lake-geoip-refresh/1.0"}
        if hop == 0 and parsed.hostname == "download.maxmind.com":
            headers["Authorization"] = f"Basic {token}"

        request = urllib.request.Request(current_url, headers=headers, method="GET")  # noqa: S310 -- scheme and host validated above
        try:
            response_ctx = http_opener.open(request, timeout=timeout)
            break
        except urllib.error.HTTPError as exc:
            if exc.code in {301, 302, 303, 307, 308}:
                location = exc.headers.get("Location") if exc.headers else None
                exc.close()
                if not location:
                    raise ValueError(f"Redirect without Location header for {edition}") from None
                current_url = urllib.parse.urljoin(current_url, location)
                continue
            status = exc.code
            exc.close()
            raise RuntimeError(f"GeoIP download failed for {edition} status={status}") from None

    if response_ctx is None:
        raise RuntimeError(f"Too many redirects downloading {edition}")

    fd, raw_path = tempfile.mkstemp(dir=workdir, prefix=f"{edition}-", suffix=".zip")
    zip_path = Path(raw_path)
    digest = hashlib.sha256()
    total_bytes = 0
    try:
        with os.fdopen(fd, "wb") as handle, response_ctx as resp:
            while True:
                chunk = resp.read(DOWNLOAD_CHUNK_BYTES)
                if not chunk:
                    break
                total_bytes += len(chunk)
                if total_bytes > MAX_ZIP_BYTES:
                    raise ValueError(f"{edition} archive exceeded MAX_ZIP_BYTES={MAX_ZIP_BYTES}")
                digest.update(chunk)
                handle.write(chunk)
    except Exception:
        zip_path.unlink(missing_ok=True)
        raise

    if total_bytes == 0 or not zipfile.is_zipfile(zip_path):
        zip_path.unlink(missing_ok=True)
        raise ValueError(f"Downloaded {edition} file is not a valid zip archive")
    return zip_path, digest.hexdigest()


def extract_edition_version(zip_path: Path, zip_sha256: str) -> str:
    """Extract YYYYMMDD release version from MaxMind zip directory name, else hash prefix."""
    with zipfile.ZipFile(zip_path, "r") as zf:
        for name in sorted(zf.namelist()):
            match = VERSION_DIR_RE.match(name)
            if match:
                return match.group(1)
    return zip_sha256[:12]


def _find_zip_member(zf: zipfile.ZipFile, filename: str) -> zipfile.ZipInfo:
    matches = [
        info for info in zf.infolist() if not info.is_dir() and Path(info.filename).name == filename
    ]
    if len(matches) != 1:
        raise ValueError(f"Expected 1 zip entry named {filename}, found {len(matches)}")
    info = matches[0]
    if info.file_size > MAX_CSV_BYTES:
        raise ValueError(f"Zip entry {filename} exceeds MAX_CSV_BYTES")
    return info


def _stream_csv_to_ndjson_gz(
    zip_path: Path,
    csv_filename: str,
    out_paths: list[Path],
    transform_row: Callable[[dict[str, str]], dict[str, Any] | None],
) -> tuple[list[int], int]:
    """Stream-parse a CSV inside a zip directly into sharded gzipped compact UTF-8 NDJSON."""
    shard_count = len(out_paths)
    counts = [0] * shard_count
    skipped = 0
    dumps = json.dumps
    with zipfile.ZipFile(zip_path, "r") as zf:
        member = _find_zip_member(zf, csv_filename)
        with (
            zf.open(member, "r") as raw_member,
            io.TextIOWrapper(raw_member, encoding="utf-8-sig", newline="") as text_stream,
        ):
            raw_files = [path.open("wb") for path in out_paths]
            gz_files = [
                gzip.GzipFile(fileobj=fh, mode="wb", compresslevel=1, mtime=0) for fh in raw_files
            ]
            try:
                reader = csv.DictReader(text_stream)
                for row in reader:
                    converted = transform_row(row)
                    if converted is None:
                        skipped += 1
                        continue
                    idx = counts_total_mod = sum(counts) % shard_count if shard_count > 1 else 0
                    del counts_total_mod
                    line = dumps(converted, separators=(",", ":"), ensure_ascii=False) + "\n"
                    gz_files[idx].write(line.encode("utf-8"))
                    counts[idx] += 1
            finally:
                for gz_out in gz_files:
                    gz_out.close()
                for raw_out in raw_files:
                    raw_out.close()
    return counts, skipped


def _upload_file_kms(
    s3_client: Any,
    local_path: Path,
    bucket: str,
    key: str,
    kms_key_arn: str,
    *,
    content_type: str,
    content_encoding: str | None = None,
) -> None:
    extra_args: dict[str, Any] = {
        "ContentType": content_type,
        "ServerSideEncryption": "aws:kms",
        "SSEKMSKeyId": kms_key_arn,
    }
    if content_encoding is not None:
        extra_args["ContentEncoding"] = content_encoding
    with local_path.open("rb") as handle:
        s3_client.upload_fileobj(handle, bucket, key, ExtraArgs=extra_args)


def _publish_ops_alert(
    sns_client: Any,
    topic_arn: str | None,
    *,
    stage: str,
    run_id: str,
    error_code: str,
) -> None:
    if not topic_arn or sns_client is None:
        return
    try:
        sns_client.publish(
            TopicArn=topic_arn,
            Subject="security-event-lake geoip_refresh failed"[:100],
            Message=json.dumps(
                {"stage": stage, "run_id": run_id, "error_code": error_code},
                sort_keys=True,
            ),
        )
    except (BotoCoreError, ClientError):
        LOG.error("Failed to publish geoip_refresh ops alert run_id=%s", run_id)


def process_refresh(
    *,
    raw_bucket: str,
    kms_key_arn: str,
    secret_arn: str,
    data_origin: str,
    ops_topic_arn: str | None = None,
    run_id: str | None = None,
    now: datetime | None = None,
    secrets_client: Any = None,
    s3_client: Any = None,
    sns_client: Any = None,
    downloader: Downloader | None = None,
) -> dict[str, Any]:
    """Download MaxMind GeoLite2 City & ASN CSV zips, archive raw zips, and land NDJSON."""
    if not raw_bucket:
        raise ValueError("RAW_BUCKET is required")
    if not kms_key_arn:
        raise ValueError("KMS_KEY_ARN is required")
    if not secret_arn:
        raise ValueError("SECRET_ARN is required")
    if data_origin not in VALID_ORIGINS:
        raise ValueError(f"Unsupported DATA_ORIGIN: {data_origin!r}")

    effective_run_id = _sanitize_run_id(run_id)
    effective_now = now or datetime.now(UTC)
    if effective_now.tzinfo is None:
        effective_now = effective_now.replace(tzinfo=UTC)
    ingested_at = _format_timestamp(effective_now)
    ingest_date = effective_now.astimezone(UTC).strftime("%Y-%m-%d")

    secrets = secrets_client or boto3.client("secretsmanager", config=DEFAULT_BOTO_CONFIG)
    s3 = s3_client or boto3.client("s3", config=DEFAULT_BOTO_CONFIG)
    sns = sns_client if sns_client is not None else boto3.client("sns", config=DEFAULT_BOTO_CONFIG)
    fetch_zip = downloader or download_edition_zip

    stage = "fetch_secret"
    with tempfile.TemporaryDirectory(prefix="sec-lake-geoip-") as tmp_dir_str:
        workdir = Path(tmp_dir_str)
        try:
            account_id, license_key = fetch_maxmind_secret(secrets, secret_arn)

            stage = "download_city"
            city_zip, city_sha = fetch_zip("GeoLite2-City-CSV", account_id, license_key, workdir)
            city_ver = extract_edition_version(city_zip, city_sha)

            stage = "download_asn"
            asn_zip, asn_sha = fetch_zip("GeoLite2-ASN-CSV", account_id, license_key, workdir)
            asn_ver = extract_edition_version(asn_zip, asn_sha)

            geo_version = f"city={city_ver};asn={asn_ver}"

            stage = "archive_zips"
            city_archive_key = (
                f"geoip/archives/GeoLite2-City-CSV/ingest_date={ingest_date}/"
                f"GeoLite2-City-CSV_{city_ver}_{effective_run_id}.zip"
            )
            asn_archive_key = (
                f"geoip/archives/GeoLite2-ASN-CSV/ingest_date={ingest_date}/"
                f"GeoLite2-ASN-CSV_{asn_ver}_{effective_run_id}.zip"
            )
            _upload_file_kms(
                s3,
                city_zip,
                raw_bucket,
                city_archive_key,
                kms_key_arn,
                content_type="application/zip",
            )
            _upload_file_kms(
                s3,
                asn_zip,
                raw_bucket,
                asn_archive_key,
                kms_key_arn,
                content_type="application/zip",
            )

            def build_city_block(row: dict[str, str]) -> dict[str, Any] | None:
                parsed_net = _parse_ipv4_cidr(row.get("network"))
                if parsed_net is None:
                    return None
                network, ip_start_int, ip_end_int, start_b16, end_b16 = parsed_net
                return {
                    "geo_version": geo_version,
                    "ingested_at": ingested_at,
                    "refresh_run_id": effective_run_id,
                    "data_origin": data_origin,
                    "network": network,
                    "ip_start_int": ip_start_int,
                    "ip_end_int": ip_end_int,
                    "start_bucket_16": start_b16,
                    "end_bucket_16": end_b16,
                    "geoname_id": _parse_int(row.get("geoname_id")),
                    "registered_country_geoname_id": _parse_int(
                        row.get("registered_country_geoname_id")
                    ),
                    "represented_country_geoname_id": _parse_int(
                        row.get("represented_country_geoname_id")
                    ),
                    "latitude": _parse_float(row.get("latitude")),
                    "longitude": _parse_float(row.get("longitude")),
                    "accuracy_radius": _parse_int(row.get("accuracy_radius")),
                }

            def build_city_location(row: dict[str, str]) -> dict[str, Any] | None:
                geoname_id = _parse_int(row.get("geoname_id"))
                if geoname_id is None:
                    return None
                return {
                    "geo_version": geo_version,
                    "ingested_at": ingested_at,
                    "refresh_run_id": effective_run_id,
                    "data_origin": data_origin,
                    "geoname_id": geoname_id,
                    "locale_code": _clean_str(row.get("locale_code")),
                    "continent_code": _clean_str(row.get("continent_code")),
                    "continent_name": _clean_str(row.get("continent_name")),
                    "country_iso_code": _clean_str(row.get("country_iso_code")),
                    "country_name": _clean_str(row.get("country_name")),
                    "subdivision_1_iso_code": _clean_str(row.get("subdivision_1_iso_code")),
                    "subdivision_1_name": _clean_str(row.get("subdivision_1_name")),
                    "city_name": _clean_str(row.get("city_name")),
                    "time_zone": _clean_str(row.get("time_zone")),
                }

            def build_asn_block(row: dict[str, str]) -> dict[str, Any] | None:
                parsed_net = _parse_ipv4_cidr(row.get("network"))
                if parsed_net is None:
                    return None
                network, ip_start_int, ip_end_int, start_b16, end_b16 = parsed_net
                return {
                    "geo_version": geo_version,
                    "ingested_at": ingested_at,
                    "refresh_run_id": effective_run_id,
                    "data_origin": data_origin,
                    "network": network,
                    "ip_start_int": ip_start_int,
                    "ip_end_int": ip_end_int,
                    "start_bucket_16": start_b16,
                    "end_bucket_16": end_b16,
                    "autonomous_system_number": _parse_int(row.get("autonomous_system_number")),
                    "autonomous_system_organization": _clean_str(
                        row.get("autonomous_system_organization")
                    ),
                }

            stage = "transform_city_blocks"
            city_shard_paths = [
                workdir / f"city_blocks_ipv4_part{idx:02d}.jsonl.gz"
                for idx in range(CITY_BLOCK_SHARDS)
            ]
            city_shard_counts, city_blocks_skipped = _stream_csv_to_ndjson_gz(
                city_zip, "GeoLite2-City-Blocks-IPv4.csv", city_shard_paths, build_city_block
            )
            city_blocks_written = sum(city_shard_counts)
            if city_blocks_written == 0:
                raise ValueError("GeoLite2-City-Blocks-IPv4.csv produced zero valid IPv4 rows")
            city_blocks_keys: list[str] = []
            for idx, (shard_path, shard_rows) in enumerate(
                zip(city_shard_paths, city_shard_counts, strict=True)
            ):
                if shard_rows > 0:
                    shard_key = (
                        f"geoip/city_blocks_ipv4/ingest_date={ingest_date}/"
                        f"{effective_run_id}-part{idx:02d}.jsonl.gz"
                    )
                    _upload_file_kms(
                        s3,
                        shard_path,
                        raw_bucket,
                        shard_key,
                        kms_key_arn,
                        content_type="application/x-ndjson",
                        content_encoding="gzip",
                    )
                    city_blocks_keys.append(shard_key)
                shard_path.unlink(missing_ok=True)
            city_blocks_key = city_blocks_keys[0]

            stage = "transform_city_locations"
            city_locations_gz = workdir / "city_locations_en.jsonl.gz"
            loc_counts, city_locations_skipped = _stream_csv_to_ndjson_gz(
                city_zip,
                "GeoLite2-City-Locations-en.csv",
                [city_locations_gz],
                build_city_location,
            )
            city_locations_written = loc_counts[0]
            if city_locations_written == 0:
                raise ValueError("GeoLite2-City-Locations-en.csv produced zero valid rows")
            city_locations_key = (
                f"geoip/city_locations_en/ingest_date={ingest_date}/{effective_run_id}.jsonl.gz"
            )
            _upload_file_kms(
                s3,
                city_locations_gz,
                raw_bucket,
                city_locations_key,
                kms_key_arn,
                content_type="application/x-ndjson",
                content_encoding="gzip",
            )
            city_locations_gz.unlink(missing_ok=True)
            city_zip.unlink(missing_ok=True)

            stage = "transform_asn_blocks"
            asn_blocks_gz = workdir / "asn_blocks_ipv4.jsonl.gz"
            asn_counts, asn_blocks_skipped = _stream_csv_to_ndjson_gz(
                asn_zip, "GeoLite2-ASN-Blocks-IPv4.csv", [asn_blocks_gz], build_asn_block
            )
            asn_blocks_written = asn_counts[0]
            if asn_blocks_written == 0:
                raise ValueError("GeoLite2-ASN-Blocks-IPv4.csv produced zero valid IPv4 rows")
            asn_blocks_key = (
                f"geoip/asn_blocks_ipv4/ingest_date={ingest_date}/{effective_run_id}.jsonl.gz"
            )
            _upload_file_kms(
                s3,
                asn_blocks_gz,
                raw_bucket,
                asn_blocks_key,
                kms_key_arn,
                content_type="application/x-ndjson",
                content_encoding="gzip",
            )
            asn_blocks_gz.unlink(missing_ok=True)
            asn_zip.unlink(missing_ok=True)
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "ClientError")
            LOG.error(
                "geoip_refresh failed stage=%s run_id=%s code=%s",
                stage,
                effective_run_id,
                code,
            )
            _publish_ops_alert(
                sns, ops_topic_arn, stage=stage, run_id=effective_run_id, error_code=code
            )
            raise
        except Exception as exc:
            code = type(exc).__name__
            LOG.error(
                "geoip_refresh failed stage=%s run_id=%s error=%s",
                stage,
                effective_run_id,
                code,
            )
            _publish_ops_alert(
                sns, ops_topic_arn, stage=stage, run_id=effective_run_id, error_code=code
            )
            raise

    LOG.info(
        "geoip_refresh succeeded run_id=%s geo_version=%s "
        "city_blocks=%s city_locations=%s asn_blocks=%s",
        effective_run_id,
        geo_version,
        city_blocks_written,
        city_locations_written,
        asn_blocks_written,
    )
    return {
        "run_id": effective_run_id,
        "geo_version": geo_version,
        "ingested_at": ingested_at,
        "ingest_date": ingest_date,
        "bucket": raw_bucket,
        "keys": {
            "city_archive": city_archive_key,
            "asn_archive": asn_archive_key,
            "city_blocks_ipv4": city_blocks_key,
            "city_blocks_ipv4_parts": city_blocks_keys,
            "city_locations_en": city_locations_key,
            "asn_blocks_ipv4": asn_blocks_key,
        },
        "counts": {
            "city_blocks_ipv4": city_blocks_written,
            "city_locations_en": city_locations_written,
            "asn_blocks_ipv4": asn_blocks_written,
            "city_blocks_skipped": city_blocks_skipped,
            "city_locations_skipped": city_locations_skipped,
            "asn_blocks_skipped": asn_blocks_skipped,
        },
    }


def lambda_handler(event: dict[str, Any] | None, context: Any) -> dict[str, Any]:
    """AWS Lambda entry point for scheduled or manual GeoLite2 refreshes."""
    del event
    raw_run_id = getattr(context, "aws_request_id", None) if context is not None else None
    return process_refresh(
        raw_bucket=os.environ.get("RAW_BUCKET", ""),
        kms_key_arn=os.environ.get("KMS_KEY_ARN", ""),
        secret_arn=os.environ.get("SECRET_ARN", ""),
        data_origin=os.environ.get("DATA_ORIGIN", "live"),
        ops_topic_arn=os.environ.get("OPS_TOPIC_ARN") or None,
        run_id=raw_run_id,
    )
