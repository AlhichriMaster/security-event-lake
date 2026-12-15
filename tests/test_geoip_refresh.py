"""Offline unit & Moto tests for ingestion/geoip_refresh (#27)."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import logging
import subprocess
import urllib.error
import zipfile
from datetime import UTC, datetime
from email.message import Message
from pathlib import Path
from types import SimpleNamespace

import boto3
import pytest
from moto import mock_aws

from ingestion.geoip_refresh.handler import (
    download_edition_zip,
    extract_edition_version,
    lambda_handler,
    process_refresh,
)
from tools import geoip_refresh as geoip_tool

ACCOUNT_ID = "123456789012"
RAW_BUCKET = "sec-test-raw"
SECRET_NAME = "sec-test-maxmind-geolite2"  # noqa: S105 -- test fixture name, not a credential


def _make_zip_bytes(files: dict[str, str], *, folder: str = "") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in files.items():
            arcname = f"{folder}/{name}" if folder else name
            zf.writestr(arcname, content.encode("utf-8"))
    return buf.getvalue()


def _setup_aws():
    kms = boto3.client("kms", region_name="us-east-1")
    kms_key_arn = kms.create_key(Description="test")["KeyMetadata"]["Arn"]
    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket=RAW_BUCKET)
    sns = boto3.client("sns", region_name="us-east-1")
    topic_arn = sns.create_topic(Name="sec-test-ops")["TopicArn"]
    sqs = boto3.client("sqs", region_name="us-east-1")
    queue_url = sqs.create_queue(QueueName="ops-events")["QueueUrl"]
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])[
        "Attributes"
    ]["QueueArn"]
    sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn)
    sm = boto3.client("secretsmanager", region_name="us-east-1")
    secret_arn = sm.create_secret(
        Name=SECRET_NAME,
        KmsKeyId=kms_key_arn,
        SecretString=json.dumps({"account_id": "999999", "license_key": "super_secret_key_123"}),
    )["ARN"]
    return {
        "kms_key_arn": kms_key_arn,
        "s3": s3,
        "sns": sns,
        "sqs": sqs,
        "queue_url": queue_url,
        "topic_arn": topic_arn,
        "sm": sm,
        "secret_arn": secret_arn,
    }


@mock_aws
def test_process_refresh_archives_zips_and_lands_ndjson_with_kms(caplog):
    aws = _setup_aws()
    city_zip_bytes = _make_zip_bytes(
        {
            "GeoLite2-City-Blocks-IPv4.csv": (
                "network,geoname_id,registered_country_geoname_id,represented_country_geoname_id,"
                "is_anonymous_proxy,is_satellite_provider,postal_code,latitude,longitude,accuracy_radius,is_anycast\n"
                "198.16.0.0/14,5128581,6252001,,0,0,10001,40.7128,-74.006,20,0\n"
                "203.0.113.0/24,,2635167,,0,0,,51.5074,-0.1278,50,\n"
                "not-a-cidr,123,,,,,\n"
                "2001:db8::/32,5128581,,,,,\n"
            ),
            "GeoLite2-City-Locations-en.csv": (
                "geoname_id,locale_code,continent_code,continent_name,"
                "country_iso_code,country_name,"
                "subdivision_1_iso_code,subdivision_1_name,city_name,time_zone\n"
                "5128581,en,NA,North America,US,United States,"
                "NY,New York,New York,America/New_York\n"
                "2635167,en,EU,Europe,GB,United Kingdom,,,,\n"
            ),
        },
        folder="GeoLite2-City-CSV_20261215",
    )
    asn_zip_bytes = _make_zip_bytes(
        {
            "GeoLite2-ASN-Blocks-IPv4.csv": (
                "network,autonomous_system_number,autonomous_system_organization\n"
                "198.18.0.0/15,64512,Example Transit LLC\n"
                "203.0.113.0/24,64513,Example Cloud UK\n"
                "2001:db8::/32,64512,IPv6 Ignored\n"
            )
        },
        folder="GeoLite2-ASN-CSV_20261214",
    )

    def fake_downloader(edition: str, account_id: str, license_key: str, workdir: Path):
        assert account_id == "999999"
        assert license_key == "super_secret_key_123"
        payload = city_zip_bytes if edition == "GeoLite2-City-CSV" else asn_zip_bytes
        path = workdir / f"{edition}.zip"
        path.write_bytes(payload)
        return path, hashlib.sha256(payload).hexdigest()

    caplog.set_level(logging.INFO)
    result = process_refresh(
        raw_bucket=RAW_BUCKET,
        kms_key_arn=aws["kms_key_arn"],
        secret_arn=aws["secret_arn"],
        data_origin="live",
        ops_topic_arn=aws["topic_arn"],
        run_id="req/01:abc",
        now=datetime(2026, 12, 16, 4, 0, 0, tzinfo=UTC),
        secrets_client=aws["sm"],
        s3_client=aws["s3"],
        sns_client=aws["sns"],
        downloader=fake_downloader,
    )

    assert "super_secret_key_123" not in caplog.text
    assert result["geo_version"] == "city=20261215;asn=20261214"
    assert result["ingest_date"] == "2026-12-16"
    assert result["counts"] == {
        "city_blocks_ipv4": 2,
        "city_locations_en": 2,
        "asn_blocks_ipv4": 2,
        "city_blocks_skipped": 2,
        "city_locations_skipped": 0,
        "asn_blocks_skipped": 1,
    }

    # Verify archive objects exist verbatim and use KMS encryption.
    city_archive_obj = aws["s3"].get_object(Bucket=RAW_BUCKET, Key=result["keys"]["city_archive"])
    assert city_archive_obj["ServerSideEncryption"] == "aws:kms"
    assert city_archive_obj["Body"].read() == city_zip_bytes

    # Verify landed city blocks NDJSON contents (potentially sharded across parts) and bounds.
    block_rows = []
    for part_key in result["keys"]["city_blocks_ipv4_parts"]:
        blocks_obj = aws["s3"].get_object(Bucket=RAW_BUCKET, Key=part_key)
        assert blocks_obj["ServerSideEncryption"] == "aws:kms"
        block_rows.extend(
            json.loads(line)
            for line in gzip.decompress(blocks_obj["Body"].read()).decode("utf-8").splitlines()
        )
    assert len(block_rows) == 2
    assert block_rows[0]["network"] == "198.16.0.0/14"
    assert block_rows[0]["start_bucket_16"] == 198 * 256 + 16
    assert block_rows[0]["end_bucket_16"] == 198 * 256 + 19
    assert block_rows[0]["ip_start_int"] == 198 * 16777216 + 16 * 65536
    assert block_rows[0]["ip_end_int"] == 198 * 16777216 + 19 * 65536 + 255 * 256 + 255
    assert block_rows[0]["geo_version"] == "city=20261215;asn=20261214"
    assert block_rows[1]["geoname_id"] is None
    assert block_rows[1]["registered_country_geoname_id"] == 2635167


@mock_aws
def test_missing_secret_publishes_sanitized_ops_alert_and_never_logs_secret(caplog):
    aws = _setup_aws()
    aws["sm"].update_secret(
        SecretId=aws["secret_arn"], SecretString='{"account_id":"999","license_key":""}'
    )

    caplog.set_level(logging.INFO)
    with pytest.raises(ValueError, match="license_key"):
        process_refresh(
            raw_bucket=RAW_BUCKET,
            kms_key_arn=aws["kms_key_arn"],
            secret_arn=aws["secret_arn"],
            data_origin="live",
            ops_topic_arn=aws["topic_arn"],
            run_id="fail-01",
            secrets_client=aws["sm"],
            s3_client=aws["s3"],
            sns_client=aws["sns"],
        )

    msgs = (
        aws["sqs"]
        .receive_message(QueueUrl=aws["queue_url"], MaxNumberOfMessages=5)
        .get("Messages", [])
    )
    assert len(msgs) == 1
    envelope = json.loads(msgs[0]["Body"])
    payload = json.loads(envelope["Message"])
    assert payload == {"error_code": "ValueError", "run_id": "fail-01", "stage": "fetch_secret"}
    assert "super_secret" not in caplog.text


def test_download_edition_zip_validates_redirects_and_strips_auth(tmp_path):
    zip_bytes = _make_zip_bytes(
        {
            "GeoLite2-ASN-Blocks-IPv4.csv": (
                "network,autonomous_system_number,autonomous_system_organization\n"
            )
        }
    )
    seen_requests = []

    class _FakeResp:
        def __init__(self, body: bytes):
            self._buf = io.BytesIO(body)

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def read(self, n: int = -1) -> bytes:
            return self._buf.read(n)

    class _FakeOpener:
        def open(self, req, timeout=60):
            del timeout
            seen_requests.append((req.full_url, dict(req.header_items())))
            if req.full_url.startswith("https://download.maxmind.com/"):
                hdrs = Message()
                hdrs["Location"] = "https://mm-prod.r2.cloudflarestorage.com/archive.zip?sig=1"
                raise urllib.error.HTTPError(req.full_url, 302, "Found", hdrs, io.BytesIO(b""))
            return _FakeResp(zip_bytes)

    path, digest = download_edition_zip(
        "GeoLite2-ASN-CSV", "123", "my_license", tmp_path, opener=_FakeOpener()
    )
    assert path.exists()
    assert len(seen_requests) == 2
    assert seen_requests[0][1]["Authorization"].startswith("Basic ")
    assert "Authorization" not in seen_requests[1][1]
    assert extract_edition_version(path, digest) == digest[:12]


@pytest.mark.parametrize(
    "bad_location",
    [
        "http://download.maxmind.com/insecure.zip",
        "https://169.254.169.254/latest/meta-data/",
        "https://evil.example.com/payload.zip",
        "https://untrusted-bucket.s3.amazonaws.com/payload.zip",
    ],
)
def test_download_edition_zip_blocks_unsafe_redirect_targets(tmp_path, bad_location):
    class _BadRedirectOpener:
        def open(self, req, timeout=60):
            del timeout
            hdrs = Message()
            hdrs["Location"] = bad_location
            raise urllib.error.HTTPError(req.full_url, 302, "Found", hdrs, io.BytesIO(b""))

    with pytest.raises(ValueError, match="Disallowed download URL"):
        download_edition_zip(
            "GeoLite2-City-CSV", "123", "key", tmp_path, opener=_BadRedirectOpener()
        )


def test_lambda_handler_reads_environment_and_rejects_bad_origin(monkeypatch):
    monkeypatch.setenv("RAW_BUCKET", RAW_BUCKET)
    monkeypatch.setenv("KMS_KEY_ARN", "arn:aws:kms:us-east-1:111111111111:key/k")
    monkeypatch.setenv("SECRET_ARN", "arn:aws:secretsmanager:us-east-1:111111111111:secret:s")
    monkeypatch.setenv("DATA_ORIGIN", "bogus")
    with pytest.raises(ValueError, match="DATA_ORIGIN"):
        lambda_handler({}, SimpleNamespace(aws_request_id="req-1"))


def test_tools_geoip_refresh_cli_validation(tmp_path):
    with pytest.raises(ValueError, match="ENV=security-live"):
        geoip_tool.invoke("security-replay")
    with pytest.raises(ValueError, match="profile"):
        geoip_tool.invoke("security-live", profile="bad profile")

    out = tmp_path / "tf.out"
    del out

    def fake_run(cmd, **kwargs):
        if cmd[0] == "terraform":
            return SimpleNamespace(stdout="sec-live-geoip-refresh\n")
        assert kwargs["env"]["AWS_MAX_ATTEMPTS"] == "1"
        assert cmd[cmd.index("--cli-read-timeout") + 1] == "630"
        target = Path(cmd[-1])
        target.write_text('{"geo_version":"city=20261215;asn=20261215"}')
        return SimpleNamespace(stdout='{"StatusCode":200}')

    assert geoip_tool.invoke("security-live", profile="sec-security-admin", run=fake_run) == 0
    assert isinstance(subprocess.CompletedProcess, type)
