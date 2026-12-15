"""Offline tests for replay-only synthetic ConsoleLogin generator (#28)."""

from __future__ import annotations

import gzip
import io
import json
from datetime import UTC, datetime
from pathlib import Path

import boto3
import pyarrow.parquet as pq
import pytest
from moto import mock_aws

from ingestion.normaliser.handler import cloudtrail_row, process_batch
from tools.synthetic_logins import SCENARIOS, generator, scenarios

NOW = datetime(2026, 12, 15, 18, 0, 0, tzinfo=UTC)


@pytest.mark.parametrize("name", sorted(SCENARIOS))
def test_every_scenario_normalises_cleanly_to_authentication_with_zero_rejects(name):
    records = scenarios.generate_scenario(name, base_time=NOW, run_id="test-run-1")
    assert records
    seen_uids = set()
    for rec in records:
        parsed, reason = cloudtrail_row(rec)
        assert reason is None
        assert parsed is not None
        table_name, row = parsed
        assert table_name == "authentication"
        assert row["event_name"] == "ConsoleLogin"
        assert row["event_source"] == "signin.amazonaws.com"
        assert row["class_uid"] == 3002
        assert row["account_id"] == "111111111111"
        assert row["event_uid"] not in seen_uids
        seen_uids.add(row["event_uid"])


@mock_aws
def test_full_normaliser_lambda_pipeline_writes_parquet_and_zero_reject_receipt(monkeypatch):
    monkeypatch.setenv("DATA_ORIGIN", "synthetic")
    monkeypatch.setenv("NORMALISER_VERSION", "test-v1")
    kms = boto3.client("kms", region_name="us-east-1")
    kms_key_arn = kms.create_key(Description="replay-test")["KeyMetadata"]["Arn"]
    s3 = boto3.client("s3", region_name="us-east-1")
    raw_bucket = "sec-replay-raw-test"
    landing_bucket = "sec-replay-landing-test"
    s3.create_bucket(Bucket=raw_bucket)
    s3.create_bucket(Bucket=landing_bucket)

    records = scenarios.generate_scenario("all", base_time=NOW, run_id="moto-01")
    key = generator.build_object_key("all", "moto-01", upload_time=NOW)
    payload = gzip.compress(json.dumps({"Records": records}).encode("utf-8"), mtime=0)
    put_resp = s3.put_object(
        Bucket=raw_bucket,
        Key=key,
        Body=payload,
        ServerSideEncryption="aws:kms",
        SSEKMSKeyId=kms_key_arn,
    )
    etag = put_resp["ETag"].strip('"')

    sqs_event = {
        "Records": [
            {
                "messageId": "msg-synth-1",
                "body": json.dumps(
                    {
                        "detail": {
                            "bucket": {"name": raw_bucket},
                            "object": {"key": key, "etag": etag},
                        }
                    }
                ),
            }
        ]
    }
    res = process_batch(
        sqs_event,
        s3=s3,
        landing_bucket=landing_bucket,
        run_id="req-synth-1",
        now=lambda: NOW,
    )
    assert res == {"batchItemFailures": []}

    receipt_objs = s3.list_objects_v2(Bucket=landing_bucket, Prefix="landing/_receipts/")
    assert receipt_objs["KeyCount"] == 1
    receipt = json.loads(
        s3.get_object(Bucket=landing_bucket, Key=receipt_objs["Contents"][0]["Key"])["Body"].read()
    )
    assert receipt["source_kind"] == "cloudtrail"
    assert receipt["source_record_count"] == len(records)
    assert receipt["rejected_count"] == 0
    assert receipt["rows_per_table"] == {
        "api_activity": 0,
        "authentication": len(records),
        "detection_finding": 0,
    }

    auth_objs = s3.list_objects_v2(Bucket=landing_bucket, Prefix="landing/authentication/")
    assert auth_objs["KeyCount"] == 1
    parquet_bytes = s3.get_object(Bucket=landing_bucket, Key=auth_objs["Contents"][0]["Key"])[
        "Body"
    ].read()
    table = pq.read_table(io.BytesIO(parquet_bytes))
    assert table.num_rows == len(records)


def test_scenario_semantics_thresholds_hidden_users_ipv6_and_stages():
    # Impossible travel equal timestamps
    eq = scenarios.generate_scenario(
        "impossible_travel_equal_timestamps", base_time=NOW, run_id="r1"
    )
    assert len(eq) == 2
    assert eq[0]["eventTime"] == eq[1]["eventTime"]
    assert eq[0]["sourceIPAddress"] != eq[1]["sourceIPAddress"]

    # Late intermediate stage splits
    s1 = scenarios.generate_scenario(
        "impossible_travel_late_intermediate", base_time=NOW, stage="1", run_id="r1"
    )
    s2 = scenarios.generate_scenario(
        "impossible_travel_late_intermediate", base_time=NOW, stage="2", run_id="r1"
    )
    s_all = scenarios.generate_scenario(
        "impossible_travel_late_intermediate", base_time=NOW, stage="all", run_id="r1"
    )
    assert len(s1) == 2 and len(s2) == 1 and len(s_all) == 3
    assert s1[0]["eventTime"] < s2[0]["eventTime"] < s1[1]["eventTime"]

    # IPv6 skip case
    v6 = scenarios.generate_scenario("impossible_travel_ipv6", base_time=NOW, run_id="r1")
    v6_parsed, v6_reason = cloudtrail_row(v6[0])
    assert v6_reason is None
    assert v6_parsed[1]["src_ip"] == "2001:db8::10"

    # Brute force hidden users -> user_known=False
    hidden = scenarios.generate_scenario("brute_force_hidden_users", base_time=NOW, run_id="r1")
    assert len(hidden) == 10
    for rec in hidden:
        parsed, reason = cloudtrail_row(rec)
        assert reason is None
        _, row = parsed
        assert row["user_known"] is False
        assert row["outcome"] == "Failure"
        assert row["status_id"] == 2

    # Brute force user burst uses 10 distinct IPs
    ub = scenarios.generate_scenario("brute_force_user_burst", base_time=NOW, run_id="r1")
    assert len({r["sourceIPAddress"] for r in ub}) == 10

    # Brute force shared IP uses 10 distinct known users from one IP
    shared = scenarios.generate_scenario("brute_force_shared_ip", base_time=NOW, run_id="r1")
    assert len({r["sourceIPAddress"] for r in shared}) == 1
    assert len({r["userIdentity"]["userName"] for r in shared}) == 10

    # Escalation stage 2 is Success within 30m after 10 failures
    esc1 = scenarios.generate_scenario(
        "brute_force_ip_escalation", base_time=NOW, stage="1", run_id="r1"
    )
    esc2 = scenarios.generate_scenario(
        "brute_force_ip_escalation", base_time=NOW, stage="2", run_id="r1"
    )
    assert len(esc1) == 10 and len(esc2) == 1
    assert esc2[0]["responseElements"]["ConsoleLogin"] == "Success"

    # Quiet minus-1 is 9 failures
    assert len(scenarios.generate_scenario("brute_force_quiet", base_time=NOW, run_id="r1")) == 9

    # Total count in combined "all" scenario:
    # travel: 2 + 2 + 2 + 3 + 2 = 11; brute-force: 10 + 11 + 10 + 10 + 10 + 9 = 60 -> 71 total
    combined = scenarios.generate_scenario("all", base_time=NOW, run_id="r1")
    assert len(combined) == 71


def test_replay_only_guard_rejects_live_env_and_non_replay_buckets(tmp_path):
    with pytest.raises(ValueError, match="security-replay"):
        generator.replay_targets(env="security-live")

    with pytest.raises(ValueError, match="security-replay"):
        generator.generate_and_upload(env="security-live")

    bad_live_tf = type(
        "_Proc",
        (),
        {
            "stdout": json.dumps(
                {
                    "raw_bucket": {"value": "sec-live-raw-8b41e614"},
                    "platform": {
                        "value": {
                            "kms_key_arn": (
                                "arn:aws:kms:us-east-1:395850919392:key/"
                                "11111111-1111-1111-1111-111111111111"
                            )
                        }
                    },
                }
            )
        },
    )
    with pytest.raises(ValueError, match="non-replay raw_bucket"):
        generator.replay_targets(run=lambda *_a, **_kw: bad_live_tf)

    with pytest.raises(ValueError, match="non-replay raw_bucket"):
        generator.upload_records(
            raw_bucket="sec-live-raw-8b41e614",
            kms_key_arn="arn:aws:kms:us-east-1:395850919392:key/11111111-1111-1111-1111-111111111111",
            key="cloudtrail/AWSLogs/o-replay000000/111111111111/CloudTrail/us-east-1/2026/12/15/a.json.gz",
            records=[],
        )

    # Dry-run and --out must never invoke terraform or aws
    def fail_run(*_a, **_kw):
        raise AssertionError("dry-run / out must not invoke subprocess")

    dry = generator.generate_and_upload(
        scenario="impossible_travel_fires",
        base_time=NOW,
        run_id="dry01",
        dry_run=True,
        run=fail_run,
    )
    assert dry["dry_run"] is True
    assert dry["record_count"] == 2

    out_file = tmp_path / "out.json"
    out = generator.generate_and_upload(
        scenario="brute_force_ip_burst",
        base_time=NOW,
        run_id="out01",
        out_path=out_file,
        run=fail_run,
    )
    assert out["record_count"] == 10
    assert len(json.loads(out_file.read_text())["Records"]) == 10


def test_upload_uses_kms_and_valid_cloudtrail_key(capsys):
    seen_cmds = []

    def fake_run(cmd, **_kwargs):
        seen_cmds.append(cmd)
        if cmd[0] == "terraform":
            return type(
                "_Proc",
                (),
                {
                    "stdout": json.dumps(
                        {
                            "raw_bucket": {"value": "sec-replay-raw-4cb2d043"},
                            "platform": {
                                "value": {
                                    "kms_key_arn": (
                                        "arn:aws:kms:us-east-1:395850919392:key/"
                                        "b5bdc70f-885b-4b44-b55f-9ce0d9293b44"
                                    )
                                }
                            },
                        }
                    )
                },
            )
        body_idx = cmd.index("--body") + 1
        gz_bytes = Path(cmd[body_idx]).read_bytes()
        decoded = json.loads(gzip.decompress(gz_bytes).decode("utf-8"))
        assert len(decoded["Records"]) == 2
        return type("_Proc", (), {"stdout": json.dumps({"ETag": '"deadbeef"'})})

    res = generator.generate_and_upload(
        scenario="impossible_travel_fires",
        base_time=NOW,
        run_id="up01",
        now=NOW,
        profile="sec-security-admin",
        run=fake_run,
    )
    assert res["bucket"] == "sec-replay-raw-4cb2d043"
    assert res["key"].startswith(
        "cloudtrail/AWSLogs/o-replay000000/111111111111/CloudTrail/us-east-1/2026/12/15/"
    )
    assert res["key"].endswith(".json.gz")
    aws_cmd = seen_cmds[1]
    assert aws_cmd[aws_cmd.index("--server-side-encryption") + 1] == "aws:kms"
    assert "--ssekms-key-id" in aws_cmd
    assert aws_cmd[aws_cmd.index("--profile") + 1] == "sec-security-admin"

    assert generator.main(["--list"]) == 0
    listed = json.loads(capsys.readouterr().out)
    assert {item["name"] for item in listed} == set(SCENARIOS)
