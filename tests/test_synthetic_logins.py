"""Offline tests for replay-only synthetic ConsoleLogin generator (#28)."""

from __future__ import annotations

import gzip
import io
import json
import math
from datetime import UTC, datetime, timedelta

import boto3
import duckdb
import pyarrow.parquet as pq
import pytest
from moto import mock_aws

from ingestion.normaliser.handler import cloudtrail_row, process_batch
from tools import geo_enrichment
from tools.synthetic_logins import SCENARIOS, SYNTHETIC_GEO_ZONES, generator, scenarios

NOW = datetime(2026, 12, 15, 18, 0, 0, tzinfo=UTC)
REPLAY_BUCKET = "sec-replay-raw-4cb2d043"
REPLAY_KMS = "arn:aws:kms:us-east-1:395850919392:key/b5bdc70f-885b-4b44-b55f-9ce0d9293b44"


def _fake_replay_tf_run(cmd, **_kwargs):
    if cmd[0] == "terraform":
        return type(
            "_Proc",
            (),
            {
                "stdout": json.dumps(
                    {
                        "raw_bucket": {"value": REPLAY_BUCKET},
                        "platform": {"value": {"kms_key_arn": REPLAY_KMS}},
                    }
                )
            },
        )
    return type("_Proc", (), {"stdout": json.dumps({"ETag": '"deadbeef"'})})


def _haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(math.sqrt(a))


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


def test_scenario_semantics_assumed_role_disjoint_ips_and_partitioned_stages():
    # AssumedRole resolution through cloudtrail_row
    role_recs = scenarios.generate_scenario(
        "impossible_travel_assumed_role", base_time=NOW, run_id="r1"
    )
    assert len(role_recs) == 2
    role_rows = [cloudtrail_row(rec)[0][1] for rec in role_recs]
    assert {r["principal_type"] for r in role_rows} == {"AssumedRole"}
    assert {r["principal_key"] for r in role_rows} == {
        "arn:aws:iam::111111111111:role/synth-travel-role"
    }
    assert {r["user_name"] for r in role_rows} == {"synth-travel-role"}
    assert role_rows[0]["principal_arn"] != role_rows[1]["principal_arn"]

    # Pairwise disjoint IP & principal sets across all individual scenarios
    per_scenario_ips: dict[str, set[str]] = {}
    for name in sorted(SCENARIOS):
        if name == "all":
            continue
        recs = scenarios.generate_scenario(name, base_time=NOW, run_id="r1")
        per_scenario_ips[name] = {r["sourceIPAddress"] for r in recs}
    seen_ips: set[str] = set()
    for name, ips in sorted(per_scenario_ips.items()):
        overlap = seen_ips & ips
        assert not overlap, f"{name} collided on default IPs: {overlap}"
        seen_ips |= ips

    # Stage 1 and Stage 2 form a disjoint partition of stage='all' when pinned to the same base_time
    s1 = scenarios.generate_scenario("all", base_time=NOW, stage="1", run_id="r1")
    s2 = scenarios.generate_scenario("all", base_time=NOW, stage="2", run_id="r1")
    s_all = scenarios.generate_scenario("all", base_time=NOW, stage="all", run_id="r1")
    ids1 = {r["eventID"] for r in s1}
    ids2 = {r["eventID"] for r in s2}
    ids_all = {r["eventID"] for r in s_all}
    assert len(s2) == 2
    assert len(s1) == len(s_all) - 2
    assert not (ids1 & ids2)
    assert ids1 | ids2 == ids_all

    # Delayed stage-2 CLI invocation with matching pinned base_time preserves midpoint before end
    li_1 = scenarios.generate_scenario(
        "impossible_travel_late_intermediate", base_time=NOW, stage="1", run_id="r1"
    )
    li_2 = generator.generate_and_upload(
        scenario="impossible_travel_late_intermediate",
        base_time=NOW,
        stage="2",
        run_id="r1",
        now=NOW + timedelta(minutes=25),
        dry_run=True,
    )
    assert li_2["min_event_time"] == li_2["max_event_time"]
    assert li_1[0]["eventTime"] < li_2["min_event_time"] < li_1[1]["eventTime"]

    # Rejects unpinned base_time on stages, stage 2 on single-stage scenarios, & IP overrides on all
    with pytest.raises(ValueError, match="explicit --base-time"):
        scenarios.generate_scenario("all", stage="1")
    with pytest.raises(ValueError, match="has no stage 2"):
        scenarios.generate_scenario("brute_force_ip_burst", base_time=NOW, stage="2")
    with pytest.raises(ValueError, match="not allowed with scenario='all'"):
        scenarios.generate_scenario("all", base_time=NOW, ip_a="192.0.2.99")

    # Hidden users, IPv6, user-burst, shared-ip, quiet minus-1 checks
    assert (
        cloudtrail_row(
            scenarios.generate_scenario("impossible_travel_ipv6", base_time=NOW, run_id="r1")[0]
        )[0][1]["src_ip"]
        == "2001:db8::10"
    )
    assert all(
        cloudtrail_row(r)[0][1]["user_known"] is False
        for r in scenarios.generate_scenario("brute_force_hidden_users", base_time=NOW, run_id="r1")
    )
    assert (
        len(
            {
                r["sourceIPAddress"]
                for r in scenarios.generate_scenario(
                    "brute_force_user_burst", base_time=NOW, run_id="r1"
                )
            }
        )
        == 10
    )
    assert (
        len(
            {
                r["userIdentity"]["userName"]
                for r in scenarios.generate_scenario(
                    "brute_force_shared_ip", base_time=NOW, run_id="r1"
                )
            }
        )
        == 10
    )
    assert len(scenarios.generate_scenario("brute_force_quiet", base_time=NOW, run_id="r1")) == 9


def test_synthetic_geo_fixture_satisfies_firing_retraction_and_duckdb_enrichment():
    zones = {z["city_name"]: z for z in SYNTHETIC_GEO_ZONES}
    ny, yyz, mid = zones["New York"], zones["Toronto"], zones["Ithaca"]
    d_ny_yyz = _haversine_km(ny["latitude"], ny["longitude"], yyz["latitude"], yyz["longitude"])
    d_ny_mid = _haversine_km(ny["latitude"], ny["longitude"], mid["latitude"], mid["longitude"])
    d_mid_yyz = _haversine_km(mid["latitude"], mid["longitude"], yyz["latitude"], yyz["longitude"])
    assert d_ny_yyz >= 500.0
    assert d_ny_yyz / 0.5 > 900.0
    assert d_ny_mid < 500.0
    assert d_mid_yyz < 500.0

    con = duckdb.connect(":memory:")
    datasets = generator.build_synthetic_geo_datasets(
        ingest_date="2026-12-15",
        ingested_at="2026-12-15T18:00:00Z",
        run_id="synth-geo-1",
    )
    geo_enrichment.load_geoip_to_duckdb(
        con,
        {
            "geoip_city_blocks_ipv4": [
                r | {"ingest_date": "2026-12-15"} for r in datasets["city_blocks_ipv4"]
            ],
            "geoip_city_locations_en": [
                r | {"ingest_date": "2026-12-15"} for r in datasets["city_locations_en"]
            ],
            "geoip_asn_blocks_ipv4": [
                r | {"ingest_date": "2026-12-15"} for r in datasets["asn_blocks_ipv4"]
            ],
        },
    )
    geo_enrichment.build_geo_ranges_on_duckdb(con, built_at="2026-12-15 18:05:00")
    recs = scenarios.generate_scenario(
        "impossible_travel_late_intermediate", base_time=NOW, stage="all", run_id="r1"
    )
    staged_rows = []
    for rec in recs:
        (_, row), reason = cloudtrail_row(rec)
        assert reason is None
        staged_rows.append(
            {
                "event_uid": row["event_uid"],
                "event_time": row["event_time"],
                "account_id": row["account_id"],
                "principal_key": row["principal_key"],
                "src_ip": row["src_ip"],
                "outcome": row["outcome"],
                "mfa_used": row["mfa_used"],
            }
        )
    geo_enrichment.load_staged_events_to_duckdb(con, authentication_rows=staged_rows)
    geo_enrichment.build_views_on_duckdb(con)
    cities = con.execute(
        "SELECT geo_city FROM sec_live_curated.v_authentication ORDER BY event_time"
    ).fetchall()
    assert cities == [("New York",), ("Ithaca",), ("Toronto",)]


def test_replay_only_guard_rejects_live_and_mismatched_replay_destinations(tmp_path):
    with pytest.raises(ValueError, match="security-replay"):
        generator.replay_targets(env="security-live")

    with pytest.raises(ValueError, match="security-replay"):
        generator.generate_and_upload(env="security-live")

    # Even a replay-looking bucket name not matching security-replay Terraform outputs is rejected
    with pytest.raises(ValueError, match="does not match security-replay"):
        generator.upload_records(
            raw_bucket="other-replay-raw-example",
            kms_key_arn=REPLAY_KMS,
            key="cloudtrail/AWSLogs/o-replay000000/111111111111/CloudTrail/us-east-1/2026/12/15/a.json.gz",
            records=[],
            run=_fake_replay_tf_run,
        )

    bad_live_tf = type(
        "_Proc",
        (),
        {
            "stdout": json.dumps(
                {
                    "raw_bucket": {"value": "sec-live-raw-8b41e614"},
                    "platform": {"value": {"kms_key_arn": REPLAY_KMS}},
                }
            )
        },
    )
    with pytest.raises(ValueError, match="non-replay raw_bucket"):
        generator.replay_targets(run=lambda *_a, **_kw: bad_live_tf)

    def fail_run(*_a, **_kw):
        raise AssertionError("dry-run / out must not invoke subprocess")

    dry = generator.generate_and_upload(
        scenario="impossible_travel_fires",
        base_time=NOW,
        run_id="dry01",
        seed_geo=True,
        dry_run=True,
        run=fail_run,
    )
    assert dry["dry_run"] is True
    assert dry["geo_seed"]["dry_run"] is True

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


def test_upload_with_seed_geo_uses_kms_and_valid_cloudtrail_key(capsys):
    seen_cmds = []

    def tracking_run(cmd, **kwargs):
        seen_cmds.append(cmd)
        return _fake_replay_tf_run(cmd, **kwargs)

    res = generator.generate_and_upload(
        scenario="impossible_travel_fires",
        base_time=NOW,
        run_id="up01",
        now=NOW,
        seed_geo=True,
        profile="sec-security-admin",
        run=tracking_run,
    )
    assert res["bucket"] == REPLAY_BUCKET
    assert res["geo_seed"]["bucket"] == REPLAY_BUCKET
    s3_cmds = [c for c in seen_cmds if c[0] == "aws"]
    assert len(s3_cmds) == 4  # 3 geoip seed files + 1 CloudTrail login batch
    for cmd in s3_cmds:
        assert cmd[cmd.index("--bucket") + 1] == REPLAY_BUCKET
        assert cmd[cmd.index("--server-side-encryption") + 1] == "aws:kms"
        assert cmd[cmd.index("--ssekms-key-id") + 1] == REPLAY_KMS
        assert cmd[cmd.index("--profile") + 1] == "sec-security-admin"

    assert generator.main(["--list"]) == 0
    listed = json.loads(capsys.readouterr().out)
    assert {item["name"] for item in listed} == set(SCENARIOS)
