"""Offline tests for replay-only synthetic ConsoleLogin generator (#28)."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import math
from datetime import UTC, datetime, timedelta

import boto3
import duckdb
import pyarrow.parquet as pq
import pytest
from moto import mock_aws

from ingestion.geoip_refresh.handler import _parse_ipv4_cidr
from ingestion.normaliser.handler import cloudtrail_row, process_batch
from tools import geo_enrichment
from tools.synthetic_logins import SCENARIOS, SYNTHETIC_GEO_ZONES, generator, scenarios

ARN_PREFIX = ":".join(("arn", "aws", ""))
ACCOUNT = "1" * 12
NOW = datetime(2026, 12, 15, 18, 0, 0, tzinfo=UTC)
REPLAY_BUCKET = "sec-replay-raw-example"
REPLAY_KMS = f"{ARN_PREFIX}kms:us-east-1:{ACCOUNT}:key/example-key"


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
        assert row["account_id"] == ACCOUNT
        assert row["event_uid"] not in seen_uids
        seen_uids.add(row["event_uid"])


@mock_aws
def test_full_normaliser_lambda_pipeline_writes_parquet_and_zero_reject_receipt(monkeypatch):
    # Match infra/envs/security-replay/main.tf: deployed normaliser sets DATA_ORIGIN="capture".
    monkeypatch.setenv("DATA_ORIGIN", "capture")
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
    assert receipt["data_origin"] == "capture"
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


def test_scenario_semantics_thresholds_disjoint_principals_and_stages():
    # AssumedRole resolution through cloudtrail_row
    role_recs = scenarios.generate_scenario(
        "impossible_travel_assumed_role", base_time=NOW, run_id="r1"
    )
    assert len(role_recs) == 2
    role_rows = [cloudtrail_row(rec)[0][1] for rec in role_recs]
    assert {r["principal_type"] for r in role_rows} == {"AssumedRole"}
    tag = scenarios._run_tag("r1")
    assert {r["principal_key"] for r in role_rows} == {
        f"{ARN_PREFIX}iam::{ACCOUNT}:role/synth-travel-role-{tag}"
    }
    assert {r["user_name"] for r in role_rows} == {f"synth-travel-role-{tag}"}
    assert role_rows[0]["principal_arn"] != role_rows[1]["principal_arn"]

    # Pairwise disjoint IPs and disjoint principals across all individual scenarios
    seen_ips: set[str] = set()
    seen_principals: set[str] = set()
    for name in sorted(SCENARIOS):
        if name == "all":
            continue
        recs = scenarios.generate_scenario(name, base_time=NOW, run_id="r1")
        ips = {r["sourceIPAddress"] for r in recs}
        principals = {cloudtrail_row(r)[0][1]["principal_key"] for r in recs}
        # Hidden user scenarios intentionally map to IAMUser; hidden_users only collides if
        # another scenario also emits missing userName. Make sure every scenario stays isolated:
        assert not (seen_ips & ips), f"{name} collided on default IPs: {seen_ips & ips}"
        assert not (seen_principals & principals), (
            f"{name} collided on principal_key: {seen_principals & principals}"
        )
        seen_ips |= ips
        seen_principals |= principals

    # Verify normalized failure counts & <=5m rolling window for every brute-force crossing scenario
    for bf_name in (
        "brute_force_ip_burst",
        "brute_force_user_burst",
        "brute_force_hidden_users",
        "brute_force_shared_ip",
    ):
        bf_rows = [
            cloudtrail_row(r)[0][1]
            for r in scenarios.generate_scenario(bf_name, base_time=NOW, run_id="r1")
        ]
        assert len(bf_rows) == 10
        assert all(r["outcome"] == "Failure" and r["status_id"] == 2 for r in bf_rows)
        times = [r["event_time"] for r in bf_rows]
        assert max(times) - min(times) <= timedelta(minutes=5)

    # Escalation: stage 1 = 10 failures in <=5m; stage 2 = 1 Success <=30m after crossing
    esc1 = [
        cloudtrail_row(r)[0][1]
        for r in scenarios.generate_scenario(
            "brute_force_ip_escalation", base_time=NOW, stage="1", run_id="r1"
        )
    ]
    esc2 = [
        cloudtrail_row(r)[0][1]
        for r in scenarios.generate_scenario(
            "brute_force_ip_escalation", base_time=NOW, stage="2", run_id="r1"
        )
    ]
    assert len(esc1) == 10
    assert all(r["outcome"] == "Failure" and r["status_id"] == 2 for r in esc1)
    assert max(r["event_time"] for r in esc1) - min(r["event_time"] for r in esc1) <= timedelta(
        minutes=5
    )
    assert len(esc2) == 1
    assert esc2[0]["outcome"] == "Success"
    assert esc2[0]["status_id"] == 1
    assert esc2[0]["src_ip"] == esc1[0]["src_ip"]
    assert esc2[0]["principal_key"] == esc1[0]["principal_key"]
    crossing_time = esc1[-1]["event_time"]
    assert crossing_time < esc2[0]["event_time"] <= crossing_time + timedelta(minutes=30)

    # Quiet minus-1: 9 failures inside 5m window (stays below min_failures=10)
    quiet_rows = [
        cloudtrail_row(r)[0][1]
        for r in scenarios.generate_scenario("brute_force_quiet", base_time=NOW, run_id="r1")
    ]
    assert len(quiet_rows) == 9
    assert all(r["outcome"] == "Failure" and r["status_id"] == 2 for r in quiet_rows)
    assert max(r["event_time"] for r in quiet_rows) - min(
        r["event_time"] for r in quiet_rows
    ) <= timedelta(minutes=5)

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

    # Identical (run_id, base_time) preserves merge-dedup event_uid identity;
    # reusing the same run_id at a different base_time yields completely disjoint event_uids.
    rows_now = [cloudtrail_row(r)[0][1] for r in s_all]
    rows_repeat = [
        cloudtrail_row(r)[0][1]
        for r in scenarios.generate_scenario("all", base_time=NOW, stage="all", run_id="r1")
    ]
    rows_later = [
        cloudtrail_row(r)[0][1]
        for r in scenarios.generate_scenario(
            "all", base_time=NOW + timedelta(minutes=45), stage="all", run_id="r1"
        )
    ]
    assert [r["event_uid"] for r in rows_now] == [r["event_uid"] for r in rows_repeat]
    assert not ({r["event_uid"] for r in rows_now} & {r["event_uid"] for r in rows_later})

    # Replaying the same (run_id, base_time) with modified IP override, ip_slot, account, or region
    # must mint distinct event_uids so corrected events are not silently dropped by merge_sql.py.
    base_bf = {
        cloudtrail_row(r)[0][1]["event_uid"]
        for r in scenarios.generate_scenario("brute_force_ip_burst", base_time=NOW, run_id="r1")
    }
    slot_bf = {
        cloudtrail_row(r)[0][1]["event_uid"]
        for r in scenarios.generate_scenario(
            "brute_force_ip_burst",
            base_time=NOW,
            run_id="r1",
            ip_slot=(scenarios._resolve_ip_slot("r1") + 1) % scenarios.SLOT_COUNT,
        )
    }
    override_bf = {
        cloudtrail_row(r)[0][1]["event_uid"]
        for r in scenarios.generate_scenario(
            "brute_force_ip_burst", base_time=NOW, run_id="r1", ip_a="192.0.2.250"
        )
    }
    acct_bf = {
        cloudtrail_row(r)[0][1]["event_uid"]
        for r in scenarios.generate_scenario(
            "brute_force_ip_burst", base_time=NOW, run_id="r1", account_id="2" * 12
        )
    }
    reg_bf = {
        cloudtrail_row(r)[0][1]["event_uid"]
        for r in scenarios.generate_scenario(
            "brute_force_ip_burst", base_time=NOW, run_id="r1", region="us-west-2"
        )
    }
    assert not (base_bf & slot_bf)
    assert not (base_bf & override_bf)
    assert not (base_bf & acct_bf)
    assert not (base_bf & reg_bf)

    # Delayed stage-2 CLI invocation with pinned base_time & run_id stays between stage 1 endpoints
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

    # Ordinary stage='all' uses the plan path under CloudTrail/us-east-1/ without stage suffix;
    # numbered stages append .stage1 / .stage2 (`.` is excluded from RUN_ID_RE so stages can
    # never collide with run_ids like 'demo-stage1').
    k_all = generator.build_object_key(
        "all", "r1", stage="all", upload_time=NOW, region="us-west-2"
    )
    k1 = generator.build_object_key("all", "demo", stage="1", upload_time=NOW, region="us-west-2")
    k2 = generator.build_object_key("all", "demo", stage="2", upload_time=NOW, region="us-west-2")
    k_hyphen = generator.build_object_key(
        "all", "demo-stage1", stage="all", upload_time=NOW, region="us-west-2"
    )
    assert (
        k_all == f"cloudtrail/AWSLogs/o-replay000000/{ACCOUNT}/"
        "CloudTrail/us-east-1/2026/12/15/synthetic-all-r1.json.gz"
    )
    assert k1 != k2
    assert k1 != k_hyphen
    assert "/CloudTrail/us-east-1/" in k1
    assert k1.endswith("/synthetic-all-demo.stage1.json.gz")
    assert k2.endswith("/synthetic-all-demo.stage2.json.gz")
    assert k_hyphen.endswith("/synthetic-all-demo-stage1.json.gz")

    # Distinct run_ids isolate named principals; hashed slots are best-effort mod 20,
    # while explicit ip_slot (0..19) guarantees disjoint brute-force IPs across all scenarios.
    alpha = scenarios.generate_scenario("all", base_time=NOW, run_id="run-alpha", ip_slot=0)
    beta = scenarios.generate_scenario("all", base_time=NOW, run_id="run-beta", ip_slot=1)
    alpha_named = {
        cloudtrail_row(r)[0][1]["principal_key"]
        for r in alpha
        if cloudtrail_row(r)[0][1]["user_known"]
    }
    beta_named = {
        cloudtrail_row(r)[0][1]["principal_key"]
        for r in beta
        if cloudtrail_row(r)[0][1]["user_known"]
    }
    assert not (alpha_named & beta_named)

    # Demonstrate two distinct run_ids whose default hash collides on slot mod 20, and confirm
    # explicit ip_slot resolves the collision across quiet single-IP and distributed user bursts.
    seen_slots: dict[int, str] = {}
    collide_a = collide_b = ""
    for i in range(100):
        cand = f"collide-{i}"
        slot = scenarios._resolve_ip_slot(cand)
        if slot in seen_slots:
            collide_a, collide_b = seen_slots[slot], cand
            break
        seen_slots[slot] = cand
    assert collide_a and collide_b
    assert (
        scenarios.generate_scenario("brute_force_quiet", base_time=NOW, run_id=collide_a)[0][
            "sourceIPAddress"
        ]
        == scenarios.generate_scenario("brute_force_quiet", base_time=NOW, run_id=collide_b)[0][
            "sourceIPAddress"
        ]
    )
    recs_slot0 = scenarios.generate_scenario(
        "brute_force_quiet", base_time=NOW, run_id=collide_a, ip_slot=0
    ) + scenarios.generate_scenario(
        "brute_force_user_burst", base_time=NOW, run_id=collide_a, ip_slot=0
    )
    recs_slot1 = scenarios.generate_scenario(
        "brute_force_quiet", base_time=NOW, run_id=collide_b, ip_slot=1
    ) + scenarios.generate_scenario(
        "brute_force_user_burst", base_time=NOW, run_id=collide_b, ip_slot=1
    )
    assert not (
        {r["sourceIPAddress"] for r in recs_slot0} & {r["sourceIPAddress"] for r in recs_slot1}
    )

    # 20 concurrent distributed brute_force_user_burst batches across ip_slot=0..19 stay IP-disjoint
    # so no shared IP accumulates multiple failures toward the 10-failure IP threshold.
    all_user_burst_ips: list[str] = []
    for slot in range(scenarios.SLOT_COUNT):
        burst = scenarios.generate_scenario(
            "brute_force_user_burst", base_time=NOW, run_id=f"conc-{slot}", ip_slot=slot
        )
        all_user_burst_ips.extend(r["sourceIPAddress"] for r in burst)
    assert len(all_user_burst_ips) == 200
    assert len(set(all_user_burst_ips)) == 200

    # R2 (Round 6): 16-hex _run_tag keeps IAM user/role names <= 64 chars and separates run_ids
    # whose 6-hex SHA-256 prefixes match ('p5497' and 'p8055' both start with '6d069b').
    assert len(scenarios._run_tag("r1")) == 16
    assert hashlib.sha256(b"p5497").hexdigest()[:6] == hashlib.sha256(b"p8055").hexdigest()[:6]
    recs_p1 = scenarios.generate_scenario("all", base_time=NOW, run_id="p5497")
    recs_p2 = scenarios.generate_scenario("all", base_time=NOW, run_id="p8055")
    for rec in recs_p1 + recs_p2:
        row = cloudtrail_row(rec)[0][1]
        if row["user_known"]:
            assert len(row["user_name"]) <= 64
    p1_named = {
        cloudtrail_row(r)[0][1]["principal_key"]
        for r in recs_p1
        if cloudtrail_row(r)[0][1]["user_known"]
    }
    p2_named = {
        cloudtrail_row(r)[0][1]["principal_key"]
        for r in recs_p2
        if cloudtrail_row(r)[0][1]["user_known"]
    }
    assert not (p1_named & p2_named)

    with pytest.raises(ValueError, match="explicit --base-time"):
        scenarios.generate_scenario("all", stage="1", run_id="r1")
    with pytest.raises(ValueError, match="explicit --run-id"):
        scenarios.generate_scenario("all", base_time=NOW, stage="1")
    with pytest.raises(ValueError, match="explicit --run-id"):
        scenarios.generate_scenario("impossible_travel_late_intermediate", base_time=NOW, stage="2")
    with pytest.raises(ValueError, match="explicit --run-id"):
        generator.generate_and_upload(
            scenario="impossible_travel_late_intermediate",
            base_time=NOW,
            stage="2",
            dry_run=True,
        )
    with pytest.raises(ValueError, match="has no stage 2"):
        scenarios.generate_scenario("brute_force_ip_burst", base_time=NOW, stage="2", run_id="r1")
    with pytest.raises(ValueError, match="not allowed with scenario='all'"):
        scenarios.generate_scenario("all", base_time=NOW, run_id="r1", ip_a="192.0.2.99")
    with pytest.raises(ValueError, match="ip_slot must be"):
        scenarios.generate_scenario("brute_force_ip_burst", base_time=NOW, run_id="r1", ip_slot=-1)
    with pytest.raises(ValueError, match="ip_slot must be"):
        scenarios.generate_scenario(
            "brute_force_user_burst", base_time=NOW, run_id="r1", ip_slot=scenarios.SLOT_COUNT
        )

    assert (
        cloudtrail_row(
            scenarios.generate_scenario("impossible_travel_ipv6", base_time=NOW, run_id="r1")[0]
        )[0][1]["src_ip"]
        == "2001:db8::10"
    )


def test_synthetic_geo_fixture_satisfies_firing_quiet_retraction_and_archive_restore():
    zones = {z["city_name"]: z for z in SYNTHETIC_GEO_ZONES}
    ny, yyz, mid = zones["New York"], zones["Toronto"], zones["Ithaca"]
    d_ny_yyz = _haversine_km(ny["latitude"], ny["longitude"], yyz["latitude"], yyz["longitude"])
    d_ny_mid = _haversine_km(ny["latitude"], ny["longitude"], mid["latitude"], mid["longitude"])
    d_mid_yyz = _haversine_km(mid["latitude"], mid["longitude"], yyz["latitude"], yyz["longitude"])
    assert d_ny_yyz >= 500.0
    assert d_ny_yyz / 0.5 > 900.0  # impossible_travel_fires (30m) exceeds 900 km/h
    assert d_ny_yyz / 1.0 <= 900.0  # impossible_travel_quiet (60m) stays quiet strictly on speed
    assert d_ny_mid < 500.0
    assert d_mid_yyz < 500.0

    # Verify quiet scenario spans distant NYC -> Toronto zones
    quiet = scenarios.generate_scenario("impossible_travel_quiet", base_time=NOW, run_id="r1")
    t0 = datetime.fromisoformat(quiet[0]["eventTime"])
    t1 = datetime.fromisoformat(quiet[1]["eventTime"])
    assert (t1 - t0) == timedelta(hours=1)
    assert quiet[0]["sourceIPAddress"].startswith("198.51.100.")
    assert quiet[1]["sourceIPAddress"].startswith("203.0.113.")

    # Namespace synthetic GeoIP seeds into fixed-length synthgeo-<sha256[:24]> (<=64 chars) with
    # `seed.` object keys so archive files written by geoip_refresh never overwrite or collide even
    # when an archive explicitly reuses the exact same refresh_run_id and ingest_date.
    dry_same_id = generator.seed_replay_geography(run_id="archive-run", now=NOW, dry_run=True)
    seed_refresh_id = dry_same_id["refresh_run_id"]
    assert seed_refresh_id.startswith("synthgeo-")
    assert geo_enrichment.REFRESH_RUN_ID_RE.fullmatch(seed_refresh_id)
    for ds in ("city_blocks_ipv4", "city_locations_en", "asn_blocks_ipv4"):
        archive_key = f"geoip/{ds}/ingest_date=2026-12-15/{seed_refresh_id}.jsonl.gz"
        assert (
            dry_same_id["keys"][ds]
            == f"geoip/{ds}/ingest_date=2026-12-15/seed.{seed_refresh_id}.jsonl.gz"
        )
        assert dry_same_id["keys"][ds] != archive_key

    dry_maxlen = generator.seed_replay_geography(run_id="a" * 64, now=NOW, dry_run=True)
    assert len(dry_maxlen["refresh_run_id"]) <= 64
    assert geo_enrichment.REFRESH_RUN_ID_RE.fullmatch(dry_maxlen["refresh_run_id"])

    dry_foo = generator.seed_replay_geography(run_id="foo", now=NOW, dry_run=True)
    dry_prefixed = generator.seed_replay_geography(run_id="synthetic-foo", now=NOW, dry_run=True)
    assert dry_foo["refresh_run_id"] != dry_prefixed["refresh_run_id"]
    assert dry_foo["keys"] != dry_prefixed["keys"]

    con = duckdb.connect(":memory:")
    datasets = generator.build_synthetic_geo_datasets(
        ingest_date="2026-12-15",
        ingested_at="2026-12-15T18:00:00Z",
        run_id=dry_same_id["refresh_run_id"],
    )
    # Include an archived prior GeoLite2 release on the SAME ingest_date='2026-12-15'
    _, arch_s, arch_e, arch_sb, arch_eb = _parse_ipv4_cidr("192.0.2.0/24")
    archived_city = {
        "geo_version": "city=archive;asn=archive",
        "ingested_at": "2026-12-15T04:00:00Z",
        "refresh_run_id": "archive-run",
        "data_origin": "live",
        "network": "192.0.2.0/24",
        "ip_start_int": arch_s,
        "ip_end_int": arch_e,
        "start_bucket_16": arch_sb,
        "end_bucket_16": arch_eb,
        "geoname_id": 999999,
        "registered_country_geoname_id": 999999,
        "represented_country_geoname_id": None,
        "latitude": 51.5074,
        "longitude": -0.1278,
        "accuracy_radius": 10,
        "ingest_date": "2026-12-15",
    }
    archived_loc = {
        "geo_version": "city=archive;asn=archive",
        "ingested_at": "2026-12-15T04:00:00Z",
        "refresh_run_id": "archive-run",
        "data_origin": "live",
        "geoname_id": 999999,
        "locale_code": "en",
        "continent_code": "EU",
        "continent_name": "Europe",
        "country_iso_code": "GB",
        "country_name": "United Kingdom",
        "subdivision_1_iso_code": None,
        "subdivision_1_name": None,
        "city_name": "London",
        "time_zone": "Europe/London",
        "ingest_date": "2026-12-15",
    }
    archived_asn = {
        "geo_version": "city=archive;asn=archive",
        "ingested_at": "2026-12-15T04:00:00Z",
        "refresh_run_id": "archive-run",
        "data_origin": "live",
        "network": "192.0.2.0/24",
        "ip_start_int": arch_s,
        "ip_end_int": arch_e,
        "start_bucket_16": arch_sb,
        "end_bucket_16": arch_eb,
        "autonomous_system_number": 64599,
        "autonomous_system_organization": "Archived ISP",
        "ingest_date": "2026-12-15",
    }
    geo_enrichment.load_geoip_to_duckdb(
        con,
        {
            "geoip_city_blocks_ipv4": [
                archived_city,
                *[r | {"ingest_date": "2026-12-15"} for r in datasets["city_blocks_ipv4"]],
            ],
            "geoip_city_locations_en": [
                archived_loc,
                *[r | {"ingest_date": "2026-12-15"} for r in datasets["city_locations_en"]],
            ],
            "geoip_asn_blocks_ipv4": [
                archived_asn,
                *[r | {"ingest_date": "2026-12-15"} for r in datasets["asn_blocks_ipv4"]],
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

    # Pinning ingest_date + refresh_run_id restores the archived snapshot on the same date
    # even when the caller originally supplied that exact same run_id='archive-run' to SEED_GEO=1.
    restored = geo_enrichment.build_geo_ranges_on_duckdb(
        con,
        ingest_date="2026-12-15",
        refresh_run_id="archive-run",
        built_at="2026-12-15 18:10:00",
    )
    assert {r["geo_version"] for r in restored} == {"city=archive;asn=archive"}

    # Even if synthetic rows shared refresh_run_id='archive-run' on the same date at either an
    # equal OR newer ingested_at timestamp, geo_ranges.sql isolates snapshots by data_origin and
    # prefers the archive on pinned refresh_run_id restores while keeping ingest_date populated.
    for synth_ts in ("2026-12-15T04:00:00Z", "2026-12-15T23:59:59Z"):
        con_iso = duckdb.connect(":memory:")
        colliding_synth = generator.build_synthetic_geo_datasets(
            ingest_date="2026-12-15",
            ingested_at=synth_ts,
            run_id="archive-run",
        )
        geo_enrichment.load_geoip_to_duckdb(
            con_iso,
            {
                "geoip_city_blocks_ipv4": [
                    archived_city,
                    *[
                        r | {"ingest_date": "2026-12-15"}
                        for r in colliding_synth["city_blocks_ipv4"]
                    ],
                ],
                "geoip_city_locations_en": [
                    archived_loc,
                    *[
                        r | {"ingest_date": "2026-12-15"}
                        for r in colliding_synth["city_locations_en"]
                    ],
                ],
                "geoip_asn_blocks_ipv4": [
                    archived_asn,
                    *[
                        r | {"ingest_date": "2026-12-15"}
                        for r in colliding_synth["asn_blocks_ipv4"]
                    ],
                ],
            },
        )
        isolated = geo_enrichment.build_geo_ranges_on_duckdb(
            con_iso,
            ingest_date="2026-12-15",
            refresh_run_id="archive-run",
            built_at="2026-12-15 18:15:00",
        )
        assert {r["geo_version"] for r in isolated} == {"city=archive;asn=archive"}
        if synth_ts > "2026-12-15T04:00:00Z":
            latest = geo_enrichment.build_geo_ranges_on_duckdb(
                con_iso, built_at="2026-12-15 18:15:00"
            )
            assert {r["geo_version"] for r in latest} == {"city=synthetic-28;asn=synthetic-28"}


def test_replay_only_guard_rejects_live_and_mismatched_replay_destinations(tmp_path):
    with pytest.raises(ValueError, match="security-replay"):
        generator.replay_targets(env="security-live")

    with pytest.raises(ValueError, match="security-replay"):
        generator.generate_and_upload(env="security-live")

    with pytest.raises(ValueError, match="does not match security-replay"):
        generator.upload_records(
            raw_bucket="other-replay-raw-example",
            kms_key_arn=REPLAY_KMS,
            key=f"cloudtrail/AWSLogs/o-replay000000/{ACCOUNT}/CloudTrail/us-east-1/2026/12/15/a.json.gz",
            records=[],
            run=_fake_replay_tf_run,
        )

    bad_live_tf = type(
        "_Proc",
        (),
        {
            "stdout": json.dumps(
                {
                    "raw_bucket": {"value": "sec-live-raw-example"},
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
    assert len(s3_cmds) == 4
    for cmd in s3_cmds:
        assert cmd[cmd.index("--bucket") + 1] == REPLAY_BUCKET
        assert cmd[cmd.index("--server-side-encryption") + 1] == "aws:kms"
        assert cmd[cmd.index("--ssekms-key-id") + 1] == REPLAY_KMS
        assert cmd[cmd.index("--profile") + 1] == "sec-security-admin"

    assert generator.main(["--list"]) == 0
    listed = json.loads(capsys.readouterr().out)
    assert {item["name"] for item in listed} == set(SCENARIOS)

    # CLI must also reject omitted --run-id on numbered stages and invalid --ip-slot values cleanly.
    assert (
        generator.main(
            [
                "--scenario",
                "impossible_travel_late_intermediate",
                "--stage",
                "1",
                "--base-time",
                NOW.isoformat(),
                "--dry-run",
            ]
        )
        == 1
    )
    capsys.readouterr()
    assert generator.main(["--ip-slot", "bad", "--dry-run"]) == 1
    capsys.readouterr()
    assert generator.main(["--ip-slot", "3", "--run-id", "cli03", "--dry-run"]) == 0
    cli_out = json.loads(capsys.readouterr().out)
    assert cli_out["ip_slot"] == 3


def test_invalid_env_booleans_reject_before_upload(monkeypatch, capsys):
    def fail_subprocess(*_a, **_kw):
        raise AssertionError("invalid DRY_RUN/SEED_GEO must never invoke terraform or aws")

    monkeypatch.setattr(generator.subprocess, "run", fail_subprocess)
    monkeypatch.setenv("DRY_RUN", "on")
    monkeypatch.setenv("SEED_GEO", "1")
    assert generator.main([]) == 1
    assert "Invalid DRY_RUN" in capsys.readouterr().err

    monkeypatch.setenv("DRY_RUN", "0")
    monkeypatch.setenv("SEED_GEO", "maybe")
    assert generator.main([]) == 1
    assert "Invalid SEED_GEO" in capsys.readouterr().err
