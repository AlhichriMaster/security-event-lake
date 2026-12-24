"""End-to-end DuckDB & mocked-Athena tests for geo_ranges and enrichment views (#27)."""

from __future__ import annotations

from datetime import UTC, datetime
from unittest.mock import MagicMock

import duckdb
import pytest

from ingestion.geoip_refresh.handler import _parse_ipv4_cidr
from tools import geo_enrichment


def _city_block(
    network: str,
    *,
    geoname_id: int | None = None,
    registered_country_geoname_id: int | None = None,
    represented_country_geoname_id: int | None = None,
    latitude: float = 0.0,
    longitude: float = 0.0,
    ingest_date: str = "2026-12-16",
    ingested_at: str = "2026-12-16T04:00:00Z",
    refresh_run_id: str = "run-1",
    geo_version: str = "city=20261215;asn=20261215",
):
    parsed = _parse_ipv4_cidr(network)
    assert parsed is not None
    canon, ip_start, ip_end, start_b16, end_b16 = parsed
    return {
        "geo_version": geo_version,
        "ingested_at": ingested_at,
        "refresh_run_id": refresh_run_id,
        "data_origin": "live",
        "network": canon,
        "ip_start_int": ip_start,
        "ip_end_int": ip_end,
        "start_bucket_16": start_b16,
        "end_bucket_16": end_b16,
        "geoname_id": geoname_id,
        "registered_country_geoname_id": registered_country_geoname_id,
        "represented_country_geoname_id": represented_country_geoname_id,
        "latitude": latitude,
        "longitude": longitude,
        "accuracy_radius": 20,
        "ingest_date": ingest_date,
    }


def _asn_block(
    network: str,
    *,
    asn: int,
    asn_org: str,
    ingest_date: str = "2026-12-16",
    ingested_at: str = "2026-12-16T04:00:00Z",
    refresh_run_id: str = "run-1",
    geo_version: str = "city=20261215;asn=20261215",
):
    parsed = _parse_ipv4_cidr(network)
    assert parsed is not None
    canon, ip_start, ip_end, start_b16, end_b16 = parsed
    return {
        "geo_version": geo_version,
        "ingested_at": ingested_at,
        "refresh_run_id": refresh_run_id,
        "data_origin": "live",
        "network": canon,
        "ip_start_int": ip_start,
        "ip_end_int": ip_end,
        "start_bucket_16": start_b16,
        "end_bucket_16": end_b16,
        "autonomous_system_number": asn,
        "autonomous_system_organization": asn_org,
        "ingest_date": ingest_date,
    }


def _location(
    geoname_id: int,
    *,
    country_iso_code: str,
    city_name: str | None,
    ingest_date: str = "2026-12-16",
    ingested_at: str = "2026-12-16T04:00:00Z",
    refresh_run_id: str = "run-1",
    geo_version: str = "city=20261215;asn=20261215",
):
    return {
        "geo_version": geo_version,
        "ingested_at": ingested_at,
        "refresh_run_id": refresh_run_id,
        "data_origin": "live",
        "geoname_id": geoname_id,
        "locale_code": "en",
        "continent_code": "NA",
        "continent_name": "North America",
        "country_iso_code": country_iso_code,
        "country_name": country_iso_code,
        "subdivision_1_iso_code": None,
        "subdivision_1_name": None,
        "city_name": city_name,
        "time_zone": "UTC",
        "ingest_date": ingest_date,
    }


def test_geo_ranges_replicates_supernets_across_16_buckets_and_selects_latest_complete_run():
    con = duckdb.connect(":memory:")
    geo_enrichment.load_geoip_to_duckdb(
        con,
        {
            "geoip_city_blocks_ipv4": [
                # Complete older run that should be ignored
                _city_block(
                    "198.16.0.0/14",
                    geoname_id=5128581,
                    ingest_date="2026-12-09",
                    ingested_at="2026-12-09T04:00:00Z",
                    refresh_run_id="old-run",
                    geo_version="city=20261208;asn=20261208",
                ),
                # Complete current run: /14 spans 4 /16 buckets (198.16 .. 198.19)
                _city_block(
                    "198.16.0.0/14",
                    geoname_id=5128581,
                    latitude=40.71,
                    longitude=-74.01,
                    ingest_date="2026-12-16",
                    refresh_run_id="run-1",
                    geo_version="city=20261215;asn=20261215",
                ),
                # Registered country fallback when geoname_id is null
                _city_block(
                    "203.0.113.0/24",
                    geoname_id=None,
                    registered_country_geoname_id=2635167,
                    latitude=51.5,
                    longitude=-0.12,
                    ingest_date="2026-12-16",
                    refresh_run_id="run-1",
                    geo_version="city=20261215;asn=20261215",
                ),
                # Newer partial failed run lacking asn_blocks_ipv4 must NOT be selected
                _city_block(
                    "198.16.0.0/14",
                    geoname_id=5128581,
                    ingest_date="2026-12-17",
                    ingested_at="2026-12-17T04:00:00Z",
                    refresh_run_id="incomplete-run",
                    geo_version="city=20261217;asn=missing",
                ),
            ],
            "geoip_city_locations_en": [
                _location(
                    5128581,
                    country_iso_code="US",
                    city_name="New York",
                    ingest_date="2026-12-09",
                    ingested_at="2026-12-09T04:00:00Z",
                    refresh_run_id="old-run",
                ),
                _location(
                    5128581, country_iso_code="US", city_name="New York", refresh_run_id="run-1"
                ),
                _location(2635167, country_iso_code="GB", city_name=None, refresh_run_id="run-1"),
                _location(
                    5128581,
                    country_iso_code="US",
                    city_name="New York",
                    ingest_date="2026-12-17",
                    ingested_at="2026-12-17T04:00:00Z",
                    refresh_run_id="incomplete-run",
                ),
            ],
            "geoip_asn_blocks_ipv4": [
                _asn_block(
                    "198.18.0.0/15",
                    asn=64512,
                    asn_org="Example Transit",
                    ingest_date="2026-12-09",
                    ingested_at="2026-12-09T04:00:00Z",
                    refresh_run_id="old-run",
                    geo_version="city=20261208;asn=20261208",
                ),
                # /15 spans 2 /16 buckets (198.18 .. 198.19)
                _asn_block(
                    "198.18.0.0/15", asn=64512, asn_org="Example Transit", refresh_run_id="run-1"
                ),
                _asn_block(
                    "203.0.113.0/24", asn=64513, asn_org="Example Cloud UK", refresh_run_id="run-1"
                ),
            ],
        },
    )

    rows = geo_enrichment.build_geo_ranges_on_duckdb(
        con, built_at="2026-12-16 05:00:00", run_id="build-1"
    )
    city_rows = [r for r in rows if r["range_kind"] == "city"]
    asn_rows = [r for r in rows if r["range_kind"] == "asn"]
    # /14 spans 4 buckets + /24 in 1 bucket = 5 city rows; /15 spans 2 + /24 = 3 asn rows
    assert len(city_rows) == 5
    assert len(asn_rows) == 3
    assert {r["ip_bucket_16"] for r in city_rows if r["network"] == "198.16.0.0/14"} == {
        198 * 256 + 16,
        198 * 256 + 17,
        198 * 256 + 18,
        198 * 256 + 19,
    }
    assert {r["geo_version"] for r in rows} == {"city=20261215;asn=20261215"}
    gb_row = next(r for r in city_rows if r["network"] == "203.0.113.0/24")
    assert gb_row["geo_country"] == "GB"
    assert gb_row["geo_city"] is None


def test_views_enrich_new_ips_immediately_zero_fanout_and_skip_ipv6():
    con = duckdb.connect(":memory:")
    geo_enrichment.load_geoip_to_duckdb(
        con,
        {
            "geoip_city_blocks_ipv4": [
                _city_block("198.16.0.0/14", geoname_id=5128581, latitude=40.71, longitude=-74.01),
            ],
            "geoip_city_locations_en": [
                _location(5128581, country_iso_code="US", city_name="New York"),
            ],
            "geoip_asn_blocks_ipv4": [
                # Partially overlaps only upper half (198.18.0.0/15) of 198.16.0.0/14
                _asn_block("198.18.0.0/15", asn=64512, asn_org="Example Transit"),
            ],
        },
    )
    geo_enrichment.build_geo_ranges_on_duckdb(con, built_at="2026-12-16 05:00:00")

    geo_enrichment.load_staged_events_to_duckdb(
        con,
        authentication_rows=[
            {
                "event_uid": "auth-v4-both",
                "event_time": datetime(2026, 12, 16, 6, 0, tzinfo=UTC),
                "account_id": "111111111111",
                "principal_key": "arn:aws:iam::111111111111:user/alice",
                "src_ip": "198.18.10.42",
                "outcome": "Success",
                "mfa_used": True,
            },
            {
                "event_uid": "auth-v6",
                "event_time": datetime(2026, 12, 16, 6, 1, tzinfo=UTC),
                "account_id": "111111111111",
                "principal_key": "arn:aws:iam::111111111111:user/alice",
                "src_ip": "2001:db8::1",
                "outcome": "Success",
                "mfa_used": True,
            },
            {
                "event_uid": "auth-bad-ip",
                "event_time": datetime(2026, 12, 16, 6, 2, tzinfo=UTC),
                "account_id": "111111111111",
                "principal_key": "arn:aws:iam::111111111111:user/alice",
                "src_ip": "999.1.2.3",
                "outcome": "Failure",
                "mfa_used": False,
            },
            {
                "event_uid": "auth-null-ip",
                "event_time": datetime(2026, 12, 16, 6, 3, tzinfo=UTC),
                "account_id": "111111111111",
                "principal_key": "arn:aws:iam::111111111111:user/alice",
                "src_ip": None,
                "outcome": "Success",
                "mfa_used": True,
            },
        ],
        api_activity_rows=[
            {
                "event_uid": "api-v4-city-only",
                "event_time": datetime(2026, 12, 16, 6, 5, tzinfo=UTC),
                "account_id": "111111111111",
                "principal_key": "arn:aws:iam::111111111111:user/alice",
                "event_source": "sts.amazonaws.com",
                "event_name": "GetCallerIdentity",
                "src_ip": "198.17.5.99",
            },
        ],
    )
    geo_enrichment.build_views_on_duckdb(con)

    # Confirm zero fan-out and initial enrichment + D6 IPv6/null skip
    auth_rows = con.execute(
        "SELECT event_uid, geo_country, geo_city, asn, asn_org, geo_version "
        "FROM sec_live_curated.v_authentication ORDER BY event_uid"
    ).fetchall()
    assert auth_rows == [
        ("auth-bad-ip", None, None, None, None, None),
        ("auth-null-ip", None, None, None, None, None),
        ("auth-v4-both", "US", "New York", 64512, "Example Transit", "city=20261215;asn=20261215"),
        ("auth-v6", None, None, None, None, None),
    ]

    api_rows = con.execute(
        "SELECT event_uid, geo_country, geo_city, asn, asn_org, geo_version "
        "FROM sec_live_curated.v_api_activity"
    ).fetchall()
    assert api_rows == [
        ("api-v4-city-only", "US", "New York", None, None, "city=20261215;asn=20261215"),
    ]

    # Acceptance criterion: a brand-new IP inserted into staged is enriched immediately in the cycle
    # it appears WITHOUT rebuilding curated.geo_ranges.
    con.execute(
        "INSERT INTO sec_live_staged.authentication VALUES "
        "('auth-new-cycle-ip', TIMESTAMP '2026-12-16 06:10:00', '111111111111', "
        "'arn:aws:iam::111111111111:user/bob', '198.19.250.7', 'Success', true)"
    )
    con.execute(
        "INSERT INTO sec_live_staged.api_activity VALUES "
        "('api-new-cycle-ip', TIMESTAMP '2026-12-16 06:10:00', '111111111111', "
        "'arn:aws:iam::111111111111:user/bob', 'iam.amazonaws.com', 'CreateUser', '198.19.250.7')"
    )
    new_auth = con.execute(
        "SELECT geo_country, geo_city, asn, geo_version FROM sec_live_curated.v_authentication "
        "WHERE event_uid = 'auth-new-cycle-ip'"
    ).fetchone()
    new_api = con.execute(
        "SELECT geo_country, geo_city, asn, geo_version FROM sec_live_curated.v_api_activity "
        "WHERE event_uid = 'api-new-cycle-ip'"
    ).fetchone()
    expected = ("US", "New York", 64512, "city=20261215;asn=20261215")
    assert new_auth == expected
    assert new_api == expected


def test_invariant_query_catches_overlaps_bad_bounds_missing_kinds_and_incomplete_replication():
    con = duckdb.connect(":memory:")
    geo_enrichment.load_geoip_to_duckdb(
        con,
        {
            "geoip_city_blocks_ipv4": [_city_block("198.51.100.0/24", geoname_id=5128581)],
            "geoip_city_locations_en": [_location(5128581, country_iso_code="US", city_name="NY")],
            "geoip_asn_blocks_ipv4": [_asn_block("198.51.100.0/24", asn=64512, asn_org="Ex")],
        },
    )
    geo_enrichment.build_geo_ranges_on_duckdb(con, built_at="2026-12-16 05:00:00")
    assert geo_enrichment.check_geo_ranges_invariants_on_duckdb(con) == []

    # Missing complete snapshot for pinned date must abort AND preserve canonical geo_ranges.
    with pytest.raises(AssertionError, match="missing_city_ranges"):
        geo_enrichment.build_geo_ranges_on_duckdb(con, ingest_date="2026-12-14")
    assert con.execute("SELECT COUNT(*) FROM sec_live_curated.geo_ranges").fetchone()[0] == 2

    # Inject overlapping range in same (range_kind, ip_bucket_16)
    con.execute("DROP TABLE IF EXISTS sec_live_curated.bad_ranges")
    con.execute(
        "CREATE TABLE sec_live_curated.bad_ranges AS SELECT * FROM sec_live_curated.geo_ranges"
    )
    con.execute(
        "INSERT INTO sec_live_curated.bad_ranges "
        "SELECT 'city', ip_bucket_16, ip_start_int + 10, ip_end_int, '198.51.100.128/25', "
        "geo_country, geo_city, geo_lat, geo_lon, asn, asn_org, geo_version, "
        "_source_ingest_date, _run_id, _built_at "
        "FROM sec_live_curated.bad_ranges WHERE range_kind = 'city'"
    )
    violations = geo_enrichment.check_geo_ranges_invariants_on_duckdb(con, table_name="bad_ranges")
    assert any(row[-1] == "overlapping_range_in_bucket" for row in violations)

    # Inject out-of-bucket / incomplete multi-/16 replication
    con.execute("DELETE FROM sec_live_curated.bad_ranges")
    con.execute(
        "INSERT INTO sec_live_curated.bad_ranges VALUES "
        "('city', 5, 16777216, 16777471, '1.0.0.0/24', 'AU', 'Sydney', 0.0, 0.0, "
        "NULL, NULL, 'v1', '2026-12-16', 'r1', TIMESTAMP '2026-12-16 05:00:00'), "
        "('asn', 50704, 3322937344, 3323068415, '198.16.0.0/15', NULL, NULL, NULL, NULL, "
        "64512, 'Ex', 'v1', '2026-12-16', 'r1', TIMESTAMP '2026-12-16 05:00:00')"
    )
    bad_kinds = {
        row[-1]
        for row in geo_enrichment.check_geo_ranges_invariants_on_duckdb(
            con, table_name="bad_ranges"
        )
    }
    assert {"invalid_bounds_or_metadata", "incomplete_bucket_replication"} <= bad_kinds

    # Empty table must fail both missing_city_ranges and missing_asn_ranges
    con.execute("DELETE FROM sec_live_curated.bad_ranges")
    empty_kinds = {
        row[-1]
        for row in geo_enrichment.check_geo_ranges_invariants_on_duckdb(
            con, table_name="bad_ranges"
        )
    }
    assert {"missing_city_ranges", "missing_asn_ranges"} <= empty_kinds


def test_build_on_athena_promotes_geo_ranges_updates_views_and_cleans_old_generations():
    queries: list[str] = []
    athena = MagicMock()
    glue = MagicMock()
    s3 = MagicMock()

    class _EntityNotFound(Exception):
        pass

    glue.exceptions.EntityNotFoundException = _EntityNotFound
    qid_counter = iter([f"q-{i}" for i in range(1, 20)])

    def start_query(**kwargs):
        queries.append(kwargs["QueryString"])
        return {"QueryExecutionId": next(qid_counter)}

    athena.start_query_execution.side_effect = start_query
    athena.get_query_execution.return_value = {"QueryExecution": {"Status": {"State": "SUCCEEDED"}}}

    def query_results(QueryExecutionId):
        if QueryExecutionId == "q-2":
            # Invariant check header only -> 0 violations
            return {"ResultSet": {"Rows": [{"Data": [{"VarCharValue": "violation"}]}]}}
        if QueryExecutionId == "q-3":
            # Count + city_count + asn_count + geo_version summary
            return {
                "ResultSet": {
                    "Rows": [
                        {
                            "Data": [
                                {"VarCharValue": "_col0"},
                                {"VarCharValue": "_col1"},
                                {"VarCharValue": "_col2"},
                                {"VarCharValue": "_col3"},
                            ]
                        },
                        {
                            "Data": [
                                {"VarCharValue": "42"},
                                {"VarCharValue": "30"},
                                {"VarCharValue": "12"},
                                {"VarCharValue": "city=20261215;asn=20261215"},
                            ]
                        },
                    ]
                }
            }
        return {"ResultSet": {"Rows": []}}

    athena.get_query_results.side_effect = query_results
    glue.get_table.side_effect = [
        {
            "Table": {
                "StorageDescriptor": {
                    "Location": "s3://plat/warehouse/sec_replay_curated/geo_ranges_data/r"
                },
                "PartitionKeys": [],
                "Parameters": {"table_type": "ICEBERG"},
            }
        },
        {
            "Table": {
                "StorageDescriptor": {
                    "Location": "s3://plat/warehouse/sec_replay_curated/geo_ranges_data/prev-run"
                },
                "PartitionKeys": [],
                "Parameters": {
                    "table_type": "ICEBERG",
                    "sec_lake:previous_location": (
                        "s3://plat/warehouse/sec_replay_curated/geo_ranges_data/stale-run"
                    ),
                },
            }
        },
    ]
    stale_key = "warehouse/sec_replay_curated/geo_ranges_data/stale-run/p.parquet"
    s3.get_paginator.return_value.paginate.return_value = [
        {"Contents": [{"Key": stale_key}]},
    ]

    tf_outputs = {
        "landing_database_name": {"value": "sec_replay_landing"},
        "staged_database_name": {"value": "sec_replay_staged"},
        "platform": {"value": {"writer_workgroup": "sec-replay-writer", "platform_bucket": "plat"}},
    }

    class _Proc:
        stdout = __import__("json").dumps(tf_outputs)

    res = geo_enrichment.build_on_athena(
        "security-replay",
        run=lambda *_a, **_kw: _Proc(),
        clients={"athena": athena, "glue": glue, "s3": s3},
    )
    assert res["curated_db"] == "sec_replay_curated"
    assert res["rows"] == 42
    assert res["geo_version"] == "city=20261215;asn=20261215"
    assert res["views"] == ["v_authentication", "v_api_activity"]
    assert "partitioning=ARRAY['range_kind']" in queries[0]
    assert 'CREATE OR REPLACE VIEW "sec_replay_curated"."v_authentication"' in queries[3]
    assert 'CREATE OR REPLACE VIEW "sec_replay_curated"."v_api_activity"' in queries[4]
    promoted_params = glue.update_table.call_args.kwargs["TableInput"]["Parameters"]
    assert (
        promoted_params["sec_lake:previous_location"]
        == "s3://plat/warehouse/sec_replay_curated/geo_ranges_data/prev-run"
    )
    glue.delete_table.assert_called_once()
    # Reclaims only the exact two-generation-old prefix (never touches prev-run)
    s3.get_paginator.return_value.paginate.assert_called_once_with(
        Bucket="plat",
        Prefix="warehouse/sec_replay_curated/geo_ranges_data/stale-run/",
    )
    s3.delete_objects.assert_called_once_with(
        Bucket="plat",
        Delete={"Objects": [{"Key": stale_key}]},
    )


def test_geo_ranges_window_falls_back_when_no_recent_run_and_rejects_missing_pinned_date():
    con = duckdb.connect(":memory:")
    geo_enrichment.load_geoip_to_duckdb(
        con,
        {
            "geoip_city_blocks_ipv4": [
                _city_block(
                    "198.51.100.0/24",
                    geoname_id=5128581,
                    ingest_date="2026-10-01",
                    ingested_at="2026-10-01T04:00:00Z",
                    refresh_run_id="too-old",
                )
            ],
            "geoip_city_locations_en": [
                _location(
                    5128581,
                    country_iso_code="US",
                    city_name="NY",
                    ingest_date="2026-10-01",
                    ingested_at="2026-10-01T04:00:00Z",
                    refresh_run_id="too-old",
                )
            ],
            "geoip_asn_blocks_ipv4": [
                _asn_block(
                    "198.51.100.0/24",
                    asn=64512,
                    asn_org="Ex",
                    ingest_date="2026-10-01",
                    ingested_at="2026-10-01T04:00:00Z",
                    refresh_run_id="too-old",
                )
            ],
        },
    )
    # Unpinned build falls back to the newest complete snapshot even when >35 days old.
    rows = geo_enrichment.build_geo_ranges_on_duckdb(con, built_at="2026-12-16 05:00:00")
    assert len(rows) == 2
    assert {r["_source_ingest_date"] for r in rows} == {"2026-10-01"}

    # Explicitly pinning a date without a complete snapshot aborts without overwriting geo_ranges.
    with pytest.raises(AssertionError, match="missing_city_ranges"):
        geo_enrichment.build_geo_ranges_on_duckdb(
            con, ingest_date="2026-12-14", built_at="2026-12-16 05:00:00"
        )
    assert con.execute("SELECT COUNT(*) FROM sec_live_curated.geo_ranges").fetchone()[0] == 2


def test_build_on_athena_cleans_staging_even_when_ctas_raises():
    athena = MagicMock()
    glue = MagicMock()
    s3 = MagicMock()
    s3.get_paginator.return_value.paginate.return_value = [
        {"Contents": [{"Key": "warehouse/sec_replay_curated/geo_ranges_data/abc/part.parquet"}]}
    ]
    athena.start_query_execution.return_value = {"QueryExecutionId": "q-1"}
    athena.get_query_execution.return_value = {
        "QueryExecution": {"Status": {"State": "CANCELLED", "StateChangeReason": "Guard timeout"}}
    }

    class _Proc:
        stdout = __import__("json").dumps(
            {
                "landing_database_name": {"value": "sec_replay_landing"},
                "staged_database_name": {"value": "sec_replay_staged"},
                "platform": {
                    "value": {"writer_workgroup": "sec-replay-writer", "platform_bucket": "plat"}
                },
            }
        )

    with pytest.raises(RuntimeError, match="Guard timeout"):
        geo_enrichment.build_on_athena(
            "security-replay",
            run=lambda *_a, **_kw: _Proc(),
            clients={"athena": athena, "glue": glue, "s3": s3},
        )
    glue.create_table.assert_not_called()
    glue.delete_table.assert_called_once()
    s3.delete_objects.assert_called_once()


def test_build_on_athena_aborts_on_invariant_failure_and_cleans_staging():
    athena = MagicMock()
    glue = MagicMock()
    s3 = MagicMock()
    s3.get_paginator.return_value.paginate.return_value = [
        {"Contents": [{"Key": "warehouse/sec_replay_curated/geo_ranges_data/abc/part.parquet"}]}
    ]
    qid_counter = iter(["q-1", "q-2"])
    athena.start_query_execution.side_effect = lambda **_kw: {"QueryExecutionId": next(qid_counter)}
    athena.get_query_execution.return_value = {"QueryExecution": {"Status": {"State": "SUCCEEDED"}}}
    athena.get_query_results.return_value = {
        "ResultSet": {
            "Rows": [
                {"Data": [{"VarCharValue": "violation"}]},
                {"Data": [{"VarCharValue": "overlapping_range_in_bucket"}]},
            ]
        }
    }

    class _Proc:
        stdout = __import__("json").dumps(
            {
                "landing_database_name": {"value": "sec_replay_landing"},
                "staged_database_name": {"value": "sec_replay_staged"},
                "platform": {
                    "value": {"writer_workgroup": "sec-replay-writer", "platform_bucket": "plat"}
                },
            }
        )

    with pytest.raises(RuntimeError, match="invariant check"):
        geo_enrichment.build_on_athena(
            "security-replay",
            run=lambda *_a, **_kw: _Proc(),
            clients={"athena": athena, "glue": glue, "s3": s3},
        )
    glue.create_table.assert_not_called()
    glue.delete_table.assert_called_once()
    s3.delete_objects.assert_called_once()


def test_geo_ranges_prunes_every_landing_scan_to_pinned_date():
    pinned = "2026-12-23"
    sql = geo_enrichment.render_geo_ranges_sql(ingest_date=pinned)
    for cte, alias in (("locations", "l"), ("city_ranges", "cb"), ("asn_ranges", "ab")):
        body = sql.split(f"{cte} AS (", 1)[1].split("\n),", 1)[0]
        assert f"WHERE {alias}.ingest_date = '{pinned}'" in body

    dates = [pinned, "2026-12-24"]
    with duckdb.connect(":memory:") as con:
        geo_enrichment.load_geoip_to_duckdb(
            con,
            {
                "geoip_city_blocks_ipv4": [
                    _city_block("198.51.100.0/24", geoname_id=1, ingest_date=d) for d in dates
                ],
                "geoip_city_locations_en": [
                    _location(1, country_iso_code="US", city_name="NY", ingest_date=d)
                    for d in dates
                ],
                "geoip_asn_blocks_ipv4": [
                    _asn_block("198.51.100.0/24", asn=64512, asn_org="Ex", ingest_date=d)
                    for d in dates
                ],
            },
        )
        rows = geo_enrichment.build_geo_ranges_on_duckdb(con, ingest_date=pinned)
        assert sorted((r["range_kind"], r["_source_ingest_date"]) for r in rows) == [
            ("asn", pinned),
            ("city", pinned),
        ]
