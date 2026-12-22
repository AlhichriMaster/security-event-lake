"""CI `dbt build` runner against a throwaway Glue database ci_dbt_<run> (#32).

Seeds realistic fixtures for all six dbt landing and staged source tables,
runs `dbt build --target ci` against Athena Engine 3 in the CI workgroup,
and always removes every view, table, S3 object, and the throwaway database.
Output prints only step names and counts (never buckets, accounts, or SQL).
"""

# Identifiers are validated ci_dbt_* database/table names; values use merge_sql escaping.
# ruff: noqa: S608

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ingestion.geoip_refresh.handler import _parse_ipv4_cidr
from ingestion.normaliser import handler as normaliser
from pipeline.merge_sql import ident, literal, table
from tools import rule_fixtures as fixtures
from tools import rules_athena
from transform.handler import Config, build_profile_dict, write_profiles

ROOT = Path(__file__).resolve().parents[1]
TRANSFORM_DIR = ROOT / "transform"
DEFAULT_WORKGROUP = "sec-live-ci"
DATABASE = re.compile(r"^ci_dbt_[a-z0-9_]{1,56}$")

IAM_SCHEMA = tuple(
    json.loads((ROOT / "ingestion/iam_snapshot/schema.json").read_text(encoding="utf-8"))
    + [{"name": "ingest_date", "type": "string"}]
)
GEOIP_SCHEMAS = {
    name: tuple(
        json.loads(path.read_text(encoding="utf-8")) + [{"name": "ingest_date", "type": "string"}]
    )
    for name, path in {
        "geoip_city_blocks_ipv4": ROOT / "ingestion/geoip_refresh/city_blocks_schema.json",
        "geoip_city_locations_en": ROOT / "ingestion/geoip_refresh/city_locations_schema.json",
        "geoip_asn_blocks_ipv4": ROOT / "ingestion/geoip_refresh/asn_blocks_schema.json",
    }.items()
}
STAGED_SCHEMAS = {
    "authentication": tuple(fixtures.STAGED["authentication"]),
    "api_activity": tuple(fixtures.STAGED["api_activity"]),
}
DDL_TYPES = {**rules_athena.DDL_TYPES, "array<string>": "array<string>"}


def database_name(now: datetime, token: str) -> str:
    name = f"ci_dbt_{now.strftime('%Y%m%d%H%M%S')}_{token}"
    if not DATABASE.fullmatch(name):
        raise ValueError("bad CI dbt database name")
    return name


def ci_value_sql(value: Any, kind: str) -> str:
    if kind == "array<string>":
        if value is None:
            return "CAST(NULL AS array(varchar))"
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            raise ValueError("array<string> column must be a list of strings")
        if not value:
            return "CAST(ARRAY[] AS array(varchar))"
        return "ARRAY[" + ", ".join(literal(item) for item in value) + "]"
    return rules_athena.value_sql(value, kind)


def create_source_table_sql(
    database: str, name: str, columns: tuple[dict[str, str], ...], bucket: str
) -> str:
    cols_ddl = ", ".join(f"`{col['name']}` {DDL_TYPES[col['type']]}" for col in columns)
    return (
        f"CREATE TABLE `{database}`.`{name}` ({cols_ddl}) "
        f"LOCATION 's3://{bucket}/warehouse/{database}/{name}/' "
        "TBLPROPERTIES ('table_type'='ICEBERG')"
    )


def insert_source_sql(
    database: str,
    name: str,
    columns: tuple[dict[str, str], ...],
    rows: list[dict[str, Any]],
) -> str:
    values = ",\n".join(
        "(" + ", ".join(ci_value_sql(row[col["name"]], col["type"]) for col in columns) + ")"
        for row in rows
    )
    return f"INSERT INTO {table(database, name)} VALUES\n{values}"


def build_seed_data() -> dict[str, tuple[tuple[dict[str, str], ...], list[dict[str, Any]]]]:
    """Deterministic seed rows exercising dim_principal SCD2, geo_ranges /16 buckets, and views."""
    acct = "111111111111"
    t1 = datetime(2026, 12, 10, 0, 15, 0, tzinfo=UTC)
    t2 = datetime(2026, 12, 11, 0, 15, 0, tzinfo=UTC)
    created = datetime(2026, 1, 15, 12, 0, 0, tzinfo=UTC)
    geo_ingested = datetime(2026, 12, 15, 4, 0, 0, tzinfo=UTC)
    event_staged = datetime(2026, 12, 15, 12, 5, 0, tzinfo=UTC)

    iam_rows = [
        {
            "record_type": "account_snapshot",
            "snapshot_at": t1,
            "snapshot_run_id": "ci-snap-1",
            "account_id": acct,
            "data_origin": "live",
            "principal_count": 2,
            "principal_key": None,
            "principal_arn": None,
            "principal_id": None,
            "principal_type": None,
            "principal_name": None,
            "path": None,
            "created_at": None,
            "has_console": None,
            "mfa_enabled": None,
            "access_key_ids": None,
            "active_access_key_count": None,
            "policies": None,
            "permissions_boundary_arn": None,
            "groups": None,
            "ingest_date": "2026-12-10",
        },
        {
            "record_type": "principal",
            "snapshot_at": t1,
            "snapshot_run_id": "ci-snap-1",
            "account_id": acct,
            "data_origin": "live",
            "principal_count": None,
            "principal_key": f"arn:aws:iam::{acct}:user/alice",
            "principal_arn": f"arn:aws:iam::{acct}:user/alice",
            "principal_id": "AIDAEXAMPLEALICE1",
            "principal_type": "IAMUser",
            "principal_name": "alice",
            "path": "/",
            "created_at": created,
            "has_console": True,
            "mfa_enabled": False,
            "access_key_ids": ["AKIAEXAMPLE00001"],
            "active_access_key_count": 1,
            "policies": ["ReadOnlyAccess"],
            "permissions_boundary_arn": None,
            "groups": ["Analysts"],
            "ingest_date": "2026-12-10",
        },
        {
            "record_type": "principal",
            "snapshot_at": t1,
            "snapshot_run_id": "ci-snap-1",
            "account_id": acct,
            "data_origin": "live",
            "principal_count": None,
            "principal_key": f"arn:aws:iam::{acct}:role/SecRole",
            "principal_arn": f"arn:aws:iam::{acct}:role/SecRole",
            "principal_id": "AROAEXAMPLESECROL",
            "principal_type": "IAMRole",
            "principal_name": "SecRole",
            "path": "/",
            "created_at": created,
            "has_console": False,
            "mfa_enabled": None,
            "access_key_ids": [],
            "active_access_key_count": 0,
            "policies": ["SecurityAudit"],
            "permissions_boundary_arn": None,
            "groups": [],
            "ingest_date": "2026-12-10",
        },
        {
            "record_type": "account_snapshot",
            "snapshot_at": t2,
            "snapshot_run_id": "ci-snap-2",
            "account_id": acct,
            "data_origin": "live",
            "principal_count": 1,
            "principal_key": None,
            "principal_arn": None,
            "principal_id": None,
            "principal_type": None,
            "principal_name": None,
            "path": None,
            "created_at": None,
            "has_console": None,
            "mfa_enabled": None,
            "access_key_ids": None,
            "active_access_key_count": None,
            "policies": None,
            "permissions_boundary_arn": None,
            "groups": None,
            "ingest_date": "2026-12-11",
        },
        {
            "record_type": "principal",
            "snapshot_at": t2,
            "snapshot_run_id": "ci-snap-2",
            "account_id": acct,
            "data_origin": "live",
            "principal_count": None,
            "principal_key": f"arn:aws:iam::{acct}:user/alice",
            "principal_arn": f"arn:aws:iam::{acct}:user/alice",
            "principal_id": "AIDAEXAMPLEALICE1",
            "principal_type": "IAMUser",
            "principal_name": "alice",
            "path": "/",
            "created_at": created,
            "has_console": True,
            "mfa_enabled": True,
            "access_key_ids": ["AKIAEXAMPLE00001"],
            "active_access_key_count": 1,
            "policies": ["ReadOnlyAccess"],
            "permissions_boundary_arn": None,
            "groups": ["Analysts"],
            "ingest_date": "2026-12-11",
        },
    ]

    net_ny = _parse_ipv4_cidr("198.51.100.0/24")
    net_to = _parse_ipv4_cidr("203.0.113.0/24")
    if net_ny is None or net_to is None:
        raise ValueError("invalid seed CIDR")

    geo_version = "city=20261215;asn=20261215"
    city_blocks = [
        {
            "geo_version": geo_version,
            "ingested_at": geo_ingested,
            "refresh_run_id": "ci-geo-1",
            "data_origin": "live",
            "network": net_ny[0],
            "ip_start_int": net_ny[1],
            "ip_end_int": net_ny[2],
            "start_bucket_16": net_ny[3],
            "end_bucket_16": net_ny[4],
            "geoname_id": 900001,
            "registered_country_geoname_id": 900001,
            "represented_country_geoname_id": 900001,
            "latitude": 40.7128,
            "longitude": -74.0060,
            "accuracy_radius": 20,
            "ingest_date": "2026-12-15",
        },
        {
            "geo_version": geo_version,
            "ingested_at": geo_ingested,
            "refresh_run_id": "ci-geo-1",
            "data_origin": "live",
            "network": net_to[0],
            "ip_start_int": net_to[1],
            "ip_end_int": net_to[2],
            "start_bucket_16": net_to[3],
            "end_bucket_16": net_to[4],
            "geoname_id": 900002,
            "registered_country_geoname_id": 900002,
            "represented_country_geoname_id": 900002,
            "latitude": 43.6532,
            "longitude": -79.3832,
            "accuracy_radius": 20,
            "ingest_date": "2026-12-15",
        },
    ]
    city_locations = [
        {
            "geo_version": geo_version,
            "ingested_at": geo_ingested,
            "refresh_run_id": "ci-geo-1",
            "data_origin": "live",
            "geoname_id": 900001,
            "locale_code": "en",
            "continent_code": "NA",
            "continent_name": "North America",
            "country_iso_code": "US",
            "country_name": "United States",
            "subdivision_1_iso_code": "NY",
            "subdivision_1_name": "New York",
            "city_name": "New York",
            "time_zone": "America/New_York",
            "ingest_date": "2026-12-15",
        },
        {
            "geo_version": geo_version,
            "ingested_at": geo_ingested,
            "refresh_run_id": "ci-geo-1",
            "data_origin": "live",
            "geoname_id": 900002,
            "locale_code": "en",
            "continent_code": "NA",
            "continent_name": "North America",
            "country_iso_code": "CA",
            "country_name": "Canada",
            "subdivision_1_iso_code": "ON",
            "subdivision_1_name": "Ontario",
            "city_name": "Toronto",
            "time_zone": "America/Toronto",
            "ingest_date": "2026-12-15",
        },
    ]
    asn_blocks = [
        {
            "geo_version": geo_version,
            "ingested_at": geo_ingested,
            "refresh_run_id": "ci-geo-1",
            "data_origin": "live",
            "network": net_ny[0],
            "ip_start_int": net_ny[1],
            "ip_end_int": net_ny[2],
            "start_bucket_16": net_ny[3],
            "end_bucket_16": net_ny[4],
            "autonomous_system_number": 64512,
            "autonomous_system_organization": "CI NY Net",
            "ingest_date": "2026-12-15",
        },
        {
            "geo_version": geo_version,
            "ingested_at": geo_ingested,
            "refresh_run_id": "ci-geo-1",
            "data_origin": "live",
            "network": net_to[0],
            "ip_start_int": net_to[1],
            "ip_end_int": net_to[2],
            "start_bucket_16": net_to[3],
            "end_bucket_16": net_to[4],
            "autonomous_system_number": 64513,
            "autonomous_system_organization": "CI YYZ Net",
            "ingest_date": "2026-12-15",
        },
    ]

    def map_cloudtrail(raw_rec: dict[str, Any]) -> dict[str, Any]:
        mapped, reason = normaliser.cloudtrail_row(raw_rec)
        if mapped is None:
            raise ValueError(f"seed record rejected: {reason}")
        name, row = mapped
        rec_hash = hashlib.sha256(normaliser.canonical(raw_rec).encode("utf-8")).hexdigest()
        full = {col["name"]: row.get(col["name"]) for col in fixtures.STAGED[name]}
        full.update(
            _source_file="ci-seed",
            _record_hash=rec_hash,
            _run_id="ci-seed",
            _ingested_at=event_staged,
            data_origin="fixture",
            _staged_at=event_staged,
        )
        return full

    auth_rows = [
        map_cloudtrail(
            {
                "eventVersion": "1.11",
                "userIdentity": {
                    "type": "IAMUser",
                    "principalId": "AIDAEXAMPLEALICE1",
                    "arn": f"arn:aws:iam::{acct}:user/alice",
                    "accountId": acct,
                    "userName": "alice",
                },
                "eventTime": "2026-12-15T12:00:00Z",
                "eventSource": "signin.amazonaws.com",
                "eventName": "ConsoleLogin",
                "awsRegion": "us-east-1",
                "sourceIPAddress": "198.51.100.10",
                "userAgent": "ci-seed",
                "requestParameters": None,
                "responseElements": {"ConsoleLogin": "Success"},
                "additionalEventData": {"MFAUsed": "Yes"},
                "eventID": "22222222-2222-4222-8222-000000000001",
                "readOnly": False,
                "eventType": "AwsConsoleSignIn",
                "managementEvent": True,
                "recipientAccountId": acct,
            }
        ),
        map_cloudtrail(
            {
                "eventVersion": "1.11",
                "userIdentity": {
                    "type": "IAMUser",
                    "principalId": "AIDAEXAMPLEALICE1",
                    "arn": f"arn:aws:iam::{acct}:user/alice",
                    "accountId": acct,
                    "userName": "alice",
                },
                "eventTime": "2026-12-15T12:02:00Z",
                "eventSource": "signin.amazonaws.com",
                "eventName": "ConsoleLogin",
                "awsRegion": "us-east-1",
                "sourceIPAddress": "2001:db8::1",
                "userAgent": "ci-seed",
                "requestParameters": None,
                "responseElements": {"ConsoleLogin": "Success"},
                "additionalEventData": {"MFAUsed": "Yes"},
                "eventID": "22222222-2222-4222-8222-000000000002",
                "readOnly": False,
                "eventType": "AwsConsoleSignIn",
                "managementEvent": True,
                "recipientAccountId": acct,
            }
        ),
    ]
    api_rows = [
        map_cloudtrail(
            {
                "eventVersion": "1.11",
                "userIdentity": {
                    "type": "IAMUser",
                    "principalId": "AIDAEXAMPLEALICE1",
                    "arn": f"arn:aws:iam::{acct}:user/alice",
                    "accountId": acct,
                    "userName": "alice",
                    "accessKeyId": "AKIAEXAMPLE00001",
                },
                "eventTime": "2026-12-15T12:01:00Z",
                "eventSource": "sts.amazonaws.com",
                "eventName": "GetCallerIdentity",
                "awsRegion": "us-east-1",
                "sourceIPAddress": "203.0.113.10",
                "userAgent": "ci-seed",
                "requestParameters": None,
                "responseElements": None,
                "eventID": "22222222-2222-4222-8222-000000000003",
                "readOnly": True,
                "eventType": "AwsApiCall",
                "managementEvent": True,
                "recipientAccountId": acct,
            }
        ),
        map_cloudtrail(
            {
                "eventVersion": "1.11",
                "userIdentity": {
                    "type": "IAMUser",
                    "principalId": "AIDAEXAMPLEALICE1",
                    "arn": f"arn:aws:iam::{acct}:user/alice",
                    "accountId": acct,
                    "userName": "alice",
                    "accessKeyId": "AKIAEXAMPLE00001",
                },
                "eventTime": "2026-12-14T09:30:00Z",
                "eventSource": "s3.amazonaws.com",
                "eventName": "ListBuckets",
                "awsRegion": "us-east-1",
                "sourceIPAddress": "198.51.100.10",
                "userAgent": "ci-seed",
                "requestParameters": None,
                "responseElements": None,
                "errorCode": "AccessDenied",
                "eventID": "22222222-2222-4222-8222-000000000004",
                "readOnly": True,
                "eventType": "AwsApiCall",
                "managementEvent": True,
                "recipientAccountId": acct,
            }
        ),
        map_cloudtrail(
            {
                "eventVersion": "1.11",
                "userIdentity": {
                    "type": "IAMUser",
                    "principalId": "AIDAEXAMPLEALICE1",
                    "arn": f"arn:aws:iam::{acct}:user/alice",
                    "accountId": acct,
                    "userName": "alice",
                    "accessKeyId": "AKIAEXAMPLE00001",
                },
                "eventTime": "2026-12-15T12:05:00Z",
                "eventSource": "ec2.amazonaws.com",
                "eventName": "DescribeInstances",
                "awsRegion": "us-east-1",
                "sourceIPAddress": "2001:db8::1",
                "userAgent": "ci-seed",
                "requestParameters": None,
                "responseElements": None,
                "eventID": "22222222-2222-4222-8222-000000000005",
                "readOnly": True,
                "eventType": "AwsApiCall",
                "managementEvent": True,
                "recipientAccountId": acct,
            }
        ),
    ]

    return {
        "iam_inventory": (IAM_SCHEMA, iam_rows),
        "geoip_city_blocks_ipv4": (GEOIP_SCHEMAS["geoip_city_blocks_ipv4"], city_blocks),
        "geoip_city_locations_en": (GEOIP_SCHEMAS["geoip_city_locations_en"], city_locations),
        "geoip_asn_blocks_ipv4": (GEOIP_SCHEMAS["geoip_asn_blocks_ipv4"], asn_blocks),
        "authentication": (STAGED_SCHEMAS["authentication"], auth_rows),
        "api_activity": (STAGED_SCHEMAS["api_activity"], api_rows),
    }


def _default_dbt_runner(args: list[str]) -> tuple[bool, Any]:
    os.environ.setdefault("DBT_SEND_ANONYMOUS_USAGE_STATS", "false")
    from dbt.cli.main import dbtRunner  # noqa: PLC0415

    res = dbtRunner().invoke(args)
    return bool(res.success), res.exception


def cleanup(
    runner: rules_athena.Runner,
    glue: Any,
    s3: Any,
    bucket: str,
    database: str,
    created_tables: list[str],
    out: Any,
) -> int:
    """Drop every view and table in the CI database, then the database and S3 files."""
    if not runner.settle_all():
        print(f"cleanup incomplete: unsettled queries left {database}", file=out)
        return 1

    failed = 0
    views: list[str] = []
    tables: list[str] = list(created_tables)
    try:
        paginator = glue.get_paginator("get_tables")
        for page in paginator.paginate(DatabaseName=database):
            for tbl in page.get("TableList", []):
                name = tbl["Name"]
                if tbl.get("TableType") == "VIRTUAL_VIEW":
                    if name not in views:
                        views.append(name)
                elif name not in tables:
                    tables.append(name)
    except Exception as exc:  # noqa: BLE001 -- best-effort discovery during cleanup
        print(f"cleanup: list tables failed ({type(exc).__name__})", file=out)

    for view_name in reversed(views):
        try:
            runner.query(f"DROP VIEW IF EXISTS {table(database, view_name)}", f"drop {view_name}")
        except Exception as exc:  # noqa: BLE001
            failed += 1
            print(f"cleanup: drop {view_name} failed ({type(exc).__name__})", file=out)

    for tbl_name in reversed(tables):
        try:
            runner.query(f"DROP TABLE IF EXISTS `{database}`.`{tbl_name}`", f"drop {tbl_name}")
        except Exception as exc:  # noqa: BLE001
            failed += 1
            print(f"cleanup: drop {tbl_name} failed ({type(exc).__name__})", file=out)

    try:
        runner.query(f"DROP DATABASE IF EXISTS `{database}`", "drop database")
    except Exception as exc:  # noqa: BLE001
        failed += 1
        print(f"cleanup: drop database failed ({type(exc).__name__})", file=out)

    try:
        prefix = f"warehouse/{database}/"
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
            keys = [{"Key": item["Key"]} for item in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    except Exception as exc:  # noqa: BLE001
        failed += 1
        print(f"cleanup: warehouse files not removed ({type(exc).__name__})", file=out)
    return failed


def run(
    athena: Any,
    glue: Any,
    s3: Any,
    workgroup: str,
    database: str,
    *,
    dbt_invoke: Any = None,
    out: Any = sys.stdout,
) -> int:
    if not rules_athena.WORKGROUP.fullmatch(workgroup):
        raise ValueError("bad workgroup name")
    if not DATABASE.fullmatch(database):
        raise ValueError("bad CI dbt database name")

    output = athena.get_work_group(WorkGroup=workgroup)["WorkGroup"]["Configuration"][
        "ResultConfiguration"
    ]["OutputLocation"]
    bucket = rules_athena.bucket_of(output)
    runner = rules_athena.Runner(athena, workgroup)
    created_tables: list[str] = []
    failures = 0

    try:
        runner.query(f"CREATE DATABASE `{database}`", "create database")
        seeds = build_seed_data()
        for name, (columns, rows) in seeds.items():
            created_tables.append(name)
            runner.query(create_source_table_sql(database, name, columns, bucket), f"create {name}")
            runner.query(insert_source_sql(database, name, columns, rows), f"seed {name}")
        print(f"seeded {len(seeds)} source tables", file=out)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            profiles_dir = tmp / "profiles"
            target_dir = tmp / "target"
            log_dir = tmp / "logs"
            profile = build_profile_dict(
                target_name="ci",
                schema=database,
                workgroup=workgroup,
                s3_staging_dir=f"s3://{bucket}/athena-results/ci/",
                s3_data_dir=f"s3://{bucket}/warehouse/",
                s3_tmp_table_dir=f"s3://{bucket}/athena-results/ci/tmp/",
            )
            write_profiles(profiles_dir, profile)

            invoke = dbt_invoke or _default_dbt_runner

            def _run_dbt_build(
                label: str, select: list[str] | None, dbt_vars: dict[str, Any]
            ) -> int:
                cmd = [
                    "build",
                    "--project-dir",
                    str(TRANSFORM_DIR),
                    "--profiles-dir",
                    str(profiles_dir),
                    "--target-path",
                    str(target_dir),
                    "--log-path",
                    str(log_dir),
                    "--target",
                    "ci",
                    "--no-partial-parse",
                    "--no-use-colors",
                ]
                if select:
                    cmd.extend(["--select", *select])
                cmd.extend(["--vars", json.dumps(dbt_vars, sort_keys=True)])
                ok, exc = invoke(cmd)
                results_path = target_dir / "run_results.json"
                if results_path.is_file():
                    results = json.loads(results_path.read_text(encoding="utf-8")).get(
                        "results", []
                    )
                    passed = sum(1 for item in results if item.get("status") in {"success", "pass"})
                    failed_nodes = [
                        item.get("unique_id", "unknown")
                        for item in results
                        if item.get("status") not in {"success", "pass", "skipped"}
                    ]
                    print(
                        f"{label}: {passed} passed, {len(failed_nodes)} failed",
                        file=out,
                    )
                    if failed_nodes or not ok:
                        return max(1, len(failed_nodes))
                    return 0
                if not ok:
                    detail = f" ({type(exc).__name__})" if exc else ""
                    print(f"{label}: FAILED{detail}", file=out)
                    return 1
                print(f"{label}: ok", file=out)
                return 0

            def _row_count(tbl_name: str) -> int:
                query_id = runner.query(
                    f"SELECT count(*) FROM {table(database, tbl_name)}", f"count {tbl_name}"
                )
                first = True
                for page in athena.get_paginator("get_query_results").paginate(
                    QueryExecutionId=query_id
                ):
                    for row in page.get("ResultSet", {}).get("Rows", []):
                        if first:
                            first = False
                            continue
                        val = row.get("Data", [{}])[0].get("VarCharValue")
                        return int(val) if val is not None else 0
                return 0

            def _map_api_event(raw_rec: dict[str, Any], staged_at: datetime) -> dict[str, Any]:
                mapped, reason = normaliser.cloudtrail_row(raw_rec)
                if mapped is None:
                    raise ValueError(f"seed record rejected: {reason}")
                name, row = mapped
                rec_hash = hashlib.sha256(normaliser.canonical(raw_rec).encode("utf-8")).hexdigest()
                full = {col["name"]: row.get(col["name"]) for col in fixtures.STAGED[name]}
                full.update(
                    _source_file="ci-seed",
                    _record_hash=rec_hash,
                    _run_id="ci-seed",
                    _ingested_at=staged_at,
                    data_origin="fixture",
                    _staged_at=staged_at,
                )
                return full

            base_vars = {
                "landing_database": database,
                "staged_database": database,
                "curated_database": database,
                "built_at": "2026-12-16 05:00:00",
            }
            failures += _run_dbt_build("dbt build", None, base_vars)

            if failures == 0:
                acct = "111111111111"
                late_staged = datetime(2026, 12, 16, 4, 15, 0, tzinfo=UTC)
                extra_api_rows = [
                    _map_api_event(
                        {
                            "eventVersion": "1.11",
                            "userIdentity": {
                                "type": "IAMUser",
                                "principalId": "AIDAEXAMPLEALICE1",
                                "arn": f"arn:aws:iam::{acct}:user/alice",
                                "accountId": acct,
                                "userName": "alice",
                                "accessKeyId": "AKIAEXAMPLE00001",
                            },
                            "eventTime": "2026-12-14T10:00:00Z",
                            "eventSource": "iam.amazonaws.com",
                            "eventName": "ListUsers",
                            "awsRegion": "us-east-1",
                            "sourceIPAddress": "198.51.100.10",
                            "userAgent": "ci-seed",
                            "requestParameters": None,
                            "responseElements": None,
                            "eventID": "22222222-2222-4222-8222-000000000006",
                            "readOnly": True,
                            "eventType": "AwsApiCall",
                            "managementEvent": True,
                            "recipientAccountId": acct,
                        },
                        late_staged,
                    ),
                    _map_api_event(
                        {
                            "eventVersion": "1.11",
                            "userIdentity": {
                                "type": "IAMUser",
                                "principalId": "AIDAEXAMPLEALICE1",
                                "arn": f"arn:aws:iam::{acct}:user/alice",
                                "accountId": acct,
                                "userName": "alice",
                                "accessKeyId": "AKIAEXAMPLE00001",
                            },
                            "eventTime": "2026-12-16T01:00:00Z",
                            "eventSource": "ec2.amazonaws.com",
                            "eventName": "DescribeVpcs",
                            "awsRegion": "us-east-1",
                            "sourceIPAddress": "203.0.113.10",
                            "userAgent": "ci-seed",
                            "requestParameters": None,
                            "responseElements": None,
                            "eventID": "22222222-2222-4222-8222-000000000007",
                            "readOnly": True,
                            "eventType": "AwsApiCall",
                            "managementEvent": True,
                            "recipientAccountId": acct,
                        },
                        late_staged,
                    ),
                ]
                runner.query(
                    insert_source_sql(
                        database, "api_activity", STAGED_SCHEMAS["api_activity"], extra_api_rows
                    ),
                    "seed incremental api_activity",
                )
                obs_select = ["obs_principal_operation_daily", "obs_key_location_daily"]
                inc_vars = {
                    **base_vars,
                    "obs_touched_dates": ["2026-12-14", "2026-12-16"],
                    "obs_staged_cutoff": "2026-12-16 05:00:00.000000",
                }
                failures += _run_dbt_build("dbt build (incremental)", obs_select, inc_vars)
                if failures == 0:
                    p_cnt = _row_count("obs_principal_operation_daily")
                    k_cnt = _row_count("obs_key_location_daily")
                    if p_cnt != 5 or k_cnt != 6:
                        print(
                            f"dbt incremental count mismatch: principal={p_cnt} key={k_cnt}",
                            file=out,
                        )
                        failures += 1
                    else:
                        print(
                            f"dbt incremental counts: principal={p_cnt}, key={k_cnt}",
                            file=out,
                        )

            if failures == 0:
                empty_vars = {
                    **base_vars,
                    "obs_touched_dates": [],
                    "obs_staged_cutoff": "2026-12-16 05:00:00.000000",
                }
                failures += _run_dbt_build(
                    "dbt build (empty no-op)",
                    ["obs_principal_operation_daily", "obs_key_location_daily"],
                    empty_vars,
                )
                if failures == 0:
                    p_cnt = _row_count("obs_principal_operation_daily")
                    k_cnt = _row_count("obs_key_location_daily")
                    if p_cnt != 5 or k_cnt != 6:
                        print(
                            f"dbt empty no-op count mismatch: principal={p_cnt} key={k_cnt}",
                            file=out,
                        )
                        failures += 1

            if failures == 0:
                full_vars = {
                    **base_vars,
                    "obs_staged_cutoff": "2026-12-16 05:00:00.000000",
                }
                failures += _run_dbt_build(
                    "dbt build (full rebuild)",
                    ["obs_principal_operation_daily", "obs_key_location_daily"],
                    full_vars,
                )
                if failures == 0:
                    p_cnt = _row_count("obs_principal_operation_daily")
                    k_cnt = _row_count("obs_key_location_daily")
                    if p_cnt != 5 or k_cnt != 6:
                        print(
                            f"dbt full rebuild count mismatch: principal={p_cnt} key={k_cnt}",
                            file=out,
                        )
                        failures += 1
    finally:
        failures += cleanup(runner, glue, s3, bucket, database, created_tables, out)
    print(f"dbt-ci: {failures} failure(s)", file=out)
    return failures


def cleanup_only(
    athena: Any, glue: Any, s3: Any, workgroup: str, database: str, out: Any = sys.stdout
) -> int:
    if not rules_athena.WORKGROUP.fullmatch(workgroup):
        raise ValueError("bad workgroup name")
    if not DATABASE.fullmatch(database):
        raise ValueError("bad CI dbt database name")
    output = athena.get_work_group(WorkGroup=workgroup)["WorkGroup"]["Configuration"][
        "ResultConfiguration"
    ]["OutputLocation"]
    bucket = rules_athena.bucket_of(output)
    runner = rules_athena.Runner(athena, workgroup)
    failures = cleanup(runner, glue, s3, bucket, database, [], out)
    print(f"cleanup of {database}: {failures} failure(s)", file=out)
    return failures


def main() -> int:
    import boto3  # noqa: PLC0415

    # Unused local Config import guard for consistent configuration shape.
    _ = Config
    _ = ident
    workgroup = os.environ.get("DBT_WORKGROUP") or DEFAULT_WORKGROUP
    leftover = os.environ.get("DBT_CI_CLEANUP")
    database = leftover or database_name(datetime.now(UTC), secrets.token_hex(4))
    try:
        athena = boto3.client("athena", region_name="us-east-1")
        glue = boto3.client("glue", region_name="us-east-1")
        s3 = boto3.client("s3", region_name="us-east-1")
        if leftover:
            failures = cleanup_only(athena, glue, s3, workgroup, database)
        else:
            failures = run(athena, glue, s3, workgroup, database)
    except Exception as exc:  # noqa: BLE001 -- print type only, never AWS values
        print(f"dbt-ci failed ({type(exc).__name__})")
        return 1
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
