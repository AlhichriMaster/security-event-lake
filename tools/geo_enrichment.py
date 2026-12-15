"""Renderer, DuckDB test helper, and Athena runner for geo_ranges and enrichment views (#27)."""

# Identifiers are validated database/table names; ingest_date is a validated YYYY-MM-DD string.
# ruff: noqa: S608

from __future__ import annotations

import argparse
import contextlib
import gzip
import json
import os
import re
import subprocess
import sys
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

from pipeline.merge_sql import ident, literal
from tools.dim_principal import (
    _build_glue_table_input,
    _naive_utc,
    _run_athena,
    _validate_identifier,
    transpile_to_duckdb,
    validate_date,
)

ROOT = Path(__file__).resolve().parents[1]
TRANSFORM_DIR = ROOT / "transform"
GEOIP_DIR = ROOT / "ingestion/geoip_refresh"
GEO_RANGES_MODEL_PATH = TRANSFORM_DIR / "models/geo_ranges.sql"
V_AUTH_MODEL_PATH = TRANSFORM_DIR / "models/v_authentication.sql"
V_API_MODEL_PATH = TRANSFORM_DIR / "models/v_api_activity.sql"
GEO_RANGES_TEST_PATH = TRANSFORM_DIR / "tests/assert_geo_ranges_invariants.sql"

VALID_ENVS = frozenset({"security-live", "security-replay"})
BUILT_AT_RE = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")
REFRESH_RUN_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
CONFIG_BLOCK_RE = re.compile(r"^(?:\s|\{%[\s\S]*?%\}|\{\{[\s\S]*?\}\})+")
IF_INGEST_DATE_RE = re.compile(
    r"\{%-?\s*if\s+var\('ingest_date',\s*none\)\s+is\s+not\s+none\s*-?%\}"
    r"((?:(?!\{%-?\s*(?:elif|else|endif)\b).)*?)"
    r"\{%-?\s*endif\s*-?%\}",
    re.DOTALL,
)
IF_BUILT_AT_RE = re.compile(
    r"\{%-?\s*if\s+var\('built_at',\s*none\)\s+is\s+not\s+none\s*-?%\}"
    r"((?:(?!\{%-?\s*endif\b).)*?)"
    r"\{%-?\s*else\s*-?%\}"
    r"((?:(?!\{%-?\s*endif\b).)*?)"
    r"\{%-?\s*endif\s*-?%\}",
    re.DOTALL,
)
IF_RECENT_CHOICE_RE = re.compile(
    r"\{%-?\s*if\s+var\('ingest_date',\s*none\)\s+is\s+not\s+none\s+and\s+"
    r"var\('refresh_run_id',\s*none\)\s+is\s+not\s+none\s*-?%\}"
    r"((?:(?!\{%-?\s*endif\b).)*?)"
    r"\{%-?\s*elif\s+var\('ingest_date',\s*none\)\s+is\s+not\s+none\s*-?%\}"
    r"((?:(?!\{%-?\s*endif\b).)*?)"
    r"\{%-?\s*elif\s+var\('refresh_run_id',\s*none\)\s+is\s+not\s+none\s*-?%\}"
    r"((?:(?!\{%-?\s*endif\b).)*?)"
    r"\{%-?\s*elif\s+var\('built_at',\s*none\)\s+is\s+not\s+none\s*-?%\}"
    r"((?:(?!\{%-?\s*endif\b).)*?)"
    r"\{%-?\s*else\s*-?%\}"
    r"((?:(?!\{%-?\s*endif\b).)*?)"
    r"\{%-?\s*endif\s*-?%\}",
    re.DOTALL,
)
IF_FALLBACK_GUARD_RE = re.compile(
    r"\{%-?\s*if\s+var\('ingest_date',\s*none\)\s+is\s+not\s+none\s+or\s+"
    r"var\('refresh_run_id',\s*none\)\s+is\s+not\s+none\s*-?%\}"
    r"((?:(?!\{%-?\s*endif\b).)*?)"
    r"\{%-?\s*endif\s*-?%\}",
    re.DOTALL,
)

GEOIP_SCHEMA_FILES = {
    "geoip_city_blocks_ipv4": GEOIP_DIR / "city_blocks_schema.json",
    "geoip_city_locations_en": GEOIP_DIR / "city_locations_schema.json",
    "geoip_asn_blocks_ipv4": GEOIP_DIR / "asn_blocks_schema.json",
}
VIEW_MODEL_PATHS = {
    "v_authentication": ("authentication", V_AUTH_MODEL_PATH),
    "v_api_activity": ("api_activity", V_API_MODEL_PATH),
}


def render_geo_ranges_sql(
    *,
    landing_db: str = "sec_live_landing",
    ingest_date: str | None = None,
    refresh_run_id: str | None = None,
    built_at: str | None = None,
    run_id: str = "manual",
) -> str:
    """Render transform/models/geo_ranges.sql into pure Trino SELECT SQL."""
    _validate_identifier(landing_db, "landing_db")
    if ingest_date is not None:
        validate_date(ingest_date, "ingest_date")
    if refresh_run_id is not None and not REFRESH_RUN_ID_RE.fullmatch(refresh_run_id):
        raise ValueError(f"Invalid refresh_run_id: {refresh_run_id!r}")
    if built_at is not None and not BUILT_AT_RE.fullmatch(built_at):
        raise ValueError("built_at must be 'YYYY-MM-DD HH:MM:SS' UTC")

    sql = GEO_RANGES_MODEL_PATH.read_text()
    sql = CONFIG_BLOCK_RE.sub("", sql, count=1)
    for table_name in GEOIP_SCHEMA_FILES:
        sql = sql.replace(
            f"{{{{ source('landing', '{table_name}') }}}}",
            f"{ident(landing_db)}.{ident(table_name)}",
        )
    sql = sql.replace("'{{ invocation_id }}'", literal(run_id))

    def replace_recent(match: re.Match[str]) -> str:
        if ingest_date is not None and refresh_run_id is not None:
            return match.group(1)
        if ingest_date is not None:
            return match.group(2)
        if refresh_run_id is not None:
            return match.group(3)
        if built_at is not None:
            return match.group(4)
        return match.group(5)

    sql = IF_RECENT_CHOICE_RE.sub(replace_recent, sql)
    sql = IF_FALLBACK_GUARD_RE.sub(
        lambda match: (
            match.group(1) if (ingest_date is not None or refresh_run_id is not None) else ""
        ),
        sql,
    )
    sql = IF_INGEST_DATE_RE.sub(
        lambda match: match.group(1) if ingest_date is not None else "", sql
    )
    if ingest_date is not None:
        sql = sql.replace('{{ var("ingest_date") }}', ingest_date).replace(
            "{{ var('ingest_date') }}", ingest_date
        )
    if refresh_run_id is not None:
        sql = sql.replace('{{ var("refresh_run_id") }}', refresh_run_id).replace(
            "{{ var('refresh_run_id') }}", refresh_run_id
        )

    def replace_built_at(match: re.Match[str]) -> str:
        return match.group(1 if built_at is not None else 2)

    sql = IF_BUILT_AT_RE.sub(replace_built_at, sql)
    if built_at is not None:
        sql = sql.replace('{{ var("built_at") }}', built_at).replace(
            "{{ var('built_at') }}", built_at
        )

    if "{{" in sql or "{%" in sql:
        raise ValueError("Unrendered Jinja template token remained in geo_ranges.sql")
    return sql.strip()


def render_view_sql(
    view_name: str,
    *,
    staged_db: str = "sec_live_staged",
    curated_db: str = "sec_live_curated",
    geo_ranges_table: str = "geo_ranges",
) -> str:
    """Render v_authentication.sql or v_api_activity.sql into pure Trino SELECT SQL."""
    if view_name not in VIEW_MODEL_PATHS:
        raise ValueError(f"Unsupported enrichment view: {view_name!r}")
    _validate_identifier(staged_db, "staged_db")
    _validate_identifier(curated_db, "curated_db")
    _validate_identifier(geo_ranges_table, "geo_ranges_table")

    source_table, model_path = VIEW_MODEL_PATHS[view_name]
    sql = model_path.read_text()
    sql = CONFIG_BLOCK_RE.sub("", sql, count=1)
    sql = sql.replace(
        f"{{{{ source('staged', '{source_table}') }}}}",
        f"{ident(staged_db)}.{ident(source_table)}",
    )
    sql = sql.replace("{{ ref('geo_ranges') }}", f"{ident(curated_db)}.{ident(geo_ranges_table)}")
    if "{{" in sql or "{%" in sql:
        raise ValueError(f"Unrendered Jinja template token remained in {view_name}.sql")
    return sql.strip()


def render_invariant_test_sql(
    *, curated_db: str = "sec_live_curated", table_name: str = "geo_ranges"
) -> str:
    """Render transform/tests/assert_geo_ranges_invariants.sql into pure Trino SQL."""
    _validate_identifier(curated_db, "curated_db")
    _validate_identifier(table_name, "table_name")
    sql = GEO_RANGES_TEST_PATH.read_text()
    sql = sql.replace("{{ ref('geo_ranges') }}", f"{ident(curated_db)}.{ident(table_name)}")
    if "{{" in sql or "{%" in sql:
        raise ValueError(
            "Unrendered Jinja template token remained in geo_ranges invariant test SQL"
        )
    return sql.strip()


def load_geoip_to_duckdb(
    connection: Any,
    datasets: dict[str, list[tuple[str, bytes]] | list[dict[str, Any]]],
    *,
    schema: str = "sec_live_landing",
) -> None:
    """Create landing geoip tables in DuckDB and load gzip NDJSON blobs or row dicts."""
    _validate_identifier(schema, "schema")
    duck_types = {
        "string": "VARCHAR",
        "timestamp": "TIMESTAMP",
        "int": "INTEGER",
        "bigint": "BIGINT",
        "double": "DOUBLE",
    }
    connection.execute(f'CREATE SCHEMA IF NOT EXISTS "{schema}"')
    for table_name, schema_path in GEOIP_SCHEMA_FILES.items():
        schema_cols = json.loads(schema_path.read_text())
        ddl_cols = [*schema_cols, {"name": "ingest_date", "type": "string"}]
        col_defs = ", ".join(f'"{c["name"]}" {duck_types[c["type"]]}' for c in ddl_cols)
        connection.execute(f'DROP TABLE IF EXISTS "{schema}"."{table_name}"')
        connection.execute(f'CREATE TABLE "{schema}"."{table_name}" ({col_defs})')

        rows: list[dict[str, Any]] = []
        for item in datasets.get(table_name, []):
            if isinstance(item, tuple):
                ingest_date, gz_bytes = item
                text = gzip.decompress(gz_bytes).decode("utf-8")
                for line in text.splitlines():
                    if line.strip():
                        rec = json.loads(line)
                        rec["ingest_date"] = ingest_date
                        rows.append(rec)
            else:
                rows.append(dict(item))
        if not rows:
            continue

        col_names = [c["name"] for c in ddl_cols]
        col_types = {c["name"]: c["type"] for c in ddl_cols}
        placeholders = ", ".join("?" for _ in col_names)
        values = [
            [
                _naive_utc(row.get(name)) if col_types[name] == "timestamp" else row.get(name)
                for name in col_names
            ]
            for row in rows
        ]
        connection.executemany(
            f'INSERT INTO "{schema}"."{table_name}" VALUES ({placeholders})',
            values,
        )


def load_staged_events_to_duckdb(
    connection: Any,
    *,
    authentication_rows: list[dict[str, Any]] | None = None,
    api_activity_rows: list[dict[str, Any]] | None = None,
    schema: str = "sec_live_staged",
) -> None:
    """Create minimal staged authentication/api_activity tables in DuckDB for enrichment tests."""
    _validate_identifier(schema, "schema")
    connection.execute(f'CREATE SCHEMA IF NOT EXISTS "{schema}"')

    table_defs = {
        "authentication": [
            ("event_uid", "VARCHAR"),
            ("event_time", "TIMESTAMP"),
            ("account_id", "VARCHAR"),
            ("principal_key", "VARCHAR"),
            ("src_ip", "VARCHAR"),
            ("outcome", "VARCHAR"),
            ("mfa_used", "BOOLEAN"),
        ],
        "api_activity": [
            ("event_uid", "VARCHAR"),
            ("event_time", "TIMESTAMP"),
            ("account_id", "VARCHAR"),
            ("principal_key", "VARCHAR"),
            ("event_source", "VARCHAR"),
            ("event_name", "VARCHAR"),
            ("src_ip", "VARCHAR"),
        ],
    }
    row_sets = {
        "authentication": authentication_rows or [],
        "api_activity": api_activity_rows or [],
    }
    for table_name, cols in table_defs.items():
        col_defs = ", ".join(f'"{name}" {kind}' for name, kind in cols)
        connection.execute(f'DROP TABLE IF EXISTS "{schema}"."{table_name}"')
        connection.execute(f'CREATE TABLE "{schema}"."{table_name}" ({col_defs})')
        rows = row_sets[table_name]
        if not rows:
            continue
        col_names = [name for name, _ in cols]
        placeholders = ", ".join("?" for _ in col_names)
        values = [
            [
                _naive_utc(row.get(name)) if dict(cols)[name] == "TIMESTAMP" else row.get(name)
                for name in col_names
            ]
            for row in rows
        ]
        connection.executemany(
            f'INSERT INTO "{schema}"."{table_name}" VALUES ({placeholders})',
            values,
        )


def check_geo_ranges_invariants_on_duckdb(
    connection: Any,
    *,
    curated_schema: str = "sec_live_curated",
    table_name: str = "geo_ranges",
) -> list[tuple[Any, ...]]:
    """Run assert_geo_ranges_invariants.sql in DuckDB and return violation rows."""
    trino_sql = render_invariant_test_sql(curated_db=curated_schema, table_name=table_name)
    duck_sql = transpile_to_duckdb(trino_sql)
    return connection.execute(duck_sql).fetchall()


def build_geo_ranges_on_duckdb(
    connection: Any,
    *,
    landing_schema: str = "sec_live_landing",
    curated_schema: str = "sec_live_curated",
    target_table: str = "geo_ranges",
    ingest_date: str | None = None,
    refresh_run_id: str | None = None,
    built_at: str | None = None,
    run_id: str = "duckdb-test",
    verify_invariants: bool = True,
) -> list[dict[str, Any]]:
    """Execute geo_ranges.sql in DuckDB and return materialized rows as dicts."""
    _validate_identifier(curated_schema, "curated_schema")
    _validate_identifier(target_table, "target_table")
    select_sql = render_geo_ranges_sql(
        landing_db=landing_schema,
        ingest_date=ingest_date,
        refresh_run_id=refresh_run_id,
        built_at=built_at,
        run_id=run_id,
    )
    staging_table = f"{target_table}__stage"
    duck_select = transpile_to_duckdb(select_sql)
    connection.execute(f'CREATE SCHEMA IF NOT EXISTS "{curated_schema}"')
    connection.execute(
        f'CREATE OR REPLACE TABLE "{curated_schema}"."{staging_table}" AS {duck_select}'
    )

    try:
        if verify_invariants:
            violations = check_geo_ranges_invariants_on_duckdb(
                connection, curated_schema=curated_schema, table_name=staging_table
            )
            if violations:
                raise AssertionError(f"geo_ranges invariants failed: {violations}")
        connection.execute(
            f'CREATE OR REPLACE TABLE "{curated_schema}"."{target_table}" AS '
            f'SELECT * FROM "{curated_schema}"."{staging_table}"'
        )
    finally:
        connection.execute(f'DROP TABLE IF EXISTS "{curated_schema}"."{staging_table}"')

    cursor = connection.execute(f'SELECT * FROM "{curated_schema}"."{target_table}"')
    cols = [desc[0] for desc in cursor.description]
    return [dict(zip(cols, row, strict=True)) for row in cursor.fetchall()]


def build_views_on_duckdb(
    connection: Any,
    *,
    staged_schema: str = "sec_live_staged",
    curated_schema: str = "sec_live_curated",
    geo_ranges_table: str = "geo_ranges",
) -> None:
    """Create v_authentication and v_api_activity views in DuckDB."""
    _validate_identifier(curated_schema, "curated_schema")
    connection.execute(f'CREATE SCHEMA IF NOT EXISTS "{curated_schema}"')
    for view_name in VIEW_MODEL_PATHS:
        select_sql = render_view_sql(
            view_name,
            staged_db=staged_schema,
            curated_db=curated_schema,
            geo_ranges_table=geo_ranges_table,
        )
        duck_select = transpile_to_duckdb(select_sql)
        connection.execute(
            f'CREATE OR REPLACE VIEW "{curated_schema}"."{view_name}" AS {duck_select}'
        )


def build_on_athena(
    env: str,
    *,
    ingest_date: str | None = None,
    refresh_run_id: str | None = None,
    profile: str | None = None,
    run: Any = subprocess.run,
    clients: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build curated geo_ranges atomically and update enrichment views on Athena."""
    if env not in VALID_ENVS:
        raise ValueError("set ENV=security-live or ENV=security-replay")
    if ingest_date is not None:
        validate_date(ingest_date, "ingest_date")
    if refresh_run_id is not None and not REFRESH_RUN_ID_RE.fullmatch(refresh_run_id):
        raise ValueError(f"Invalid refresh_run_id: {refresh_run_id!r}")

    outputs = json.loads(
        run(  # noqa: S603 -- fixed executable; env validated above
            ["terraform", f"-chdir={ROOT / 'infra/envs' / env}", "output", "-json"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
    )
    landing_db = outputs["landing_database_name"]["value"]
    staged_db = outputs["staged_database_name"]["value"]
    curated_db = staged_db.removesuffix("_staged") + "_curated"
    platform = outputs["platform"]["value"]
    workgroup = platform["writer_workgroup"]
    platform_bucket = platform["platform_bucket"]

    if clients is not None:
        athena = clients["athena"]
        glue = clients["glue"]
        s3 = clients["s3"]
    else:
        session = boto3.Session(profile_name=profile) if profile else boto3.Session()
        aws_cfg = Config(
            retries={"max_attempts": 3, "mode": "adaptive"},
            connect_timeout=5,
            read_timeout=60,
        )
        athena = session.client("athena", region_name="us-east-1", config=aws_cfg)
        glue = session.client("glue", region_name="us-east-1", config=aws_cfg)
        s3 = session.client("s3", region_name="us-east-1", config=aws_cfg)

    run_id = uuid.uuid4().hex
    built_at = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S")
    select_sql = render_geo_ranges_sql(
        landing_db=landing_db,
        ingest_date=ingest_date,
        refresh_run_id=refresh_run_id,
        built_at=built_at,
        run_id=run_id,
    )
    target_table = "geo_ranges"
    staging_table = f"{target_table}__build_{run_id[:12]}"
    staging_prefix = f"warehouse/{curated_db}/{target_table}_data/{run_id}/"
    staging_location = f"s3://{platform_bucket}/warehouse/{curated_db}/{target_table}_data/{run_id}"
    promoted = False

    try:
        _run_athena(
            athena,
            query=(
                f"CREATE TABLE {ident(curated_db)}.{ident(staging_table)} "
                f"WITH (table_type='ICEBERG', location={literal(staging_location)}, "
                f"is_external=false, format='PARQUET', write_compression='ZSTD', "
                f"partitioning=ARRAY['range_kind']) AS {select_sql}"
            ),
            database=curated_db,
            workgroup=workgroup,
        )
        inv_qid = _run_athena(
            athena,
            query=render_invariant_test_sql(curated_db=curated_db, table_name=staging_table),
            database=curated_db,
            workgroup=workgroup,
        )
        rows = athena.get_query_results(QueryExecutionId=inv_qid)["ResultSet"]["Rows"]
        if len(rows) > 1:
            raise RuntimeError(
                f"geo_ranges invariant check returned {len(rows) - 1} violation row(s)"
            )

        summary_qid = _run_athena(
            athena,
            query=(
                f"SELECT count(*), "
                f"COALESCE(SUM(CASE WHEN range_kind = 'city' THEN 1 ELSE 0 END), 0), "
                f"COALESCE(SUM(CASE WHEN range_kind = 'asn' THEN 1 ELSE 0 END), 0), "
                f"min(geo_version) FROM {ident(curated_db)}.{ident(staging_table)}"
            ),
            database=curated_db,
            workgroup=workgroup,
        )
        summary_data = athena.get_query_results(QueryExecutionId=summary_qid)["ResultSet"]["Rows"][
            1
        ]["Data"]
        count_val = int(summary_data[0]["VarCharValue"])
        city_count = int(summary_data[1]["VarCharValue"])
        asn_count = int(summary_data[2]["VarCharValue"])
        geo_version = summary_data[3].get("VarCharValue") if len(summary_data) > 3 else None
        if count_val == 0 or city_count == 0 or asn_count == 0:
            raise RuntimeError(
                "Refusing to promote empty geo_ranges snapshot "
                f"(total={count_val}, city={city_count}, asn={asn_count})"
            )

        staging_meta = glue.get_table(DatabaseName=curated_db, Name=staging_table)["Table"]
        try:
            existing_meta = glue.get_table(DatabaseName=curated_db, Name=target_table)["Table"]
        except glue.exceptions.EntityNotFoundException:
            existing_meta = None

        table_input = _build_glue_table_input(target_table, staging_meta, existing_meta)
        data_root = f"s3://{platform_bucket}/warehouse/{curated_db}/{target_table}_data/"
        old_location = (
            existing_meta.get("StorageDescriptor", {}).get("Location", "")
            if existing_meta is not None
            else ""
        )
        superseded_location = (
            existing_meta.get("Parameters", {}).get("sec_lake:previous_location", "")
            if existing_meta is not None
            else ""
        )
        if old_location and old_location.startswith(data_root) and old_location != staging_location:
            table_input["Parameters"]["sec_lake:previous_location"] = old_location
        else:
            table_input["Parameters"].pop("sec_lake:previous_location", None)

        if existing_meta is None:
            glue.create_table(DatabaseName=curated_db, TableInput=table_input)
        else:
            glue.update_table(DatabaseName=curated_db, TableInput=table_input)
        promoted = True

        # Keep the immediately superseded snapshot (old_location) as a one-generation grace buffer
        # and reclaim only the specific two-generations-old prefix tracked on the previous table
        # so concurrent builds can never delete each other's staging prefixes.
        if (
            superseded_location
            and superseded_location != staging_location
            and superseded_location != old_location
            and superseded_location.startswith(data_root)
        ):
            superseded_prefix = (
                superseded_location.removeprefix(f"s3://{platform_bucket}/").rstrip("/") + "/"
            )
            with contextlib.suppress(ClientError):
                paginator = s3.get_paginator("list_objects_v2")
                for obj_page in paginator.paginate(
                    Bucket=platform_bucket, Prefix=superseded_prefix
                ):
                    keys = [{"Key": obj["Key"]} for obj in obj_page.get("Contents", [])]
                    if keys:
                        s3.delete_objects(Bucket=platform_bucket, Delete={"Objects": keys})
    finally:
        with contextlib.suppress(ClientError):
            glue.delete_table(DatabaseName=curated_db, Name=staging_table)
        if not promoted:
            with contextlib.suppress(ClientError):
                paginator = s3.get_paginator("list_objects_v2")
                for page in paginator.paginate(Bucket=platform_bucket, Prefix=staging_prefix):
                    keys = [{"Key": obj["Key"]} for obj in page.get("Contents", [])]
                    if keys:
                        s3.delete_objects(Bucket=platform_bucket, Delete={"Objects": keys})

    for view_name in VIEW_MODEL_PATHS:
        view_sql = render_view_sql(
            view_name,
            staged_db=staged_db,
            curated_db=curated_db,
            geo_ranges_table=target_table,
        )
        _run_athena(
            athena,
            query=f"CREATE OR REPLACE VIEW {ident(curated_db)}.{ident(view_name)} AS {view_sql}",
            database=curated_db,
            workgroup=workgroup,
        )

    return {
        "curated_db": curated_db,
        "table": target_table,
        "rows": count_val,
        "geo_version": geo_version,
        "views": list(VIEW_MODEL_PATHS),
        "run_id": run_id,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build curated geo_ranges and enrichment views.")
    parser.add_argument("--env", default=os.environ.get("ENV", ""))
    parser.add_argument("--ingest-date", default=os.environ.get("INGEST_DATE") or None)
    parser.add_argument("--refresh-run-id", default=os.environ.get("REFRESH_RUN_ID") or None)
    parser.add_argument("--profile", default=os.environ.get("PROFILE") or None)
    args = parser.parse_args(argv)
    try:
        result = build_on_athena(
            args.env,
            ingest_date=args.ingest_date,
            refresh_run_id=args.refresh_run_id,
            profile=args.profile,
        )
        print(json.dumps(result, sort_keys=True))
        return 0
    except (OSError, ClientError, RuntimeError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"geo-enrichment build failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
