"""Renderer, DuckDB test helper, and Athena runner for transform/models/dim_principal.sql (#26)."""

# Identifiers are validated database/table names; bounded dates are validated YYYY-MM-DD strings.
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
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import boto3
import sqlglot
from botocore.config import Config
from botocore.exceptions import ClientError

from pipeline.merge_sql import ident, literal

ROOT = Path(__file__).resolve().parents[1]
TRANSFORM_DIR = ROOT / "transform"
MODEL_PATH = TRANSFORM_DIR / "models/dim_principal.sql"
TEST_PATH = TRANSFORM_DIR / "tests/assert_dim_principal_scd2_invariants.sql"
SCHEMA_PATH = ROOT / "ingestion/iam_snapshot/schema.json"
VALID_ENVS = frozenset({"security-live", "security-replay"})
IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
BUILT_AT_RE = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")
CONFIG_BLOCK_RE = re.compile(r"^(?:\s|\{%[\s\S]*?%\}|\{\{[\s\S]*?\}\})+")
IF_START_RE = re.compile(
    r"\{%-?\s*if\s+var\('start',\s*none\)\s+is\s+not\s+none\s*-?%\}(.*?)\{%-?\s*endif\s*-?%\}",
    re.DOTALL,
)
IF_END_RE = re.compile(
    r"\{%-?\s*if\s+var\('end',\s*none\)\s+is\s+not\s+none\s*-?%\}(.*?)\{%-?\s*endif\s*-?%\}",
    re.DOTALL,
)
IF_BUILT_AT_RE = re.compile(
    r"\{%-?\s*if\s+var\('built_at',\s*none\)\s+is\s+not\s+none\s*-?%\}(.*?)"
    r"\{%-?\s*else\s*-?%\}(.*?)\{%-?\s*endif\s*-?%\}",
    re.DOTALL,
)
ATHENA_TERMINAL = frozenset({"SUCCEEDED", "FAILED", "CANCELLED"})


def _validate_identifier(value: str, label: str) -> str:
    if not IDENTIFIER_RE.fullmatch(value):
        raise ValueError(f"Invalid {label}: {value!r}")
    return value


def validate_date(value: str, label: str = "date") -> str:
    if not DATE_RE.fullmatch(value):
        raise ValueError(f"{label} must be YYYY-MM-DD, got {value!r}")
    datetime.strptime(value, "%Y-%m-%d")
    return value


def canonical_or_window_table(start: str | None, end: str | None) -> str:
    """Protect canonical dim_principal from partial START or END bounded windows."""
    if start is None and end is None:
        return "dim_principal"
    start_tag = start.replace("-", "") if start is not None else "begin"
    end_tag = end.replace("-", "") if end is not None else "latest"
    return f"dim_principal__window_{start_tag}_{end_tag}"


def _render_conditional_block(pattern: re.Pattern[str], sql: str, body_index: int | None) -> str:
    def replace(match: re.Match[str]) -> str:
        if body_index is None:
            return ""
        return match.group(body_index)

    return pattern.sub(replace, sql)


def render_model_sql(
    *,
    landing_db: str = "sec_live_landing",
    start: str | None = None,
    end: str | None = None,
    built_at: str | None = None,
    run_id: str = "manual",
) -> str:
    """Render transform/models/dim_principal.sql into pure Trino SELECT SQL."""
    _validate_identifier(landing_db, "landing_db")
    if start is not None:
        validate_date(start, "start")
    if end is not None:
        validate_date(end, "end")
    if start is not None and end is not None and start > end:
        raise ValueError("start must not be after end")
    if built_at is not None and not BUILT_AT_RE.fullmatch(built_at):
        raise ValueError("built_at must be 'YYYY-MM-DD HH:MM:SS' UTC")

    sql = MODEL_PATH.read_text()
    sql = CONFIG_BLOCK_RE.sub("", sql, count=1)
    sql = sql.replace(
        "{{ source('landing', 'iam_inventory') }}", f"{ident(landing_db)}.{ident('iam_inventory')}"
    )
    sql = sql.replace("'{{ invocation_id }}'", literal(run_id))

    sql = _render_conditional_block(IF_START_RE, sql, 1 if start is not None else None)
    if start is not None:
        sql = sql.replace('{{ var("start") }}', start).replace("{{ var('start') }}", start)

    sql = _render_conditional_block(IF_END_RE, sql, 1 if end is not None else None)
    if end is not None:
        sql = sql.replace('{{ var("end") }}', end).replace("{{ var('end') }}", end)

    sql = _render_conditional_block(IF_BUILT_AT_RE, sql, 1 if built_at is not None else 2)
    if built_at is not None:
        sql = sql.replace('{{ var("built_at") }}', built_at).replace(
            "{{ var('built_at') }}", built_at
        )

    if "{{" in sql or "{%" in sql:
        raise ValueError("Unrendered Jinja template token remained in dim_principal.sql")
    return sql.strip()


def render_invariant_test_sql(
    *, curated_db: str = "sec_live_curated", table_name: str = "dim_principal"
) -> str:
    """Render transform/tests/assert_dim_principal_scd2_invariants.sql into pure Trino SQL."""
    _validate_identifier(curated_db, "curated_db")
    _validate_identifier(table_name, "table_name")
    sql = TEST_PATH.read_text()
    sql = sql.replace("{{ ref('dim_principal') }}", f"{ident(curated_db)}.{ident(table_name)}")
    if "{{" in sql or "{%" in sql:
        raise ValueError("Unrendered Jinja template token remained in invariant test SQL")
    return sql.strip()


def transpile_to_duckdb(trino_sql: str) -> str:
    """Transpile Trino SQL using the pinned sqlglot dialect."""
    return sqlglot.transpile(trino_sql, read="trino", write="duckdb")[0]


def _naive_utc(value: Any) -> Any:
    if value is None:
        return None
    if isinstance(value, str):
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is not None:
            parsed = parsed.astimezone(UTC).replace(tzinfo=None)
        return parsed
    if hasattr(value, "tzinfo") and value.tzinfo is not None:
        return value.astimezone(UTC).replace(tzinfo=None)
    return value


def load_snapshots_to_duckdb(
    connection: Any,
    snapshots: list[tuple[str, bytes]] | list[dict[str, Any]],
    *,
    schema: str = "sec_live_landing",
    table: str = "iam_inventory",
) -> None:
    """Create landing.iam_inventory in DuckDB and load gzip NDJSON blobs or row dicts."""
    _validate_identifier(schema, "schema")
    _validate_identifier(table, "table")
    duck_types = {
        "string": "VARCHAR",
        "timestamp": "TIMESTAMP",
        "int": "INTEGER",
        "boolean": "BOOLEAN",
        "array<string>": "VARCHAR[]",
    }
    schema_cols = json.loads(SCHEMA_PATH.read_text())
    ddl_cols = [*schema_cols, {"name": "ingest_date", "type": "string"}]
    col_defs = ", ".join(f'"{c["name"]}" {duck_types[c["type"]]}' for c in ddl_cols)
    connection.execute(f'CREATE SCHEMA IF NOT EXISTS "{schema}"')
    connection.execute(f'DROP TABLE IF EXISTS "{schema}"."{table}"')
    connection.execute(f'CREATE TABLE "{schema}"."{table}" ({col_defs})')

    rows: list[dict[str, Any]] = []
    for item in snapshots:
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
        return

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
        f'INSERT INTO "{schema}"."{table}" VALUES ({placeholders})',
        values,
    )


def check_invariants_on_duckdb(
    connection: Any,
    *,
    curated_schema: str = "sec_live_curated",
    table_name: str = "dim_principal",
) -> list[tuple[Any, ...]]:
    """Run the dbt singular invariant SQL in DuckDB and return violation rows."""
    trino_sql = render_invariant_test_sql(curated_db=curated_schema, table_name=table_name)
    duck_sql = transpile_to_duckdb(trino_sql)
    return connection.execute(duck_sql).fetchall()


def build_on_duckdb(
    connection: Any,
    *,
    landing_schema: str = "sec_live_landing",
    curated_schema: str = "sec_live_curated",
    target_table: str | None = None,
    start: str | None = None,
    end: str | None = None,
    built_at: str | None = None,
    run_id: str = "duckdb-test",
    verify_invariants: bool = True,
) -> list[dict[str, Any]]:
    """Execute dim_principal.sql in DuckDB and return materialized rows as dicts."""
    _validate_identifier(curated_schema, "curated_schema")
    resolved_table = _validate_identifier(
        target_table or canonical_or_window_table(start, end),
        "target_table",
    )
    if (start is not None or end is not None) and resolved_table == "dim_principal":
        raise ValueError("Bounded START/END builds must not overwrite canonical dim_principal")
    select_sql = render_model_sql(
        landing_db=landing_schema,
        start=start,
        end=end,
        built_at=built_at,
        run_id=run_id,
    )
    duck_select = transpile_to_duckdb(select_sql)
    connection.execute(f'CREATE SCHEMA IF NOT EXISTS "{curated_schema}"')
    connection.execute(
        f'CREATE OR REPLACE TABLE "{curated_schema}"."{resolved_table}" AS {duck_select}'
    )

    if verify_invariants:
        violations = check_invariants_on_duckdb(
            connection, curated_schema=curated_schema, table_name=resolved_table
        )
        if violations:
            raise AssertionError(f"dim_principal SCD2 invariants failed: {violations}")

    cursor = connection.execute(f'SELECT * FROM "{curated_schema}"."{resolved_table}"')
    cols = [desc[0] for desc in cursor.description]
    return [dict(zip(cols, row, strict=True)) for row in cursor.fetchall()]


def _run_athena(athena: Any, *, query: str, database: str, workgroup: str) -> str:
    qid = athena.start_query_execution(
        QueryString=query,
        QueryExecutionContext={"Database": database},
        WorkGroup=workgroup,
    )["QueryExecutionId"]
    while True:
        execution = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]
        state = execution["Status"]["State"]
        if state in ATHENA_TERMINAL:
            if state != "SUCCEEDED":
                reason = execution["Status"].get("StateChangeReason", state)
                raise RuntimeError(f"Athena query failed ({state}): {reason}")
            return qid
        time.sleep(0.5)


def _build_glue_table_input(
    target_table: str,
    staging_meta: dict[str, Any],
    existing_meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Assemble Glue TableInput pointing atomically to the validated Iceberg snapshot."""
    base = existing_meta or staging_meta
    table_input: dict[str, Any] = {
        "Name": target_table,
        "StorageDescriptor": staging_meta["StorageDescriptor"],
        "PartitionKeys": staging_meta.get("PartitionKeys", []),
        "TableType": base.get("TableType", "EXTERNAL_TABLE"),
        "Parameters": dict(staging_meta.get("Parameters", {})),
    }
    for optional_key in ("Description", "Owner", "Retention"):
        if optional_key in base and base[optional_key] is not None:
            table_input[optional_key] = base[optional_key]
    return table_input


def build_on_athena(
    env: str,
    *,
    start: str | None = None,
    end: str | None = None,
    target_table: str | None = None,
    profile: str | None = None,
    run: Any = subprocess.run,
    clients: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build curated dim_principal (or a bounded window table) atomically on real Athena."""
    if env not in VALID_ENVS:
        raise ValueError("set ENV=security-live or ENV=security-replay")
    if start is not None:
        validate_date(start, "start")
    if end is not None:
        validate_date(end, "end")
    if start is not None and end is not None and start > end:
        raise ValueError("start must not be after end")

    resolved_table = _validate_identifier(
        target_table or canonical_or_window_table(start, end),
        "target_table",
    )
    if (start is not None or end is not None) and resolved_table == "dim_principal":
        raise ValueError("Bounded START/END builds must not overwrite canonical dim_principal")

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
            read_timeout=30,
        )
        athena = session.client("athena", region_name="us-east-1", config=aws_cfg)
        glue = session.client("glue", region_name="us-east-1", config=aws_cfg)
        s3 = session.client("s3", region_name="us-east-1", config=aws_cfg)

    run_id = uuid.uuid4().hex
    built_at = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S")
    select_sql = render_model_sql(
        landing_db=landing_db,
        start=start,
        end=end,
        built_at=built_at,
        run_id=run_id,
    )
    staging_table = f"{resolved_table}__build_{run_id[:12]}"
    staging_prefix = f"warehouse/{curated_db}/{resolved_table}_data/{run_id}/"
    staging_location = (
        f"s3://{platform_bucket}/warehouse/{curated_db}/{resolved_table}_data/{run_id}"
    )
    promoted = False

    _run_athena(
        athena,
        query=(
            f"CREATE TABLE {ident(curated_db)}.{ident(staging_table)} "
            f"WITH (table_type='ICEBERG', location={literal(staging_location)}, "
            f"is_external=false, format='PARQUET', write_compression='ZSTD') AS {select_sql}"
        ),
        database=curated_db,
        workgroup=workgroup,
    )
    try:
        inv_qid = _run_athena(
            athena,
            query=render_invariant_test_sql(curated_db=curated_db, table_name=staging_table),
            database=curated_db,
            workgroup=workgroup,
        )
        rows = athena.get_query_results(QueryExecutionId=inv_qid)["ResultSet"]["Rows"]
        if len(rows) > 1:
            raise RuntimeError(f"SCD2 invariant check returned {len(rows) - 1} violation row(s)")

        staging_meta = glue.get_table(DatabaseName=curated_db, Name=staging_table)["Table"]
        try:
            existing_meta = glue.get_table(DatabaseName=curated_db, Name=resolved_table)["Table"]
        except glue.exceptions.EntityNotFoundException:
            existing_meta = None

        table_input = _build_glue_table_input(resolved_table, staging_meta, existing_meta)
        old_location = (
            existing_meta.get("StorageDescriptor", {}).get("Location", "")
            if existing_meta is not None
            else ""
        )
        if existing_meta is None:
            glue.create_table(DatabaseName=curated_db, TableInput=table_input)
        else:
            glue.update_table(DatabaseName=curated_db, TableInput=table_input)
        promoted = True

        cnt_qid = _run_athena(
            athena,
            query=f"SELECT count(*) FROM {ident(curated_db)}.{ident(resolved_table)}",
            database=curated_db,
            workgroup=workgroup,
        )
        count_val = int(
            athena.get_query_results(QueryExecutionId=cnt_qid)["ResultSet"]["Rows"][1]["Data"][0][
                "VarCharValue"
            ]
        )
        # Reclaim only superseded <resolved_table>_data/<prior_run>/ objects after promotion.
        data_root = f"s3://{platform_bucket}/warehouse/{curated_db}/{resolved_table}_data/"
        if old_location and old_location != staging_location and old_location.startswith(data_root):
            old_prefix = old_location.removeprefix(f"s3://{platform_bucket}/").rstrip("/") + "/"
            with contextlib.suppress(ClientError):
                paginator = s3.get_paginator("list_objects_v2")
                for page in paginator.paginate(Bucket=platform_bucket, Prefix=old_prefix):
                    keys = [{"Key": obj["Key"]} for obj in page.get("Contents", [])]
                    if keys:
                        s3.delete_objects(Bucket=platform_bucket, Delete={"Objects": keys})
    finally:
        # Remove only the temporary Glue catalog alias; never DROP TABLE over promoted data.
        with contextlib.suppress(ClientError):
            glue.delete_table(DatabaseName=curated_db, Name=staging_table)
        if not promoted:
            with contextlib.suppress(ClientError):
                paginator = s3.get_paginator("list_objects_v2")
                for page in paginator.paginate(Bucket=platform_bucket, Prefix=staging_prefix):
                    keys = [{"Key": obj["Key"]} for obj in page.get("Contents", [])]
                    if keys:
                        s3.delete_objects(Bucket=platform_bucket, Delete={"Objects": keys})

    return {"curated_db": curated_db, "table": resolved_table, "rows": count_val, "run_id": run_id}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build dim_principal from archived IAM snapshots.")
    parser.add_argument("--env", default=os.environ.get("ENV", ""))
    parser.add_argument("--start", default=os.environ.get("START") or None)
    parser.add_argument("--end", default=os.environ.get("END") or None)
    parser.add_argument("--profile", default=os.environ.get("PROFILE") or None)
    args = parser.parse_args(argv)
    try:
        result = build_on_athena(
            args.env,
            start=args.start,
            end=args.end,
            profile=args.profile,
        )
        print(json.dumps(result, sort_keys=True))
        return 0
    except (OSError, ClientError, RuntimeError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"dim-principal build failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
