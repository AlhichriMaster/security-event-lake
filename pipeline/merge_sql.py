"""Deterministic Athena SQL; identifiers are configuration, values are escaped."""

# Identifiers and literals are quoted here; predicates come only from parsed datetimes.
# Athena MERGE/DDL does not support binding identifiers or timestamp literals.
# ruff: noqa: S608

import json
from datetime import timedelta
from pathlib import Path

SCHEMAS = json.loads(
    (Path(__file__).resolve().parents[1] / "ingestion/normaliser/schemas.json").read_text()
)
KEYS = {
    "api_activity": ("event_uid",),
    "authentication": ("event_uid",),
    "detection_finding": ("finding_id", "updated_at"),
}


def ident(value):
    return '"' + value.replace('"', '""') + '"'


def literal(value):
    return "'" + str(value).replace("'", "''") + "'"


def timestamp(value):
    if hasattr(value, "strftime"):
        value = value.strftime("%Y-%m-%d %H:%M:%S.%f")
    return f"CAST(TIMESTAMP {literal(value)} AS timestamp(6))"


def table(db, name):
    return f"{ident(db)}.{ident(name)}"


def window_predicate(start, end):
    """Inclusive arrival hours, grouped by day to keep projected scans compact."""
    day = start.replace(hour=0, minute=0, second=0, microsecond=0)
    predicates = []
    while day.date() <= end.date():
        first = start.hour if day.date() == start.date() else 0
        last = end.hour if day.date() == end.date() else 23
        predicates.append(
            f"(arrival_date = '{day:%Y-%m-%d}' "
            f"AND arrival_hour BETWEEN '{first:02d}' AND '{last:02d}')"
        )
        day += timedelta(days=1)
    return "(" + " OR ".join(predicates) + ")"


def landing_predicate(predicate, cycle):
    # Event Parquet and JSON receipts both expose timestamp columns in Glue.
    return f'{predicate} AND "_ingested_at" <= {timestamp(cycle)}'


def source(db, name, predicate, cycle):
    return f"SELECT * FROM {table(db, name)} WHERE {landing_predicate(predicate, cycle)}"


def bounds_sql(db, name, predicate, cycle):
    return (
        "SELECT count(*) AS rows_in, min(event_time) AS min_time, "
        f"max(event_time) AS max_time FROM ({source(db, name, predicate, cycle)})"
    )


def target_bounds(minimum, maximum):
    return (
        f"target.event_time BETWEEN {timestamp(minimum)} AND {timestamp(maximum)}"
        if minimum is not None and maximum is not None
        else "FALSE"
    )


def merge_sql(landing, staged, name, predicate, minimum, maximum, cycle):
    columns = [field["name"] for field in SCHEMAS[name]]
    values = [
        f"CAST(source.{ident(f['name'])} AS timestamp(6))"
        if f["type"] == "timestamp"
        else f"source.{ident(f['name'])}"
        for f in SCHEMAS[name]
    ]
    keys = ", ".join(ident(key) for key in KEYS[name])
    match = " AND ".join(f"target.{ident(k)} = source.{ident(k)}" for k in KEYS[name])
    # A source consisting entirely of null times still inserts and fails the
    # blocking null check. Never silently drop invalid rows at the bounds step.
    pruning = target_bounds(minimum, maximum)
    return f"""MERGE INTO {table(staged, name)} AS target
USING (
  SELECT {", ".join(ident(c) for c in columns)}
  FROM (
    SELECT *, row_number() OVER (
      PARTITION BY {keys} ORDER BY "_ingested_at", "_source_file"
    ) AS rn
    FROM {table(landing, name)}
    WHERE {landing_predicate(predicate, cycle)}
  ) deduplicated
  WHERE rn = 1
) AS source
ON {match}
  AND {pruning}
WHEN NOT MATCHED THEN INSERT (
  {", ".join(ident(c) for c in [*columns, "_staged_at"])}
) VALUES (
  {", ".join([*values, timestamp(cycle)])}
)"""


def checks_sql(landing, staged, name, predicate, minimum, maximum, cycle):
    window = source(landing, name, predicate, cycle)
    cutoff_predicate = landing_predicate(predicate, cycle)
    target = table(staged, name)
    touched = (
        f"CAST(event_time AS date) IN (SELECT DISTINCT CAST(event_time AS date) FROM ({window}))"
    )
    null_columns = tuple(dict.fromkeys((*KEYS[name], "event_uid", "event_time")))
    nulls = " OR ".join(f"{ident(k)} IS NULL" for k in null_columns)
    keys = ", ".join(ident(k) for k in KEYS[name])
    match = " AND ".join(f"target.{ident(k)} = source.{ident(k)}" for k in KEYS[name])
    return {
        "null_keys": f"""SELECT count(*) AS violations FROM {target}
WHERE ("_staged_at" = {timestamp(cycle)} OR {touched})
  AND ({nulls})""",
        "unique_keys": f"""SELECT count(*) AS violations FROM (
  SELECT {keys} FROM {target}
  WHERE {touched}
  GROUP BY {keys} HAVING count(*) > 1
) duplicates""",
        # Match the hash in the file basename, not source_file alone: different
        # versions/ETags of the same raw key must not share a reconciliation count.
        # Retries reuse the hash, but each arrival partition has its own receipt.
        "receipts": f"""WITH receipts AS (
  SELECT arrival_date, arrival_hour, object_hash, source_file,
    element_at(rows_per_table, '{name}') AS expected
  FROM {table(landing, "receipts")} WHERE {cutoff_predicate}
), landed AS (
  SELECT arrival_date, arrival_hour,
    regexp_extract("$path", '/([0-9a-f]{{64}})[.]parquet$', 1) AS object_hash,
    "_source_file" AS source_file, count(*) AS actual
  FROM {table(landing, name)} WHERE {cutoff_predicate}
  GROUP BY 1, 2, 3, 4
)
SELECT count(*) AS violations,
  coalesce(sum(receipts.expected), 0) AS expected,
  coalesce(sum(coalesce(landed.actual, 0)), 0) AS actual
FROM receipts LEFT JOIN landed
  ON receipts.arrival_date = landed.arrival_date AND receipts.arrival_hour = landed.arrival_hour
  AND receipts.object_hash = landed.object_hash AND receipts.source_file = landed.source_file
WHERE receipts.expected IS NULL OR receipts.expected <> coalesce(landed.actual, 0)""",
        "coverage": f"""SELECT count(*) AS violations FROM (
  SELECT DISTINCT {keys} FROM ({window})
) source
WHERE NOT EXISTS (SELECT 1 FROM {target} target WHERE {match}
  AND {target_bounds(minimum, maximum)})""",
    }


def inserted_sql(staged, name, cycle):
    return (
        f"SELECT count(*) AS rows_out FROM {table(staged, name)} "
        f'WHERE "_staged_at" = {timestamp(cycle)}'
    )


def run_log_sql(config, run_id, cycle, finished, window, status, counts, error):
    db, name = config.run_log_table.split(".")
    columns = (
        "run_id, job, step, status, started_at, finished_at, window_start, window_end, "
        "rows_in, rows_out, bytes_scanned, duration_ms, error"
    )
    values = [
        literal(run_id),
        "'cycle'",
        "'merge'",
        literal(status),
        timestamp(cycle),
        timestamp(finished),
        timestamp(window.start),
        timestamp(window.end),
        str(counts["rows_in"]),
        str(counts["rows_out"]),
        str(counts["bytes_scanned"]),
        str(counts["duration_ms"]),
        "NULL" if error is None else literal(error),
    ]
    return f"INSERT INTO {table(db, name)} ({columns}) VALUES ({', '.join(values)})"
