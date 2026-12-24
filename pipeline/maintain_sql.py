"""Iceberg maintenance statements for Athena Engine 3."""

import re
from dataclasses import asdict, dataclass

from pipeline.merge_sql import table


@dataclass(frozen=True)
class RetentionPolicy:
    vacuum_max_snapshot_age_seconds: int
    vacuum_min_snapshots_to_keep: int
    vacuum_max_metadata_files_to_keep: int
    optimize_rewrite_data_file_threshold: int
    optimize_rewrite_delete_file_threshold: int

    def __post_init__(self):
        for key, value in asdict(self).items():
            if type(value) is not int or value < 1 or (key.startswith("optimize_") and value >= 50):
                raise ValueError(f"invalid {key}: {value!r}")


def _bare_table(qualified_table):
    if not re.fullmatch(r"[A-Za-z_]\w*\.[A-Za-z_]\w*", qualified_table, re.ASCII):
        raise ValueError(f"invalid qualified table: {qualified_table!r}")
    return qualified_table


def _table(qualified_table, suffix=""):
    db, name = _bare_table(qualified_table).split(".")
    return table(db, name + suffix)


def set_properties_sql(qualified_table: str, policy: RetentionPolicy) -> str:
    properties = ", ".join(f"'{k}' = '{v}'" for k, v in asdict(policy).items())
    # Athena uses Hive identifier quoting for ALTER TABLE.
    target = _table(qualified_table).replace('"', "`")
    return f"ALTER TABLE {target} SET TBLPROPERTIES ({properties})"


def optimize_sql(qualified_table: str) -> str:
    # Athena Engine 3 requires unquoted db.table (rejects double quotes; backticks are literal).
    return f"OPTIMIZE {_bare_table(qualified_table)} REWRITE DATA USING BIN_PACK"


def vacuum_sql(qualified_table: str) -> str:
    # Athena Engine 3 requires unquoted db.table (rejects double quotes; backticks are literal).
    return f"VACUUM {_bare_table(qualified_table)}"


def files_stats_sql(qualified_table: str) -> str:
    return f"""SELECT count_if(content = 0) AS data_file_count,
 count_if(content <> 0) AS delete_file_count,
 coalesce(sum(file_size_in_bytes), 0) AS total_file_bytes,
 coalesce(avg(file_size_in_bytes), 0) AS avg_file_bytes,
 coalesce(min(file_size_in_bytes), 0) AS min_file_bytes,
 coalesce(max(file_size_in_bytes), 0) AS max_file_bytes,
 count_if(content = 0 AND file_size_in_bytes < 1048576) AS small_file_count,
 coalesce(sum(CASE WHEN content = 0 THEN record_count ELSE 0 END), 0) AS record_count
FROM {_table(qualified_table, "$files")}"""  # noqa: S608


def snapshots_stats_sql(qualified_table: str) -> str:
    return f"""SELECT count(*) AS snapshot_count,
 cast(min(committed_at) as varchar), cast(max(committed_at) as varchar)
FROM {_table(qualified_table, "$snapshots")}"""  # noqa: S608
