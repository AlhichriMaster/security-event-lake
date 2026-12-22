"""DuckDB SQL execution tests and end-to-end baseline gating tests for obs_* models (#33)."""

from __future__ import annotations

import json
from datetime import date, datetime
from pathlib import Path
from types import SimpleNamespace

import duckdb
import jinja2
import pytest
import sqlglot
import yaml
from test_detect import FakeAthena as DetectFakeAthena
from test_detect import FakeSNS
from test_rules import DUCKDB_TYPES, naive

from pipeline import detect, merge
from tools import geo_enrichment
from tools import rule_fixtures as fixtures
from transform import handler as dbt_handler

ROOT = Path(__file__).resolve().parents[1]
MODELS_DIR = ROOT / "transform/models"
TESTS_DIR = ROOT / "transform/tests"


def _render_dbt_sql(
    path: Path,
    *,
    is_incremental: bool = False,
    dbt_vars: dict | None = None,
    invocation_id: str = "test-inv-1",
) -> tuple[str, dict]:
    """Render a dbt model/test Jinja template offline and capture its config() dict."""
    captured: dict = {}
    values = {
        "staged_database": "staged",
        "curated_database": "curated",
        "start": None,
        "end": None,
        "built_at": "2026-12-16 05:00:00",
        "obs_touched_dates": None,
        "obs_staged_cutoff": None,
        **(dbt_vars or {}),
    }

    env = jinja2.Environment(
        autoescape=False,  # noqa: S701 -- SQL template rendering in offline test
        extensions=["jinja2.ext.do"],
        undefined=jinja2.StrictUndefined,
    )

    def _config(**kwargs):
        captured.update(kwargs)
        return ""

    def _source(schema, name):
        return f'"{schema}"."{name}"'

    def _ref(name):
        return f'"curated"."{name}"'

    env.globals.update(
        var=lambda name, default=None: values.get(name, default),
        config=_config,
        source=_source,
        ref=_ref,
        this='"curated"."obs_table"',
        is_incremental=lambda: is_incremental,
        should_full_refresh=lambda: False,
        invocation_id=invocation_id,
        delete_obs_partitions=lambda *_args: "",
    )
    rendered = env.from_string(path.read_text(encoding="utf-8")).render()
    return rendered, captured


def _transpile(sql: str) -> str:
    return sqlglot.transpile(sql, read="trino", write="duckdb")[0]


def _setup_duckdb_with_events(api_events: list[dict], geo_entries: list[dict] | None = None):
    con = duckdb.connect()
    con.execute('CREATE SCHEMA "staged"')
    con.execute('CREATE SCHEMA "curated"')

    api_cols = fixtures.STAGED["api_activity"]
    col_def = ", ".join(f'"{c["name"]}" {DUCKDB_TYPES[c["type"]]}' for c in api_cols)
    con.execute(f'CREATE TABLE "staged"."api_activity" ({col_def})')

    if api_events:
        names = [c["name"] for c in api_cols]
        marks = ", ".join("?" for _ in names)
        con.executemany(
            f'INSERT INTO "staged"."api_activity" VALUES ({marks})',  # noqa: S608
            [[naive(row.get(col)) for col in names] for row in api_events],
        )

    geo_cols = fixtures.GEO_RANGES_COLUMNS
    geo_def = ", ".join(f'"{c["name"]}" {DUCKDB_TYPES[c["type"]]}' for c in geo_cols)
    con.execute(f'CREATE TABLE "curated"."geo_ranges" ({geo_def})')
    staged = fixtures.Staged()
    if geo_entries:
        staged.stage_geo(geo_entries)
        geo_names = [c["name"] for c in geo_cols]
        marks = ", ".join("?" for _ in geo_names)
        con.executemany(
            f'INSERT INTO "curated"."geo_ranges" VALUES ({marks})',  # noqa: S608
            [[naive(row.get(col)) for col in geo_names] for row in staged.geo_ranges],
        )

    view_sql = _transpile(
        geo_enrichment.render_view_sql("v_api_activity", staged_db="staged", curated_db="curated")
    )
    con.execute(f'CREATE OR REPLACE VIEW "curated"."v_api_activity" AS {view_sql}')
    return con


def _apply_partition_replace(
    con: duckdb.DuckDBPyConnection,
    table_name: str,
    src_sql: str,
    *,
    touched_dates: list[str] | None = None,
    start: str | None = None,
    end: str | None = None,
) -> None:
    """Emulate pre_hook whole-partition DELETE + append for dbt-athena Iceberg tables."""
    con.execute(f'CREATE OR REPLACE TEMP TABLE "_src_{table_name}" AS {_transpile(src_sql)}')  # noqa: S608
    if touched_dates == []:
        return
    if start is not None or end is not None:
        preds = []
        if start is not None:
            preds.append(f"obs_date >= DATE '{start}'")
        if end is not None:
            preds.append(f"obs_date <= DATE '{end}'")
        con.execute(f'DELETE FROM "curated"."{table_name}" WHERE {" AND ".join(preds)}')  # noqa: S608
    elif touched_dates:
        date_lits = ", ".join(f"DATE '{d}'" for d in sorted(touched_dates))
        con.execute(f'DELETE FROM "curated"."{table_name}" WHERE obs_date IN ({date_lits})')  # noqa: S608
    cols = [r[0] for r in con.execute(f'DESCRIBE "curated"."{table_name}"').fetchall()]
    quoted_cols = ", ".join(f'"{c}"' for c in cols)
    con.execute(
        f'INSERT INTO "curated"."{table_name}" ({quoted_cols}) '  # noqa: S608
        f'SELECT {quoted_cols} FROM "_src_{table_name}"'
    )


def _api_event(
    uid: str,
    event_time: str,
    staged_at: str,
    *,
    account_id: str | None = "111111111111",
    principal_key: str | None = "arn:aws:iam::111111111111:user/alice",
    event_source: str = "sts.amazonaws.com",
    event_name: str = "GetCallerIdentity",
    access_key_id: str | None = "AKIAEXAMPLE00001",
    src_ip: str | None = "198.51.100.10",
    error_code: str | None = None,
) -> dict:
    return {
        "event_uid": uid,
        "event_time": datetime.fromisoformat(event_time.replace("Z", "+00:00")),
        "account_id": account_id,
        "principal_key": principal_key,
        "event_source": event_source,
        "event_name": event_name,
        "access_key_id": access_key_id,
        "src_ip": src_ip,
        "error_code": error_code,
        "_staged_at": datetime.fromisoformat(staged_at.replace("Z", "+00:00")),
    }


def _geo_fixtures() -> list[dict]:
    return [
        {
            "network": "198.51.100.0/24",
            "geo_country": "US",
            "geo_city": "New York",
            "geo_lat": 40.7128,
            "geo_lon": -74.0060,
            "asn": 64512,
            "asn_org": "Example NY Net",
            "geo_version": "city=20261215;asn=20261215",
        },
        {
            "network": "203.0.113.0/24",
            "geo_country": "CA",
            "geo_city": "Toronto",
            "geo_lat": 43.6532,
            "geo_lon": -79.3832,
            "asn": 64513,
            "asn_org": "Example TO Net",
            "geo_version": "city=20261215;asn=20261215",
        },
    ]


def _render_delete_macro(
    *,
    is_incremental: bool,
    start_var: str | None = None,
    end_var: str | None = None,
    touched: list[str] | None = None,
) -> str:
    env = jinja2.Environment(
        autoescape=False,  # noqa: S701 -- SQL template rendering in offline test
        extensions=["jinja2.ext.do"],
        undefined=jinja2.StrictUndefined,
    )
    env.globals.update(
        execute=True,
        is_incremental=lambda: is_incremental,
        should_full_refresh=lambda: False,
        this='"curated"."obs_table"',
    )
    macro_src = (ROOT / "transform/macros/delete_obs_partitions.sql").read_text(encoding="utf-8")
    tpl = env.from_string(macro_src + "{{ delete_obs_partitions(start_v, end_v, touched_v) }}")
    return tpl.render(start_v=start_var, end_v=end_var, touched_v=touched).strip()


def test_delete_obs_partitions_macro_covers_all_paths():
    assert _render_delete_macro(is_incremental=False) == ""
    assert _render_delete_macro(is_incremental=True, touched=[]) == ""
    assert _render_delete_macro(is_incremental=True, touched=None) == (
        'DELETE FROM "curated"."obs_table"'
    )
    assert _render_delete_macro(is_incremental=True, touched=["2026-12-15", "2026-12-13"]) == (
        'DELETE FROM "curated"."obs_table" '
        "WHERE obs_date IN (DATE '2026-12-13', DATE '2026-12-15')"
    )
    assert _render_delete_macro(
        is_incremental=True, start_var="2026-12-10", end_var="2026-12-12"
    ) == (
        'DELETE FROM "curated"."obs_table" '
        "WHERE obs_date >= DATE '2026-12-10' AND obs_date <= DATE '2026-12-12'"
    )


def test_obs_models_initial_touched_day_empty_and_bounded_builds_in_duckdb():
    events = [
        # Day 1 (2026-12-13): two calls (1 ok, 1 error) on US / AS64512.
        _api_event("e1", "2026-12-13T08:00:00Z", "2026-12-13T08:05:00Z"),
        _api_event("e2", "2026-12-13T09:00:00Z", "2026-12-13T09:05:00Z", error_code="AccessDenied"),
        # Day 2 (2026-12-14): IPv4 call + IPv6 call (D6 skipped in obs_key_location_daily).
        _api_event(
            "e3",
            "2026-12-14T10:00:00Z",
            "2026-12-14T10:05:00Z",
            src_ip="203.0.113.10",
            event_source="s3.amazonaws.com",
            event_name="ListBuckets",
        ),
        _api_event(
            "e4",
            "2026-12-14T11:00:00Z",
            "2026-12-14T11:05:00Z",
            src_ip="2001:db8::1",
            event_source="ec2.amazonaws.com",
            event_name="DescribeInstances",
        ),
        # Skipped rows: null account_id, null principal_key, null access_key_id.
        _api_event("e-no-acct", "2026-12-14T12:00:00Z", "2026-12-14T12:05:00Z", account_id=None),
        _api_event("e-no-pk", "2026-12-14T12:01:00Z", "2026-12-14T12:05:00Z", principal_key=None),
        _api_event("e-no-key", "2026-12-14T12:02:00Z", "2026-12-14T12:05:00Z", access_key_id=None),
        # Staged AFTER cutoff -> excluded from initial build.
        _api_event(
            "e-future-staged",
            "2026-12-13T18:00:00Z",
            "2026-12-15T06:00:00Z",
        ),
    ]
    con = _setup_duckdb_with_events(events, _geo_fixtures())

    # 1. Initial full build up to cutoff 2026-12-15 05:00:00.
    cutoff = "2026-12-15 05:00:00.000000"
    p_sql, p_cfg = _render_dbt_sql(
        MODELS_DIR / "obs_principal_operation_daily.sql",
        is_incremental=False,
        dbt_vars={"obs_staged_cutoff": cutoff},
        invocation_id="inv-init",
    )
    k_sql, k_cfg = _render_dbt_sql(
        MODELS_DIR / "obs_key_location_daily.sql",
        is_incremental=False,
        dbt_vars={"obs_staged_cutoff": cutoff},
        invocation_id="inv-init",
    )
    assert p_cfg["incremental_strategy"] == "append"
    assert k_cfg["incremental_strategy"] == "append"
    assert "delete_obs_partitions" in p_cfg["pre_hook"]
    assert "delete_obs_partitions" in k_cfg["pre_hook"]
    con.execute(f'CREATE TABLE "curated"."obs_principal_operation_daily" AS {_transpile(p_sql)}')
    con.execute(f'CREATE TABLE "curated"."obs_key_location_daily" AS {_transpile(k_sql)}')

    p_rows = {
        (r[0], r[3], r[4]): (r[5], r[6], r[12], r[13])
        for r in con.execute('SELECT * FROM "curated"."obs_principal_operation_daily"').fetchall()
    }
    assert p_rows[(date(2026, 12, 13), "sts.amazonaws.com", "GetCallerIdentity")] == (
        2,
        1,
        date(2026, 12, 13),
        date(2026, 12, 14),
    )
    assert p_rows[(date(2026, 12, 14), "s3.amazonaws.com", "ListBuckets")][:2] == (1, 1)
    assert p_rows[(date(2026, 12, 14), "ec2.amazonaws.com", "DescribeInstances")][:2] == (1, 1)
    # e-no-key still counts in obs_principal_operation_daily
    assert p_rows[(date(2026, 12, 14), "sts.amazonaws.com", "GetCallerIdentity")][:2] == (1, 1)

    k_rows = {
        (r[0], r[3], r[4]): r[5]
        for r in con.execute('SELECT * FROM "curated"."obs_key_location_daily"').fetchall()
    }
    # Independent country & asn rows; IPv6 e4 excluded (D6); e-no-pk still counts.
    assert k_rows == {
        (date(2026, 12, 13), "country", "US"): 2,
        (date(2026, 12, 13), "asn", "64512"): 2,
        (date(2026, 12, 14), "country", "CA"): 1,
        (date(2026, 12, 14), "asn", "64513"): 1,
        (date(2026, 12, 14), "country", "US"): 1,
        (date(2026, 12, 14), "asn", "64512"): 1,
    }

    # Both singular invariant SQL tests must return 0 rows.
    for test_file in (
        "assert_obs_principal_operation_daily_invariants.sql",
        "assert_obs_key_location_daily_invariants.sql",
    ):
        t_sql, _ = _render_dbt_sql(TESTS_DIR / test_file)
        assert con.execute(_transpile(t_sql)).fetchall() == [], test_file

    # 2. Incremental touched-day rebuild: e-future-staged (2026-12-13) + new day 2026-12-15.
    con.execute(
        'INSERT INTO "staged"."api_activity" (event_uid, event_time, account_id, principal_key, '
        "event_source, event_name, access_key_id, src_ip, error_code, _staged_at) VALUES "
        "('e-day15', TIMESTAMP '2026-12-15 07:00:00', '111111111111', "
        "'arn:aws:iam::111111111111:user/alice', 'iam.amazonaws.com', 'ListUsers', "
        "'AKIAEXAMPLE00001', '203.0.113.20', NULL, TIMESTAMP '2026-12-15 07:05:00')"
    )
    inc_vars = {
        "obs_touched_dates": ["2026-12-15", "2026-12-13"],
        "obs_staged_cutoff": "2026-12-16 05:00:00.000000",
    }
    p_inc, _ = _render_dbt_sql(
        MODELS_DIR / "obs_principal_operation_daily.sql",
        is_incremental=True,
        dbt_vars=inc_vars,
        invocation_id="inv-inc",
    )
    k_inc, _ = _render_dbt_sql(
        MODELS_DIR / "obs_key_location_daily.sql",
        is_incremental=True,
        dbt_vars=inc_vars,
        invocation_id="inv-inc",
    )
    _apply_partition_replace(
        con,
        "obs_principal_operation_daily",
        p_inc,
        touched_dates=inc_vars["obs_touched_dates"],
    )
    _apply_partition_replace(
        con,
        "obs_key_location_daily",
        k_inc,
        touched_dates=inc_vars["obs_touched_dates"],
    )

    # Day 13 updated (2 -> 3), Day 14 untouched (still inv-init), Day 15 added (1).
    p_after = {
        (r[0], r[3], r[4]): (r[5], r[6], r[10])
        for r in con.execute('SELECT * FROM "curated"."obs_principal_operation_daily"').fetchall()
    }
    assert p_after[(date(2026, 12, 13), "sts.amazonaws.com", "GetCallerIdentity")] == (
        3,
        2,
        "inv-inc",
    )
    assert p_after[(date(2026, 12, 14), "s3.amazonaws.com", "ListBuckets")] == (1, 1, "inv-init")
    assert p_after[(date(2026, 12, 15), "iam.amazonaws.com", "ListUsers")] == (1, 1, "inv-inc")

    k_after = {
        (r[0], r[3], r[4]): (r[5], r[10])
        for r in con.execute('SELECT * FROM "curated"."obs_key_location_daily"').fetchall()
    }
    assert k_after[(date(2026, 12, 13), "country", "US")] == (3, "inv-inc")
    assert k_after[(date(2026, 12, 14), "country", "CA")] == (1, "inv-init")
    assert k_after[(date(2026, 12, 15), "asn", "64513")] == (1, "inv-inc")

    # 2b. GeoLite refresh moves 198.51.100.0/24 from US/64512 -> CA/64599 on touched day 2026-12-13.
    # Whole-partition replace must remove the stale US/64512 rows so day 13 is NOT double-counted.
    con.execute(
        "UPDATE \"curated\".\"geo_ranges\" SET geo_country = 'CA', geo_version = 'city=v2;asn=v2' "
        "WHERE range_kind = 'city' AND network = '198.51.100.0/24'"
    )
    con.execute(
        'UPDATE "curated"."geo_ranges" SET asn = 64599, geo_version = \'city=v2;asn=v2\' '
        "WHERE range_kind = 'asn' AND network = '198.51.100.0/24'"
    )
    geo_inc, _ = _render_dbt_sql(
        MODELS_DIR / "obs_key_location_daily.sql",
        is_incremental=True,
        dbt_vars={
            "obs_touched_dates": ["2026-12-13"],
            "obs_staged_cutoff": "2026-12-16 05:00:00.000000",
        },
        invocation_id="inv-geo-v2",
    )
    _apply_partition_replace(con, "obs_key_location_daily", geo_inc, touched_dates=["2026-12-13"])
    day13_k = {
        (r[3], r[4]): r[5]
        for r in con.execute(
            'SELECT * FROM "curated"."obs_key_location_daily" WHERE obs_date = DATE \'2026-12-13\''
        ).fetchall()
    }
    assert day13_k == {("country", "CA"): 3, ("asn", "64599"): 3}

    # 3. Empty obs_touched_dates=[] must produce a safe 1 = 0 no-op without invalid IN ().
    empty_sql, _ = _render_dbt_sql(
        MODELS_DIR / "obs_principal_operation_daily.sql",
        is_incremental=True,
        dbt_vars={"obs_touched_dates": []},
    )
    assert "IN ()" not in empty_sql
    assert "AND 1 = 0" in empty_sql

    # 4. Bounded start/end backfill overrides touched dates.
    bound_sql, _ = _render_dbt_sql(
        MODELS_DIR / "obs_key_location_daily.sql",
        is_incremental=True,
        dbt_vars={
            "start": "2026-12-14",
            "end": "2026-12-14",
            "obs_touched_dates": ["2026-12-13"],
        },
    )
    assert "2026-12-14" in bound_sql
    assert "2026-12-13" not in bound_sql

    # Invariants remain clean after incremental merge.
    for test_file in (
        "assert_obs_principal_operation_daily_invariants.sql",
        "assert_obs_key_location_daily_invariants.sql",
    ):
        t_sql, _ = _render_dbt_sql(TESTS_DIR / test_file)
        assert con.execute(_transpile(t_sql)).fetchall() == [], test_file

    # Check schema.yml documents both models and accepted_values on location_kind.
    schema_doc = yaml.safe_load((MODELS_DIR / "schema.yml").read_text(encoding="utf-8"))
    by_name = {m["name"]: m for m in schema_doc["models"]}
    model_names = [m["name"] for m in schema_doc["models"]]
    assert model_names.count("obs_principal_operation_daily") == 1
    assert model_names.count("obs_key_location_daily") == 1
    loc_kind_col = next(
        col
        for col in by_name["obs_key_location_daily"]["columns"]
        if col["name"] == "location_kind"
    )
    assert "not_null" in loc_kind_col["data_tests"]
    assert {"accepted_values": {"values": ["country", "asn"]}} in loc_kind_col["data_tests"]


class _FakeStateTable:
    def __init__(self, initial: dict | None = None):
        self.item = dict(initial or {})

    def get_item(self, Key, ConsistentRead):  # noqa: N803
        assert Key == merge.STATE_KEY and ConsistentRead is True
        return {"Item": dict(self.item)} if self.item else {}

    def update_item(  # noqa: PLR0913
        self,
        *,
        Key,  # noqa: N803
        UpdateExpression,  # noqa: N803
        ExpressionAttributeNames,  # noqa: N803
        ExpressionAttributeValues,  # noqa: N803
        ConditionExpression=None,  # noqa: N803
    ):
        assert Key == merge.STATE_KEY
        assert UpdateExpression == "SET #attr = :new" or UpdateExpression == "SET #attr = :val"
        attr = ExpressionAttributeNames["#attr"]
        new_val = ExpressionAttributeValues.get(":new", ExpressionAttributeValues.get(":val"))
        if ConditionExpression is not None:
            assert ConditionExpression == "attribute_not_exists(#attr) OR #attr < :new"
            if attr in self.item and self.item[attr] >= new_val:
                exc = RuntimeError("stale")
                exc.response = {"Error": {"Code": "ConditionalCheckFailedException"}}
                raise exc
        self.item[attr] = new_val


class _FakeGlue:
    def __init__(self, existing: set[str]):
        self.existing = set(existing)

    def get_table(self, DatabaseName, Name):  # noqa: N803
        if Name not in self.existing:
            exc = RuntimeError("missing")
            exc.response = {"Error": {"Code": "EntityNotFoundException"}}
            raise exc
        return {"Table": {"Name": Name}}


class _FakeAthenaObs:
    def __init__(self, touched_rows: list[list[str]], count: int = 12):
        self.touched_rows = touched_rows
        self.count = count
        self.queries: list[tuple[str, str]] = []

    def execute(self, statement: str, *, table: str, check: str, **_kwargs):
        self.queries.append((check, statement))
        if check == "obs_touched_dates":
            return SimpleNamespace(rows=self.touched_rows, updated=None)
        if check == "row_count":
            return SimpleNamespace(rows=[[str(self.count)]], updated=None)
        raise AssertionError(f"unexpected check {check}")


def test_obs_marker_advancement_and_detect_gating_end_to_end(tmp_path):
    cfg = dbt_handler.Config(
        workgroup="sec-live-dbt",
        platform_bucket="sec-live-platform-example",
        landing_db="sec_live_landing",
        staged_db="sec_live_staged",
        curated_db="sec_live_curated",
        run_log_table="sec_live_ops.run_log",
        state_table="sec-live-state",
        env_name="live",
        profiles_dir=tmp_path / "profiles",
        target_path=tmp_path / "target",
        log_path=tmp_path / "logs",
    )
    detect_cfg = detect.Config(
        workgroup="sec-live-writer",
        staged_db="sec_live_staged",
        curated_db="sec_live_curated",
        ops_topic_arn="arn:aws:sns:us-east-1:111111111111:ops",
    )
    rules = {
        "plain_rule": {
            "id": "plain_rule",
            "version": 1,
            "severity": "medium",
            "sql_text": "SELECT 1",
            "lookback": "0m",
            "lookahead": "0m",
            "requires_baseline": False,
            "dedup_fields": ["account_id"],
        },
        "baseline_rule": {
            "id": "baseline_rule",
            "version": 1,
            "severity": "medium",
            "sql_text": "SELECT * FROM $obs_principal_operation_daily",
            "lookback": "0m",
            "lookahead": "0m",
            "requires_baseline": True,
            "dedup_fields": ["account_id"],
        },
    }
    slot = "2026-12-16T05:05:00Z"

    def make_invoke(captured_vars: list[dict], *, ok: bool = True):
        def _invoke(args):
            captured_vars.append(json.loads(args[args.index("--vars") + 1]))
            (cfg.target_path / "run_results.json").write_text(
                json.dumps(
                    {
                        "elapsed_time": 2.0,
                        "results": [
                            {
                                "unique_id": "model.obs_principal_operation_daily",
                                "status": "success" if ok else "error",
                                "adapter_response": {"data_scanned_in_bytes": 100},
                            },
                            {
                                "unique_id": "test.obs_invariants",
                                "status": "pass" if ok else "fail",
                                "adapter_response": {"data_scanned_in_bytes": 50},
                            },
                        ],
                    }
                )
            )
            return ok, None

        return _invoke

    def run_detect_with(state_tbl):
        sns = FakeSNS()
        det_athena = DetectFakeAthena()
        res = detect.detect(
            {"slot": slot, "step": "detect"},
            config=detect_cfg,
            rules=rules,
            athena=det_athena,
            state=state_tbl,
            sns=sns,
            remaining_ms=lambda: 300_000,
            sleep=lambda _: None,
        )
        return res, sns

    # 1. Missing obs_built_through -> baseline_rule skipped + SNS alert emitted.
    state = _FakeStateTable({"merged_through": "2026-12-15T04:55:00Z"})
    res0, sns0 = run_detect_with(state)
    assert res0["skipped"] == ["baseline_rule"]
    assert list(res0["queries"]) == ["plain_rule"]
    assert len(sns0.messages) == 1

    # 2. Failed dbt build/tests -> markers untouched, baseline_rule stays skipped.
    failed_vars: list[dict] = []
    with pytest.raises(dbt_handler.DbtJobError):
        dbt_handler.run_dbt_step(
            {
                "step": "build",
                "select": list(dbt_handler.OBSERVATION_MODELS),
                "run_date": "2026-12-16",
            },
            config=cfg,
            invoke=make_invoke(failed_vars, ok=False),
            glue=_FakeGlue(set()),
            s3=SimpleNamespace(),
            athena=_FakeAthenaObs([]),
            state=state,
        )
    assert "obs_built_through" not in state.item
    assert "obs_staged_through" not in state.item

    # 3. Stale merged_through (2026-12-15) -> obs_built_through caps at 2026-12-14 -> still gated.
    stale_vars: list[dict] = []
    out_stale = dbt_handler.run_dbt_step(
        {
            "step": "build",
            "select": list(dbt_handler.OBSERVATION_MODELS),
            "run_date": "2026-12-16",
        },
        config=cfg,
        invoke=make_invoke(stale_vars, ok=True),
        glue=_FakeGlue(set()),
        s3=SimpleNamespace(),
        athena=_FakeAthenaObs([]),
        state=state,
    )
    assert out_stale["touched_dates"] is None  # initial full build
    assert state.item["obs_built_through"] == "2026-12-14"
    assert state.item["obs_staged_through"] == "2026-12-15T04:55:00Z"
    assert stale_vars[0]["obs_staged_cutoff"] == "2026-12-15 04:55:00.000000"
    res_stale, sns_stale = run_detect_with(state)
    assert res_stale["skipped"] == ["baseline_rule"]
    assert len(sns_stale.messages) == 1

    # 4. Bounded start/end backfill -> must NOT update markers.
    state.item["merged_through"] = "2026-12-16T04:55:00Z"
    bound_vars: list[dict] = []
    dbt_handler.run_dbt_step(
        {
            "step": "build",
            "select": list(dbt_handler.OBSERVATION_MODELS),
            "run_date": "2026-12-16",
            "vars": {"start": "2026-12-10", "end": "2026-12-12"},
        },
        config=cfg,
        invoke=make_invoke(bound_vars, ok=True),
        glue=_FakeGlue(set(dbt_handler.OBSERVATION_MODELS)),
        s3=SimpleNamespace(),
        athena=_FakeAthenaObs([]),
        state=state,
    )
    assert state.item["obs_built_through"] == "2026-12-14"
    assert state.item["obs_staged_through"] == "2026-12-15T04:55:00Z"

    # 5. Fresh merged_through + both tables exist -> touched-day rebuild advances markers.
    inc_vars: list[dict] = []
    obs_athena = _FakeAthenaObs([["2026-12-13"], ["2026-12-15"]], count=25)
    out_inc = dbt_handler.run_dbt_step(
        {
            "step": "build",
            "select": list(dbt_handler.OBSERVATION_MODELS),
            "run_date": "2026-12-16",
        },
        config=cfg,
        invoke=make_invoke(inc_vars, ok=True),
        glue=_FakeGlue(set(dbt_handler.OBSERVATION_MODELS)),
        s3=SimpleNamespace(),
        athena=obs_athena,
        state=state,
    )
    assert out_inc["touched_dates"] == ["2026-12-13", "2026-12-15"]
    assert out_inc["rows_out"] == 50
    assert inc_vars[0]["obs_touched_dates"] == ["2026-12-13", "2026-12-15"]
    assert inc_vars[0]["obs_staged_cutoff"] == "2026-12-16 04:55:00.000000"
    assert state.item["obs_built_through"] == "2026-12-15"
    assert state.item["obs_staged_through"] == "2026-12-16T04:55:00Z"
    assert any(check == "obs_touched_dates" for check, _ in obs_athena.queries)

    res_ready, sns_ready = run_detect_with(state)
    assert res_ready["skipped"] == []
    assert sorted(res_ready["queries"]) == ["baseline_rule", "plain_rule"]
    assert sns_ready.messages == []
    assert state.item["obs_build_status"] == "ready"

    # 6. A failed bounded backfill closes the gate via obs_build_status until next success.
    with pytest.raises(dbt_handler.DbtJobError):
        dbt_handler.run_dbt_step(
            {
                "step": "build",
                "select": list(dbt_handler.OBSERVATION_MODELS),
                "run_date": "2026-12-16",
                "vars": {"start": "2026-12-10", "end": "2026-12-12"},
            },
            config=cfg,
            invoke=make_invoke([], ok=False),
            glue=_FakeGlue(set(dbt_handler.OBSERVATION_MODELS)),
            s3=SimpleNamespace(),
            athena=obs_athena,
            state=state,
        )
    assert state.item["obs_build_status"] == "failed"
    res_closed, sns_closed = run_detect_with(state)
    assert res_closed["skipped"] == ["baseline_rule"]
    assert len(sns_closed.messages) == 1

    # 6b. A passing bounded backfill must NOT reopen a gate closed by a failed build.
    dbt_handler.run_dbt_step(
        {
            "step": "build",
            "select": list(dbt_handler.OBSERVATION_MODELS),
            "run_date": "2026-12-16",
            "vars": {"start": "2026-12-10", "end": "2026-12-12"},
        },
        config=cfg,
        invoke=make_invoke([], ok=True),
        glue=_FakeGlue(set(dbt_handler.OBSERVATION_MODELS)),
        s3=SimpleNamespace(),
        athena=obs_athena,
        state=state,
    )
    assert state.item["obs_build_status"] == "failed"
    res_still_closed, sns_still_closed = run_detect_with(state)
    assert res_still_closed["skipped"] == ["baseline_rule"]
    assert len(sns_still_closed.messages) == 1

    # 6c. A passing bounded backfill must NOT reopen a gate left 'building' by a crashed run.
    state.item["obs_build_status"] = "building"
    dbt_handler.run_dbt_step(
        {
            "step": "build",
            "select": list(dbt_handler.OBSERVATION_MODELS),
            "run_date": "2026-12-16",
            "vars": {"start": "2026-12-10", "end": "2026-12-12"},
        },
        config=cfg,
        invoke=make_invoke([], ok=True),
        glue=_FakeGlue(set(dbt_handler.OBSERVATION_MODELS)),
        s3=SimpleNamespace(),
        athena=obs_athena,
        state=state,
    )
    assert state.item["obs_build_status"] == "building"
    res_still_building, sns_still_building = run_detect_with(state)
    assert res_still_building["skipped"] == ["baseline_rule"]
    assert len(sns_still_building.messages) == 1

    # 7. Next normal run after 'failed'/'building' forces a FULL rebuild (touched_dates=None)
    #    to repair any deleted range before reopening the gate to 'ready'.
    repair_vars: list[dict] = []
    out_repair = dbt_handler.run_dbt_step(
        {
            "step": "build",
            "select": list(dbt_handler.OBSERVATION_MODELS),
            "run_date": "2026-12-16",
        },
        config=cfg,
        invoke=make_invoke(repair_vars, ok=True),
        glue=_FakeGlue(set(dbt_handler.OBSERVATION_MODELS)),
        s3=SimpleNamespace(),
        athena=obs_athena,
        state=state,
    )
    assert out_repair["touched_dates"] is None
    assert "obs_touched_dates" not in repair_vars[0]
    assert state.item["obs_build_status"] == "ready"
    res_reopen, sns_reopen = run_detect_with(state)
    assert res_reopen["skipped"] == []
    assert sns_reopen.messages == []
