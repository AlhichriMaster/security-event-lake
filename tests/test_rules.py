"""Every rule's fixture cases on DuckDB (docs/plan.md 8.1 "Rules (fast)").

The Trino SQL Athena runs is transpiled with pinned sqlglot; the same cases run
on real Athena through tools/rules_athena.py ("Rules (truth)").
"""

import copy
import json
from datetime import UTC

import duckdb
import pytest
import sqlglot

from pipeline import detect
from tools import rule_fixtures as fixtures

DUCKDB_TYPES = {
    "string": "VARCHAR",
    "boolean": "BOOLEAN",
    "int": "INTEGER",
    "bigint": "BIGINT",
    "double": "DOUBLE",
    "timestamp": "TIMESTAMP",
}
RULES = fixtures.load_rules()


def naive(value):
    """DuckDB TIMESTAMP has no zone: store UTC wall time."""
    if hasattr(value, "tzinfo") and value.tzinfo is not None:
        return value.astimezone(UTC).replace(tzinfo=None)
    return value


def duckdb_engine(rule, slot, staged):
    connection = duckdb.connect()
    connection.execute('CREATE SCHEMA "staged"')
    for name, columns in fixtures.STAGED.items():
        definition = ", ".join(f'"{c["name"]}" {DUCKDB_TYPES[c["type"]]}' for c in columns)
        connection.execute(f'CREATE TABLE "staged"."{name}" ({definition})')
        rows = list(staged.tables[name].values())
        if rows:
            names = [column["name"] for column in columns]
            marks = ", ".join("?" for _ in names)
            connection.executemany(
                f'INSERT INTO "staged"."{name}" VALUES ({marks})',  # noqa: S608 -- fixed schema names
                [[naive(row[column]) for column in names] for row in rows],
            )
    sql = sqlglot.transpile(
        detect.render(rule, slot, fixtures.CONFIG), read="trino", write="duckdb"
    )[0]
    result = connection.execute(sql)
    header = [column[0] for column in result.description]
    return header, [[fixtures.cell(value) for value in row] for row in result.fetchall()]


CASES = [
    (rule_id, case)
    for rule_id in sorted(RULES)
    for case, path in fixtures.case_paths(rule_id).items()
    if not fixtures.load_case(path).get("not_applicable")
]


def test_there_are_real_rules():
    assert {"logging_tampering", "root_account_use"} <= set(RULES)


@pytest.mark.parametrize("rule_id", sorted(RULES))
def test_every_rule_has_every_inventory_case(rule_id):
    found = fixtures.case_paths(rule_id)
    assert set(found) == set(fixtures.CASES), f"{rule_id}: cases must be {fixtures.CASES}"
    for path in found.values():
        fixtures.load_case(path)  # strict keys


@pytest.mark.parametrize(("rule_id", "case"), CASES)
def test_fixture_case_on_duckdb(rule_id, case):
    loaded = fixtures.load_case(fixtures.case_paths(rule_id)[case])
    for index, produced, expected in fixtures.run_case(RULES[rule_id], loaded, duckdb_engine):
        assert produced == expected, f"{rule_id}/{case} cycle {index}"


# ---------------------------------------------------------------- the harness itself


def test_staging_keeps_the_first_delivery_of_an_event():
    records = json.loads(
        (
            fixtures.ROOT / "tests/fixtures/cloudtrail/stratus/org-trail-stop-denied/records.json"
        ).read_text()
    )
    (record,) = [item for item in records if item["eventName"] == "StopLogging"]
    staged = fixtures.Staged()
    staged.stage([record], "2026-12-10T22:30:00Z")
    again = copy.deepcopy(record) | {"errorCode": None}
    staged.stage([again], "2026-12-10T22:35:00Z")
    (row,) = staged.tables["api_activity"].values()
    assert row["error_code"] == "AccessDenied"
    assert row["_staged_at"].isoformat() == "2026-12-10T22:30:00+00:00"


@pytest.mark.parametrize(
    "change",
    [
        {"extra": 1},
        {"expect": []},
        {"cycles": [{"slot": "2026-12-11T00:00:00Z", "staged_at": "x"}]},
        {"expect": [[{"occurrence_key": "k"}]]},
    ],
)
def test_malformed_cases_are_rejected(tmp_path, change):
    case = {
        "description": "d",
        "cycles": [
            {"slot": "2026-12-11T00:00:00Z", "staged_at": "2026-12-10T23:00:00Z", "records": []}
        ],
        "expect": [[]],
    } | change
    path = tmp_path / "case.json"
    path.write_text(json.dumps(case))
    with pytest.raises(fixtures.FixtureError):
        fixtures.load_case(path)


def test_a_wrong_expectation_fails():
    rule = RULES["logging_tampering"]
    case = fixtures.load_case(fixtures.case_paths("logging_tampering")["threshold_exact"])
    case["expect"][0][0]["severity"] = "critical"
    ((_, produced, expected),) = fixtures.run_case(rule, case, duckdb_engine)
    assert produced != expected


def test_root_account_use_empty_allow_list_and_horizon_contract():
    # Empty allow_list.operations must render CAST(ARRAY[] AS array(varchar)) cleanly.
    rule = copy.deepcopy(RULES["root_account_use"])
    rule["allow_list"] = {"operations": []}
    case = fixtures.load_case(fixtures.case_paths("root_account_use")["late_arrival"])
    results = fixtures.run_case(rule, case, duckdb_engine)
    assert len(results[0][1]) == 1
    assert len(results[1][1]) == 2

    # Removing the horizon filter must fail Reconcile's anchor bound check, as in detect.py.
    unbounded = RULES["root_account_use"] | {
        "sql_text": RULES["root_account_use"]["sql_text"].replace(
            "AND event_time BETWEEN $anchor_start AND $anchor_end", ""
        )
    }
    boundary = fixtures.load_case(fixtures.case_paths("root_account_use")["window_boundary"])
    with pytest.raises(detect.DetectionError, match="outside the horizon"):
        fixtures.run_case(unbounded, boundary, duckdb_engine)


def test_the_contract_check_applies_to_duckdb_results():
    """A row outside the horizon fails exactly as it fails Reconcile."""
    rule = RULES["logging_tampering"] | {
        "sql_text": RULES["logging_tampering"]["sql_text"].replace(
            "AND event_time BETWEEN $anchor_start AND $anchor_end", ""
        )
    }
    case = fixtures.load_case(fixtures.case_paths("logging_tampering")["window_boundary"])
    with pytest.raises(detect.DetectionError, match="outside the horizon"):
        fixtures.run_case(rule, case, duckdb_engine)


@pytest.mark.parametrize("change", ["reordered", "extra", "missing"])
@pytest.mark.parametrize("rows", ["empty", "one"])
def test_the_result_header_must_match_the_contract(change, rows):
    rule = RULES["logging_tampering"]
    header = detect.expected_columns(rule)
    if change == "reordered":
        header = [header[1], header[0], *header[2:]]
    elif change == "extra":
        header = [*header, "note"]
    else:
        header = header[:-1]
    row = [None] * len(header)
    with pytest.raises(detect.DetectionError, match="result columns"):
        fixtures.produced(rule, "2026-12-11T00:00:00Z", header, [] if rows == "empty" else [row])


@pytest.mark.parametrize("flag", [False, "true", 1, None])
def test_not_applicable_must_be_exactly_true(tmp_path, flag):
    path = tmp_path / "case.json"
    path.write_text(json.dumps({"description": "d", "not_applicable": flag}))
    with pytest.raises(fixtures.FixtureError):
        fixtures.load_case(path)
