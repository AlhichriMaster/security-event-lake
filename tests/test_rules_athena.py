"""tools/rules_athena.py offline: a fake Athena that runs the real statements on
DuckDB (DDL by shape, the rest transpiled Trino -> DuckDB), so the escaped
INSERT literals, per-case reset and cleanup are exercised end to end."""

import copy
import hashlib
import io
import re
from datetime import UTC, date, datetime
from pathlib import Path

import duckdb
import pytest
import sqlglot
from test_rules import DUCKDB_TYPES

from pipeline import detect
from tools import rule_fixtures as fixtures
from tools import rules_athena

WORKGROUP = "sec-live-ci"
DATABASE = "ci_20261214000000_0a1b2c3d"
BUCKET = "sec-live-platform-example"
CREATE = re.compile(
    r"^CREATE TABLE `(ci_[a-z0-9_]+)`\.`([a-z_]+)` \((.*)\) PARTITIONED BY \(day\(`event_time`\)\) "
    r"LOCATION 's3://([^/]+)/warehouse/(ci_[a-z0-9_]+)/([a-z_]+)/' "
    r"TBLPROPERTIES \('table_type'='ICEBERG'\)$",
    re.S,
)
CREATE_GEO = re.compile(
    r"^CREATE TABLE `(ci_[a-z0-9_]+)`\.`geo_ranges` \((.*)\) PARTITIONED BY \(range_kind\) "
    r"LOCATION 's3://([^/]+)/warehouse/(ci_[a-z0-9_]+)/geo_ranges/' "
    r"TBLPROPERTIES \('table_type'='ICEBERG'\)$",
    re.S,
)
CREATE_OBS = re.compile(
    r"^CREATE TABLE `(ci_[a-z0-9_]+)`\.`(obs_principal_operation_daily|obs_key_location_daily)` "
    r"\((.*)\) PARTITIONED BY \(obs_date\) "
    r"LOCATION 's3://([^/]+)/warehouse/(ci_[a-z0-9_]+)/"
    r"(obs_principal_operation_daily|obs_key_location_daily)/' "
    r"TBLPROPERTIES \('table_type'='ICEBERG'\)$",
    re.S,
)
CREATE_VIEW = re.compile(
    r'^CREATE OR REPLACE VIEW "(ci_[a-z0-9_]+)"\."([a-z_]+)" AS\n(.*)$',
    re.S,
)


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch):
    monkeypatch.setattr(rules_athena.time, "sleep", lambda _: None)


class FakeAthena:
    def __init__(self, fail=None, hang=False, poll_error=None, stop_works=True):
        self.poll_error = poll_error  # the first status poll of a matching statement raises
        self.lose_response = lambda sql: False  # accepted, but the first response is lost
        self.refuse_submit = lambda sql: False  # every submission raises, nothing accepted
        self.tokens = {}
        self.lost = set()
        self.poll_failed = set()
        self.stop_works = stop_works
        self.db = duckdb.connect()
        self.statements = []
        self.states = {}
        self.fail = fail or (lambda sql: False)
        self.hang = hang
        self.stopped = []

    def get_work_group(self, WorkGroup):  # noqa: N803 -- boto3 keyword
        assert WorkGroup == WORKGROUP
        location = f"s3://{BUCKET}/athena-results/ci/"
        return {
            "WorkGroup": {"Configuration": {"ResultConfiguration": {"OutputLocation": location}}}
        }

    def start_query_execution(  # noqa: PLR0913
        self,
        QueryString,  # noqa: N803
        WorkGroup,  # noqa: N803
        ResultReuseConfiguration,  # noqa: N803
        ClientRequestToken,  # noqa: N803
    ):
        assert 32 <= len(ClientRequestToken) <= 128
        if self.refuse_submit(QueryString):
            raise ConnectionError("submission refused")
        if ClientRequestToken in self.tokens:  # Athena's idempotency
            return {"QueryExecutionId": self.tokens[ClientRequestToken]}
        self.tokens[ClientRequestToken] = f"q{len(self.statements)}"
        result = self.accept(
            QueryString=QueryString,
            WorkGroup=WorkGroup,
            ResultReuseConfiguration=ResultReuseConfiguration,
        )
        if self.lose_response(QueryString) and ClientRequestToken not in self.lost:
            self.lost.add(ClientRequestToken)
            raise ConnectionError("response lost")
        return result

    def accept(self, QueryString, WorkGroup, ResultReuseConfiguration):  # noqa: N803
        assert WorkGroup == WORKGROUP
        assert ResultReuseConfiguration == {"ResultReuseByAgeConfiguration": {"Enabled": False}}
        query_id = f"q{len(self.statements)}"
        self.statements.append(QueryString)
        if self.hang:
            self.states[query_id] = ("RUNNING", None)
        elif self.fail(QueryString):
            self.states[query_id] = ("FAILED", None)
        else:
            try:
                self.states[query_id] = ("SUCCEEDED", self.execute(QueryString))
            except duckdb.Error:  # Athena reports a failed statement as FAILED
                self.states[query_id] = ("FAILED", None)
        return {"QueryExecutionId": query_id}

    def execute(self, sql):
        if match := re.fullmatch(r"CREATE DATABASE `(ci_[a-z0-9_]+)`", sql):
            self.db.execute(f'CREATE SCHEMA "{match[1]}"')
            return None
        if match := CREATE.fullmatch(sql):
            database, name, columns, bucket, location_db, location_name = match.groups()
            assert (bucket, location_db, location_name) == (BUCKET, database, name)
            expected = ", ".join(f"`{c['name']}` {c['type']}" for c in fixtures.STAGED[name])
            assert columns == expected
            definition = ", ".join(
                f'"{c["name"]}" {DUCKDB_TYPES[c["type"]]}' for c in fixtures.STAGED[name]
            )
            self.db.execute(f'CREATE TABLE "{database}"."{name}" ({definition})')
            return None
        if match := CREATE_GEO.fullmatch(sql):
            database, columns, bucket, location_db = match.groups()
            assert (bucket, location_db) == (BUCKET, database)
            expected = ", ".join(f"`{c['name']}` {c['type']}" for c in fixtures.GEO_RANGES_COLUMNS)
            assert columns == expected
            definition = ", ".join(
                f'"{c["name"]}" {DUCKDB_TYPES[c["type"]]}' for c in fixtures.GEO_RANGES_COLUMNS
            )
            self.db.execute(f'CREATE TABLE "{database}"."geo_ranges" ({definition})')
            return None
        if match := CREATE_OBS.fullmatch(sql):
            database, tbl_name, columns, bucket, location_db, location_tbl = match.groups()
            assert (bucket, location_db, location_tbl) == (BUCKET, database, tbl_name)
            schema = (
                fixtures.OBS_PRINCIPAL_OPERATION_DAILY_COLUMNS
                if tbl_name == "obs_principal_operation_daily"
                else fixtures.OBS_KEY_LOCATION_DAILY_COLUMNS
            )
            expected = ", ".join(f"`{c['name']}` {c['type']}" for c in schema)
            assert columns == expected
            definition = ", ".join(f'"{c["name"]}" {DUCKDB_TYPES[c["type"]]}' for c in schema)
            self.db.execute(f'CREATE TABLE "{database}"."{tbl_name}" ({definition})')
            return None
        if match := CREATE_VIEW.fullmatch(sql):
            database, view_name, body = match.groups()
            assert view_name in detect.CURATED_VIEWS
            view_sql = sqlglot.transpile(body, read="trino", write="duckdb")[0]
            self.db.execute(f'CREATE OR REPLACE VIEW "{database}"."{view_name}" AS {view_sql}')
            return None
        if match := re.fullmatch(r'DROP VIEW IF EXISTS "(ci_[a-z0-9_]+)"\."([a-z_]+)"', sql):
            self.db.execute(f'DROP VIEW IF EXISTS "{match[1]}"."{match[2]}"')
            return None
        if match := re.fullmatch(r"DROP TABLE IF EXISTS `(ci_[a-z0-9_]+)`\.`([a-z_]+)`", sql):
            self.db.execute(f'DROP TABLE IF EXISTS "{match[1]}"."{match[2]}"')
            return None
        if match := re.fullmatch(r"DROP DATABASE IF EXISTS `(ci_[a-z0-9_]+)`", sql):
            self.db.execute(f'DROP SCHEMA IF EXISTS "{match[1]}"')
            return None
        # Athena DML takes Trino type names only; DuckDB would accept Hive's.
        assert not re.search(r"\bAS (string|int)\)", sql), "Hive type name in DML"
        result = self.db.execute(sqlglot.transpile(sql, read="trino", write="duckdb")[0])
        if result.description is None or not sql.lstrip().startswith(("WITH", "SELECT", "--")):
            return None
        header = [column[0] for column in result.description]
        return header, [[fixtures.cell(value) for value in row] for row in result.fetchall()]

    def get_query_execution(self, QueryExecutionId):  # noqa: N803
        sql = self.statements[int(QueryExecutionId[1:])]
        if self.poll_error and self.poll_error(sql) and QueryExecutionId not in self.poll_failed:
            self.poll_failed.add(QueryExecutionId)
            raise ConnectionError("network")
        state = self.states[QueryExecutionId][0]
        status = {"State": state}
        if state == "FAILED":
            status["AthenaError"] = {"ErrorCategory": 2, "ErrorType": 1006}
        return {"QueryExecution": {"Status": status}}

    def stop_query_execution(self, QueryExecutionId):  # noqa: N803
        self.stopped.append(QueryExecutionId)
        if self.stop_works and self.states[QueryExecutionId][0] == "RUNNING":
            self.states[QueryExecutionId] = ("CANCELLED", None)

    def get_paginator(self, name):
        assert name == "get_query_results"
        fake = self

        class Paginator:
            def paginate(self, QueryExecutionId):  # noqa: N803
                header, rows = fake.states[QueryExecutionId][1]
                data = [[{"VarCharValue": name} for name in header]] + [
                    [{} if value is None else {"VarCharValue": value} for value in row]
                    for row in rows
                ]
                yield {
                    "ResultSet": {
                        "ResultSetMetadata": {"ColumnInfo": [{"Name": name} for name in header]},
                        "Rows": [{"Data": row} for row in data],
                    }
                }

        return Paginator()

    def schemas(self):
        return {
            row[0]
            for row in self.db.execute(
                "SELECT schema_name FROM information_schema.schemata"
            ).fetchall()
        }


class FakeS3:
    def __init__(self, keys=(), refuse=0):
        self.keys = list(keys)
        self.deleted = []
        self.refuse = refuse  # DeleteObjects calls that report every key as failed

    def get_paginator(self, name):
        assert name == "list_objects_v2"
        fake = self

        class Paginator:
            def paginate(self, Bucket, Prefix):  # noqa: N803
                assert Bucket == BUCKET
                assert Prefix == f"warehouse/{DATABASE}/"
                yield {"Contents": [{"Key": key} for key in fake.keys if key.startswith(Prefix)]}

        return Paginator()

    def delete_objects(self, Bucket, Delete):  # noqa: N803
        assert Bucket == BUCKET
        keys = [item["Key"] for item in Delete["Objects"]]
        if self.refuse:
            self.refuse -= 1
            return {"Errors": [{"Key": key, "Code": "InternalError"} for key in keys]}
        self.deleted.extend(keys)
        return {}


def run(athena, s3=None, rules=None):
    out = io.StringIO()
    failures = rules_athena.run(
        athena, s3 or FakeS3(), WORKGROUP, DATABASE, rules or fixtures.load_rules(), out
    )
    return failures, out.getvalue()


def test_every_fixture_case_passes_through_the_athena_path():
    athena = FakeAthena()
    s3 = FakeS3(
        [f"warehouse/{DATABASE}/api_activity/data/x.parquet", "warehouse/sec_live_staged/y"]
    )
    failures, out = run(athena, s3)
    assert failures == 0, out
    lines = out.splitlines()
    for rule_id in (
        "brute_force_burst",
        "discovery_burst",
        "guardduty_correlation",
        "impossible_travel",
        "key_used_from_new_place",
        "logging_tampering",
        "root_account_use",
        "unusual_api_call",
    ):
        for case in fixtures.CASES:
            assert any(line.startswith(f"{rule_id}/{case}: ") for line in lines), (
                f"{rule_id}/{case}"
            )
    assert "brute_force_burst/fires: ok (3, 3)" in lines
    assert "brute_force_burst/retraction: ok (1, 1)" in lines
    assert "discovery_burst/fires: ok (2)" in lines
    assert "discovery_burst/retraction: ok (2, 2)" in lines
    assert "guardduty_correlation/fires: ok (2)" in lines
    assert "guardduty_correlation/late_arrival: ok (0, 2)" in lines
    assert "guardduty_correlation/retraction: ok (1, 0)" in lines
    assert "impossible_travel/fires: ok (1)" in lines
    assert "impossible_travel/retraction: ok (1, 0)" in lines
    assert "key_used_from_new_place/fires: ok (2)" in lines
    assert "key_used_from_new_place/retraction: ok (1, 0)" in lines
    assert "logging_tampering/retraction: n/a" in lines
    assert "logging_tampering/fires: ok (2, 3, 7)" in lines
    assert "root_account_use/retraction: n/a" in lines
    assert "root_account_use/fires: ok (2, 6)" in lines
    assert "unusual_api_call/fires: ok (1)" in lines
    assert "unusual_api_call/retraction: ok (1, 0)" in lines
    assert lines[-1] == "8 rule(s), 0 failure(s)"
    # Everything is removed, and only files under the run's own prefix.
    assert athena.schemas().isdisjoint({DATABASE})
    assert s3.deleted == [f"warehouse/{DATABASE}/api_activity/data/x.parquet"]
    # No SQL, bucket or values reach the log.
    assert BUCKET not in out and "SELECT" not in out and "111111111111" not in out


def test_key_used_from_new_place_mixed_geo_version_on_athena_path():
    """Exercise stale and empty obs interior-date geo_version fallback through Athena SQL."""
    athena = FakeAthena()
    rule = fixtures.load_rules()["key_used_from_new_place"]
    cfg = rules_athena.dataclasses.replace(
        fixtures.CONFIG, workgroup=WORKGROUP, staged_db=DATABASE, curated_db=DATABASE
    )
    runner = rules_athena.Runner(athena, WORKGROUP)
    slot = "2026-12-20T12:00:00Z"
    staged_at = "2026-12-20T11:55:00Z"

    def mk(uid, ts, user, ip, key):
        return {
            "eventVersion": "1.11",
            "userIdentity": {
                "type": "IAMUser",
                "principalId": f"AIDAEXAMPLE{user.upper()}",
                "arn": f"arn:aws:iam::111111111111:user/{user}",
                "accountId": "111111111111",
                "userName": user,
                "accessKeyId": key,
            },
            "eventTime": ts,
            "eventSource": "s3.amazonaws.com",
            "eventName": "ListBuckets",
            "awsRegion": "us-east-1",
            "sourceIPAddress": ip,
            "userAgent": "aws-cli/2.0 fixture",
            "requestParameters": None,
            "responseElements": None,
            "eventID": uid,
            "readOnly": True,
            "eventType": "AwsApiCall",
            "managementEvent": True,
            "recipientAccountId": "111111111111",
        }

    st = fixtures.Staged()
    st.stage_geo(
        [
            {
                "network": "198.51.100.1/32",
                "geo_country": "US",
                "geo_city": "New York",
                "geo_lat": 40.7128,
                "geo_lon": -74.006,
                "asn": 64512,
                "asn_org": "AS-HOME",
                "geo_version": "city=v1;asn=v1",
            }
        ]
    )
    st.stage(
        [
            mk(
                "66666666-6666-4666-8666-000000000001",
                "2026-12-17T10:00:00Z",
                "alice",
                "198.51.100.1",
                "AKIAEXAMPLE00001",
            ),
            mk(
                "66666666-6666-4666-8666-000000000002",
                "2026-12-20T10:00:00Z",
                "alice",
                "198.51.100.1",
                "AKIAEXAMPLE00001",
            ),
            mk(
                "66666666-6666-4666-8666-000000000003",
                "2026-12-17T10:00:00Z",
                "bob",
                "198.51.100.1",
                "AKIAEXAMPLE00002",
            ),
            mk(
                "66666666-6666-4666-8666-000000000004",
                "2026-12-20T10:00:00Z",
                "bob",
                "203.0.113.1",
                "AKIAEXAMPLE00002",
            ),
            mk(
                "66666666-6666-4666-8666-000000000005",
                "2026-12-16T10:00:00Z",
                "carol",
                "192.0.2.250",
                "AKIAEXAMPLE00003",
            ),
            mk(
                "66666666-6666-4666-8666-000000000006",
                "2026-12-20T10:00:00Z",
                "carol",
                "192.0.2.250",
                "AKIAEXAMPLE00003",
            ),
        ],
        staged_at,
    )
    st.rebuild_obs_key_location_daily(
        built_through=date(2026, 12, 19), built_at=fixtures.utc(staged_at)
    )
    # Swap geo_ranges to v2 without rebuilding obs_key_location_daily.
    st.geo_ranges = []
    st.stage_geo(
        [
            {
                "network": "198.51.100.1/32",
                "geo_country": "CA",
                "geo_city": "Toronto",
                "geo_lat": 43.6532,
                "geo_lon": -79.3832,
                "asn": 64599,
                "asn_org": "AS-MOVED",
                "geo_version": "city=v2;asn=v2",
            },
            {
                "network": "203.0.113.1/32",
                "geo_country": "US",
                "geo_city": "New York",
                "geo_lat": 40.7128,
                "geo_lon": -74.006,
                "asn": 64512,
                "asn_org": "AS-HOME",
                "geo_version": "city=v2;asn=v2",
            },
            {
                "network": "192.0.2.250/32",
                "geo_country": "DE",
                "geo_city": "Frankfurt",
                "geo_lat": 50.1109,
                "geo_lon": 8.6821,
                "asn": 64512,
                "asn_org": "AS-HOME",
                "geo_version": "city=v2;asn=v2",
            },
        ]
    )
    athena.execute(f"CREATE DATABASE `{DATABASE}`")
    for name in fixtures.STAGED:
        athena.execute(rules_athena.create_table_sql(DATABASE, name, BUCKET))
    athena.execute(rules_athena.create_geo_ranges_sql(DATABASE, BUCKET))
    athena.execute(rules_athena.create_obs_key_location_daily_sql(DATABASE, BUCKET))
    athena.execute(rules_athena.create_view_sql(DATABASE, "v_api_activity"))
    athena.execute(rules_athena.insert_geo_ranges_sql(DATABASE, st.geo_ranges))
    athena.execute(
        rules_athena.insert_obs_key_location_daily_sql(DATABASE, st.obs_key_location_daily)
    )
    athena.execute(
        rules_athena.insert_sql(DATABASE, "api_activity", list(st.tables["api_activity"].values()))
    )
    header, rows = runner.rows(detect.render(rule, slot, cfg), "rule key_used_from_new_place")
    got = fixtures.produced(rule, slot, header, rows)
    assert [e["occurrence_key"] for e in got] == [
        "new_asn:66666666-6666-4666-8666-000000000004",
        "new_country:66666666-6666-4666-8666-000000000004",
    ]


def test_a_redelivered_event_is_inserted_once():
    athena = FakeAthena()
    rules = fixtures.load_rules()
    case = fixtures.load_case(fixtures.case_paths("logging_tampering")["threshold_plus_1"])
    engine, inserted, _ = rules_athena.athena_engine(
        rules_athena.Runner(athena, WORKGROUP),
        rules_athena.dataclasses.replace(fixtures.CONFIG, workgroup=WORKGROUP, staged_db=DATABASE),
    )
    athena.execute(f"CREATE DATABASE `{DATABASE}`")
    for name in fixtures.STAGED:
        athena.execute(rules_athena.create_table_sql(DATABASE, name, BUCKET))
    results = fixtures.run_case(rules["logging_tampering"], case, engine)
    assert [len(got) for _, got, _ in results] == [1, 1]
    inserts = [sql for sql in athena.statements if sql.startswith("INSERT")]
    assert len(inserts) == 1
    assert len(inserted["api_activity"]) == 1


def test_cases_do_not_see_each_others_rows():
    athena = FakeAthena()
    failures, _ = run(athena)
    assert failures == 0
    deletes = [sql for sql in athena.statements if sql.startswith("DELETE FROM")]
    # One reset per touched table for every applicable case across all loaded rules:
    # brute_force_burst touches authentication across 8 cases (8);
    # discovery_burst touches api_activity across 8 cases (8);
    # guardduty_correlation touches detection_finding across 8 cases and api_activity
    # across 7 cases (15; threshold_minus_1 has zero records);
    # impossible_travel touches authentication + geo_ranges across 8 cases (16);
    # key_used_from_new_place touches api_activity + geo_ranges + obs_key_location_daily
    # across 8 cases (24), plus 2 mid-case obs_key_location_daily resets (late_arrival, retraction);
    # logging_tampering touches api_activity across 7 cases (7); root_account_use touches
    # api_activity across 7 cases and authentication across 5 cases (12);
    # unusual_api_call touches api_activity + obs_principal_operation_daily across 8 cases (16),
    # plus 2 mid-case obs_principal_operation_daily resets (late_arrival, retraction).
    assert len(deletes) == 110
    assert set(deletes) == {
        f'DELETE FROM "{DATABASE}"."api_activity"',  # noqa: S608 -- fixed test name
        f'DELETE FROM "{DATABASE}"."authentication"',  # noqa: S608 -- fixed test name
        f'DELETE FROM "{DATABASE}"."detection_finding"',  # noqa: S608 -- fixed test name
        f'DELETE FROM "{DATABASE}"."geo_ranges"',  # noqa: S608 -- fixed test name
        f'DELETE FROM "{DATABASE}"."obs_key_location_daily"',  # noqa: S608 -- fixed test name
        f'DELETE FROM "{DATABASE}"."obs_principal_operation_daily"',  # noqa: S608 -- fixed test name
    }


def test_a_wrong_expectation_fails_with_counts_only(monkeypatch):
    load = fixtures.load_case

    def wrong(path):
        case = load(path)
        if path.stem == "threshold_exact":
            case = copy.deepcopy(case)
            case["expect"][0] = []
        if path.stem == "quiet":
            case = copy.deepcopy(case)
            case["expect"][0] = [
                dict(
                    load(fixtures.case_paths("logging_tampering")["threshold_exact"])["expect"][0][
                        0
                    ]
                )
            ]
        return case

    monkeypatch.setattr(fixtures, "load_case", wrong)
    logging_only = {"logging_tampering": fixtures.load_rules()["logging_tampering"]}
    failures, out = run(FakeAthena(), rules=logging_only)
    assert failures == 2
    assert "logging_tampering/threshold_exact: FAILED cycle 1: produced 1, expected 0" in out
    assert "logging_tampering/quiet: FAILED cycle 1: produced 0, expected 1" in out
    assert "163cd816" not in out


def test_same_counts_but_different_contents_fail(monkeypatch):
    load = fixtures.load_case

    def wrong(path):
        case = load(path)
        if path.stem == "threshold_exact":
            case = copy.deepcopy(case)
            case["expect"][0][0]["severity"] = "critical"
        return case

    monkeypatch.setattr(fixtures, "load_case", wrong)
    logging_only = {"logging_tampering": fixtures.load_rules()["logging_tampering"]}
    failures, out = run(FakeAthena(), rules=logging_only)
    assert failures == 1
    assert "threshold_exact: FAILED cycle 1: produced 1, expected 1 (contents differ)" in out


def test_a_failed_rule_query_still_cleans_up():
    athena = FakeAthena(fail=lambda sql: sql.startswith("-- Logging tampering"))
    s3 = FakeS3([f"warehouse/{DATABASE}/api_activity/metadata/m.json"])
    logging_only = {"logging_tampering": fixtures.load_rules()["logging_tampering"]}
    failures, out = run(athena, s3, rules=logging_only)
    assert failures == 7  # every applicable case
    assert "FAILED (rule logging_tampering: failed (category 2, type 1006))" in out
    assert athena.statements[-1] == f"DROP DATABASE IF EXISTS `{DATABASE}`"
    assert DATABASE not in athena.schemas()
    assert s3.deleted == [f"warehouse/{DATABASE}/api_activity/metadata/m.json"]


def test_a_failed_create_drops_what_was_created_and_raises():
    athena = FakeAthena(fail=lambda sql: "`authentication`" in sql and sql.startswith("CREATE"))
    with pytest.raises(rules_athena.AthenaError, match="create authentication"):
        run(athena)
    assert athena.statements[-2:] == [
        f"DROP TABLE IF EXISTS `{DATABASE}`.`api_activity`",
        f"DROP DATABASE IF EXISTS `{DATABASE}`",
    ]
    assert DATABASE not in athena.schemas()


def test_a_cleanup_failure_is_a_failure():
    athena = FakeAthena(fail=lambda sql: sql.startswith("DROP TABLE"))
    failures, out = run(athena)
    # Each table (staged + geo_ranges + both obs tables), then the database.
    assert failures == len(fixtures.STAGED) + 4
    assert "cleanup: drop api_activity failed (AthenaError)" in out
    assert "cleanup: drop database failed" in out
    assert out.splitlines()[-1] == "8 rule(s), 7 failure(s)"


def test_a_hung_query_is_stopped():
    athena = FakeAthena(hang=True)
    ticks = iter(range(0, 10_000, 100))
    runner = rules_athena.Runner(athena, WORKGROUP, sleep=lambda _: None, clock=lambda: next(ticks))
    with pytest.raises(rules_athena.AthenaError, match="timed out"):
        runner.query("SELECT 1", "probe")
    assert athena.stopped == ["q0"]


@pytest.mark.parametrize(
    ("value", "kind", "sql"),
    [
        ("it's", "string", "'it''s'"),
        (None, "string", "CAST(NULL AS varchar)"),
        (None, "int", "CAST(NULL AS integer)"),
        (None, "timestamp", "CAST(NULL AS timestamp(6))"),
        (True, "boolean", "TRUE"),
        (False, "boolean", "FALSE"),
        (7, "int", "CAST(7 AS integer)"),
        (2**40, "bigint", "CAST(1099511627776 AS bigint)"),
        (1.5, "double", "CAST(1.5 AS double)"),
        (date(2026, 12, 10), "date", "DATE '2026-12-10'"),
        (None, "date", "CAST(NULL AS date)"),
        (
            datetime(2026, 12, 10, 22, 25, 27, 1, tzinfo=UTC),
            "timestamp",
            "CAST(TIMESTAMP '2026-12-10 22:25:27.000001' AS timestamp(6))",
        ),
    ],
)
def test_values_are_typed_and_escaped(value, kind, sql):
    assert rules_athena.value_sql(value, kind) == sql


@pytest.mark.parametrize(
    ("value", "kind"),
    [
        (1, "string"),
        ("1", "int"),
        (True, "int"),
        (float("nan"), "double"),
        (float("inf"), "double"),
        ("true", "boolean"),
        ("2026-12-10", "date"),
        (datetime(2026, 12, 10, tzinfo=UTC), "date"),
        (datetime(2026, 12, 10), "timestamp"),  # noqa: DTZ001 -- naive on purpose
    ],
)
def test_bad_values_are_rejected(value, kind):
    with pytest.raises(ValueError):
        rules_athena.value_sql(value, kind)


def test_names_are_validated():
    name = rules_athena.database_name(datetime(2026, 12, 14, 1, 2, 3, tzinfo=UTC), "0a1b2c3d")
    assert name == "ci_20261214010203_0a1b2c3d"
    with pytest.raises(ValueError):
        rules_athena.database_name(datetime(2026, 12, 14, tzinfo=UTC), "x'; DROP")
    assert rules_athena.bucket_of(f"s3://{BUCKET}/athena-results/ci/") == BUCKET
    for location in [f"s3://{BUCKET}/athena-results/writer/", f"s3://{BUCKET}/", "", None]:
        with pytest.raises(ValueError):
            rules_athena.bucket_of(location)
    with pytest.raises(ValueError):
        rules_athena.run(FakeAthena(), FakeS3(), "sec-live-ci", "sec_live_staged", {})
    with pytest.raises(ValueError):
        rules_athena.run(FakeAthena(), FakeS3(), "bad name", DATABASE, {})


WORKFLOW = (Path(__file__).resolve().parents[1] / ".github/workflows/rules-athena.yml").read_text()


def test_workflow_triggers_scope_and_credentials():
    head, jobs = WORKFLOW.split("jobs:\n", 1)
    assert re.findall(r"^  (\w+):", head.split("permissions:")[0], re.M) == [
        "pull_request",
        "schedule",
        "workflow_dispatch",
    ]
    assert re.findall(r"^      - '([^']+)'$", WORKFLOW, re.M) == [
        "detections/**",
        "pipeline/**",
        "ingestion/normaliser/**",
        "tools/rule_fixtures.py",
        "tools/rules_athena.py",
        ".github/workflows/rules-athena.yml",
    ]
    # Workflow-level token: read only; OIDC only inside the one job.
    assert "permissions:\n  contents: read\n" in head and "id-token" not in head
    assert re.findall(r"^  (\w+):", jobs, re.M) == ["athena"]
    assert re.search(r"permissions:\n      contents: read\n      id-token: write\n", jobs)
    # Fork pull requests and dispatches off main never assume the role.
    assert (
        "if: (github.event_name == 'schedule') || "
        "(github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main') || "
        "(github.event_name == 'pull_request' && "
        "github.event.pull_request.head.repo.full_name == github.repository)\n" in jobs
    )
    assert "persist-credentials: false" in jobs
    assert (
        "role-to-assume: arn:aws:iam::${{ secrets.AWS_SECURITY_ACCOUNT_ID }}"
        ":role/sec-ci-rules-security\n" in jobs
    )
    assert "mask-aws-account-id: true" in jobs
    assert "aws-region: us-east-1" in jobs
    assert not re.search(r"aws-(access-key-id|secret-access-key):", WORKFLOW)
    # Secrets only reach the credentials action, never a shell.
    runs = re.findall(r"^\s+(?:- )?run: (.*)$", jobs, re.M)
    assert runs == ["uv sync --locked", "make rules-athena"]
    assert "upload-artifact" not in WORKFLOW


def test_a_create_whose_polling_fails_is_still_dropped():
    # The CREATE TABLE ran; only its status poll failed.
    athena = FakeAthena(
        poll_error=lambda sql: sql.startswith("CREATE TABLE") and "`authentication`" in sql
    )
    with pytest.raises(rules_athena.AthenaError, match="create authentication: polling failed"):
        run(athena)
    assert f"DROP TABLE IF EXISTS `{DATABASE}`.`authentication`" in athena.statements
    create = next(sql for sql in athena.statements if "`authentication` (" in sql)
    assert athena.stopped == [f"q{athena.statements.index(create)}"]
    assert DATABASE not in athena.schemas()


def test_warehouse_files_s3_refuses_to_delete_are_a_failure(monkeypatch):
    monkeypatch.setattr(rules_athena.time, "sleep", lambda _: None)
    key = f"warehouse/{DATABASE}/api_activity/data/x.parquet"
    failures, out = run(FakeAthena(), FakeS3([key], refuse=3))
    assert failures == 1
    assert "cleanup: 1 warehouse file(s) not removed" in out
    assert key not in out


def test_a_transient_delete_error_is_retried(monkeypatch):
    monkeypatch.setattr(rules_athena.time, "sleep", lambda _: None)
    key = f"warehouse/{DATABASE}/api_activity/data/x.parquet"
    s3 = FakeS3([key], refuse=2)
    failures, _ = run(FakeAthena(), s3)
    assert failures == 0
    assert s3.deleted == [key]


def test_an_insert_whose_polling_fails_is_still_reset():
    # Each INSERT carrying S59's event commits, then its first status poll fails
    # (fires, cycle 2, and threshold_exact).
    def first_insert(sql):
        return sql.startswith("INSERT") and "163cd816" in sql

    athena = FakeAthena(poll_error=first_insert)
    failures, out = run(athena)
    assert "FAILED (insert api_activity: polling failed (ConnectionError))" in out
    reset = f'DELETE FROM "{DATABASE}"."api_activity"'  # noqa: S608 -- fixed test name
    failing = [i for i, sql in enumerate(athena.statements) if first_insert(sql)]
    assert len(failing) == 2
    assert all(athena.statements[i + 1] == reset for i in failing)
    # Only those cases fail: every other case starts from empty tables.
    assert failures == 2, out
    assert "logging_tampering/threshold_plus_1: ok (1, 1)" in out


def test_a_query_that_will_not_stop_aborts_the_run():
    athena = FakeAthena(hang=True, stop_works=False)
    clock = iter(range(0, 100_000, 10))
    runner = rules_athena.Runner(athena, WORKGROUP, sleep=lambda _: None, clock=lambda: next(clock))
    with pytest.raises(rules_athena.UnsettledQuery):
        runner.query("SELECT 1", "probe")


def test_dedup_must_map_the_rules_fields(monkeypatch):
    load = fixtures.load_case

    def as_list(path):
        case = copy.deepcopy(load(path))
        for expected in case.get("expect", []):
            for entry in expected:
                entry["dedup"] = list(entry["dedup"].values())
        return case

    monkeypatch.setattr(fixtures, "load_case", as_list)
    logging_only = {"logging_tampering": fixtures.load_rules()["logging_tampering"]}
    failures, out = run(FakeAthena(), rules=logging_only)
    assert "threshold_exact: FAILED (FixtureError)" in out
    assert failures == 5  # every case with an expected occurrence


def test_an_insert_that_will_not_stop_leaves_everything_in_place(monkeypatch):
    # The INSERT never reports finished, even after a stop: no reset, drop or
    # file deletion may race it; the database is left for a later cleanup.
    def stuck(sql):
        return sql.startswith("INSERT") and "163cd816" in sql

    class Stuck(FakeAthena):
        def accept(self, **kwargs):
            result = super().accept(**kwargs)
            if stuck(kwargs["QueryString"]):
                self.states[result["QueryExecutionId"]] = ("RUNNING", None)
            return result

    monkeypatch.setattr(rules_athena, "QUERY_TIMEOUT_S", -1)
    monkeypatch.setattr(rules_athena, "SETTLE_TIMEOUT_S", -1)
    athena = Stuck(stop_works=False)
    s3 = FakeS3([f"warehouse/{DATABASE}/api_activity/data/x.parquet"])
    with pytest.raises(rules_athena.UnsettledQuery):
        run(athena, s3)
    after = athena.statements[next(i for i, sql in enumerate(athena.statements) if stuck(sql)) :]
    assert not [sql for sql in after if sql.startswith(("DELETE", "DROP"))]
    assert s3.deleted == []
    assert DATABASE in athena.schemas()
    # Once it has finished, the recovery path removes everything.
    for query_id, (state, _) in list(athena.states.items()):
        if state == "RUNNING":
            athena.states[query_id] = ("SUCCEEDED", None)
    out = io.StringIO()
    assert rules_athena.cleanup_only(athena, s3, WORKGROUP, DATABASE, out) == 0
    assert DATABASE not in athena.schemas()
    assert s3.deleted == [f"warehouse/{DATABASE}/api_activity/data/x.parquet"]


def test_records_without_an_event_id_stay_distinct_and_dedupe_by_hash():
    case = fixtures.load_case(fixtures.case_paths("logging_tampering")["threshold_exact"])
    record = fixtures.cycle_records(case["cycles"][0])[0]
    first = {k: v for k, v in record.items() if k != "eventID"} | {"userAgent": "fixture ü"}
    second = first | {"eventTime": "2026-12-10T22:25:46Z"}
    staged = fixtures.Staged()
    staged.stage([first, second, copy.deepcopy(first)], "2026-12-10T22:30:00Z")
    rows = staged.tables["api_activity"]
    assert len(rows) == 2
    # The production normaliser's hash: canonical JSON without ASCII escaping.
    from ingestion.normaliser import handler  # noqa: PLC0415

    expected = hashlib.sha256(handler.canonical(first).encode("utf-8")).hexdigest()
    assert rows[expected]["event_uid"] == expected == rows[expected]["_record_hash"]


def test_an_accepted_insert_whose_response_is_lost_runs_once():
    athena = FakeAthena()
    athena.lose_response = lambda sql: sql.startswith("INSERT")
    failures, out = run(athena)
    assert failures == 0, out
    inserts = [sql for sql in athena.statements if sql.startswith("INSERT")]
    assert len(inserts) == len(set(athena.lost)) > 0  # each accepted once, response retried


def test_an_unconfirmed_submission_leaves_everything_in_place():
    athena = FakeAthena()
    athena.refuse_submit = lambda sql: sql.startswith("INSERT")
    s3 = FakeS3([f"warehouse/{DATABASE}/api_activity/data/x.parquet"])
    with pytest.raises(rules_athena.UnsettledQuery, match="submission not confirmed"):
        run(athena, s3)
    assert not [sql for sql in athena.statements if sql.startswith(("DELETE", "DROP"))]
    assert s3.deleted == []
    assert DATABASE in athena.schemas()


@pytest.mark.parametrize("stuck", ["DROP VIEW", "DROP TABLE", "DROP DATABASE"])
def test_a_drop_that_will_not_finish_stops_the_cleanup(monkeypatch, stuck):
    class Stuck(FakeAthena):
        def accept(self, **kwargs):
            result = super().accept(**kwargs)
            if kwargs["QueryString"].startswith(stuck):
                self.states[result["QueryExecutionId"]] = ("RUNNING", None)
            return result

    monkeypatch.setattr(rules_athena, "QUERY_TIMEOUT_S", -1)
    monkeypatch.setattr(rules_athena, "SETTLE_TIMEOUT_S", -1)
    athena = Stuck(stop_works=False)
    s3 = FakeS3([f"warehouse/{DATABASE}/api_activity/data/x.parquet"])
    failures, out = run(athena, s3)
    assert "cleanup incomplete: 1 query(ies) may still be running" in out
    drops = [sql for sql in athena.statements if sql.startswith("DROP")]
    assert drops[-1].startswith(stuck)  # nothing destructive after the stuck one
    assert s3.deleted == []
    assert failures >= 1
