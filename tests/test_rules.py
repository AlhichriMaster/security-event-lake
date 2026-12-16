"""Every rule's fixture cases on DuckDB (docs/plan.md 8.1 "Rules (fast)").

The Trino SQL Athena runs is transpiled with pinned sqlglot; the same cases run
on real Athena through tools/rules_athena.py ("Rules (truth)").
"""

import copy
import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import duckdb
import pytest
import sqlglot
from test_alerts import ARN as ALERT_ARN
from test_alerts import FakeTable

from pipeline import alerts, detect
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
    assert {"brute_force_burst", "logging_tampering", "root_account_use"} <= set(RULES)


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


def test_brute_force_burst_allow_lists_peers_horizon_and_escalates_once():
    # 1. allow_list.src_ip and allow_list.principal_key filter out matching records cleanly.
    case = fixtures.load_case(fixtures.case_paths("brute_force_burst")["threshold_exact"])
    suppressed = copy.deepcopy(RULES["brute_force_burst"])
    suppressed["allow_list"] = {
        "src_ip": ["192.0.2.50"],
        "principal_key": ["arn:aws:iam::111111111111:user/example-exact"],
    }
    assert fixtures.run_case(suppressed, case, duckdb_engine)[0][1] == []

    # 2. Removing the horizon anchor filter fails Reconcile's anchor bound check.
    unbounded = RULES["brute_force_burst"] | {
        "sql_text": RULES["brute_force_burst"]["sql_text"].replace(
            "AND event_time BETWEEN $anchor_start AND $anchor_end", ""
        )
    }
    boundary = fixtures.load_case(fixtures.case_paths("brute_force_burst")["window_boundary"])
    with pytest.raises(detect.DetectionError, match="outside the horizon"):
        fixtures.run_case(unbounded, boundary, duckdb_engine)

    # 3. Two 10-peer timestamp bursts >5m apart both cross once; intra-window tail does not.
    base_records = copy.deepcopy(
        fixtures.load_case(fixtures.case_paths("brute_force_burst")["threshold_exact"])["cycles"][
            0
        ]["records"]
    )[:10]
    peers_case = {
        "description": "two separated peer bursts",
        "cycles": [
            {
                "slot": "2026-12-10T22:45:00Z",
                "staged_at": "2026-12-10T22:42:00Z",
                "records": [
                    r
                    | {
                        "eventTime": "2026-12-10T22:30:00Z",
                        "eventID": f"00000000-0000-4000-8000-0000000010{i:02d}",
                    }
                    for i, r in enumerate(base_records)
                ]
                + [
                    r
                    | {
                        "eventTime": "2026-12-10T22:36:00Z",
                        "eventID": f"00000000-0000-4000-8000-0000000011{i:02d}",
                    }
                    for i, r in enumerate(base_records)
                ],
            }
        ],
        "expect": [[]],
    }
    staged_peers = fixtures.Staged()
    staged_peers.stage(peers_case["cycles"][0]["records"], "2026-12-10T22:42:00Z")
    hdr, raw_rows = duckdb_engine(RULES["brute_force_burst"], "2026-12-10T22:45:00Z", staged_peers)
    assert (
        len(fixtures.produced(RULES["brute_force_burst"], "2026-12-10T22:45:00Z", hdr, raw_rows))
        == 2
    )

    # 4. End-to-end "late success escalates once": DuckDB -> Reconcile -> AssignAlerts -> Notify.
    class _CycleTable(FakeTable):
        def query_table(self, **kwargs):
            if kwargs["KeyConditionExpression"] == "PK = :pk AND SK BETWEEN :start AND :end":
                values = kwargs["ExpressionAttributeValues"]
                keys = sorted(
                    key
                    for key in self.items
                    if key[0] == values[":pk"] and values[":start"] <= key[1] <= values[":end"]
                )
                return {"Items": [copy.deepcopy(self.items[key]) for key in keys]}
            return super().query_table(**kwargs)

        def check(self, kind, body):
            if (
                kind == "Put"
                and body.get("ConditionExpression")
                == "attribute_not_exists(PK) OR anchor_time = :anchor"
            ):
                item = body["Item"]
                old = self.items.get((item["PK"], item["SK"]))
                ok = (
                    old is None
                    or old["anchor_time"] == body["ExpressionAttributeValues"][":anchor"]
                )
                return (item["PK"], item["SK"]), ok, item
            return super().check(kind, body)

    fires = fixtures.load_case(fixtures.case_paths("brute_force_burst")["fires"])
    rule = RULES["brute_force_burst"]
    state = _CycleTable(owner=ALERT_ARN, page_size=50)
    published = []

    def fake_publish(**kwargs):
        published.append(json.loads(kwargs["Message"]) | {"Subject": kwargs["Subject"]})

    fake_sns = SimpleNamespace(publish=fake_publish)
    fake_cw = SimpleNamespace(put_metric_data=lambda **_kw: None)
    staged = fixtures.Staged()
    now_clk = [datetime(2026, 12, 10, 22, 35, 10, tzinfo=UTC)]

    def tick():
        now_clk[0] += timedelta(seconds=1)
        return now_clk[0]

    def step_cycle(slot):
        ev = {"slot": slot, "execution_arn": ALERT_ARN}
        h, rows = duckdb_engine(rule, slot, staged)
        rec = detect.reconcile_rule(
            rule,
            h,
            rows,
            slot=slot,
            execution_arn=ALERT_ARN,
            config=fixtures.CONFIG,
            state=state,
            now=tick,
        )
        alerts.assign_alerts(ev, rules={rule["id"]: rule}, state=state, now=tick)
        alerts.notify(
            ev,
            state=state,
            sns=fake_sns,
            topic_arn="arn:aws:sns:us-east-1:111111111111:t",
            cloudwatch=fake_cw,
            namespace="ns",
            now=tick,
        )
        return rec

    staged.stage(fires["cycles"][0]["records"], fires["cycles"][0]["staged_at"])
    c1 = step_cycle(fires["cycles"][0]["slot"])
    assert c1 == {"created": 3, "updated": 0, "retracted": 0, "unchanged": 0}
    assert len(published) == 3
    assert all(m["severity"] == "medium" for m in published)
    initial_ids = {tuple(sorted(m["dedup_values"].items())): m["alert_id"] for m in published}
    occ_c1 = {
        item["dedup_values"]["group_value"]: item
        for (pk, _sk), item in state.items.items()
        if pk == "OCC#brute_force_burst"
    }
    assert occ_c1["192.0.2.10"]["condition_event_time"] == "2026-12-10T22:30:09.000000Z"
    assert occ_c1["192.0.2.10"]["condition_staged_at"] == "2026-12-10T22:32:30.000000Z"
    assert occ_c1["192.0.2.20"]["condition_event_time"] == "2026-12-10T22:31:09.000000Z"
    assert occ_c1["192.0.2.20"]["condition_staged_at"] == "2026-12-10T22:32:30.000000Z"
    assert occ_c1["example-dist-user"]["condition_event_time"] == "2026-12-10T22:32:09.000000Z"
    assert occ_c1["example-dist-user"]["condition_staged_at"] == "2026-12-10T22:32:30.000000Z"

    staged.stage(fires["cycles"][1]["records"], fires["cycles"][1]["staged_at"])
    c2 = step_cycle(fires["cycles"][1]["slot"])
    assert c2 == {"created": 0, "updated": 2, "retracted": 0, "unchanged": 1}
    assert len(published) == 5  # +2 escalation notices only (not +3; +30m01s success stayed medium)
    escalated = published[3:]
    assert all(m["severity"] == "critical" for m in escalated)
    for m in escalated:
        assert m["alert_id"] == initial_ids[tuple(sorted(m["dedup_values"].items()))]
    occ_c2 = {
        item["dedup_values"]["group_value"]: item
        for (pk, _sk), item in state.items.items()
        if pk == "OCC#brute_force_burst"
    }
    assert occ_c2["192.0.2.10"]["condition_event_time"] == "2026-12-10T22:31:09.000000Z"
    assert occ_c2["192.0.2.10"]["condition_staged_at"] == "2026-12-10T23:02:00.000000Z"
    assert occ_c2["example-dist-user"]["condition_event_time"] == "2026-12-10T22:34:09.000000Z"
    assert occ_c2["example-dist-user"]["condition_staged_at"] == "2026-12-10T23:02:00.000000Z"
    assert occ_c2["192.0.2.20"]["condition_event_time"] == "2026-12-10T22:31:09.000000Z"
    assert occ_c2["192.0.2.20"]["condition_staged_at"] == "2026-12-10T22:32:30.000000Z"

    # Cycle 3: a second follow-up success on the already-critical IP burst must emit 0 new notices.
    extra_ok = copy.deepcopy(fires["cycles"][1]["records"][0]) | {
        "eventID": "00000000-0000-4000-8000-000000001999",
        "eventTime": "2026-12-10T22:32:00Z",
    }
    staged.stage([extra_ok], "2026-12-10T23:07:00Z")
    c3 = step_cycle("2026-12-10T23:10:00Z")
    assert c3 == {"created": 0, "updated": 0, "retracted": 0, "unchanged": 3}
    assert len(published) == 5

    # 5. Config invariants: lookback >= 2 * window and lookahead >= follow-up window.
    params = rule["params"]
    assert detect.duration(rule["lookback"]) >= 2 * timedelta(minutes=params["window_minutes"])
    assert detect.duration(rule["lookahead"]) >= timedelta(
        minutes=params["success_followup_minutes"]
    )

    # 6. Escalation boundary timing: exact +30m00s -> critical; == crossing or before -> medium.
    def make_failure(event_id, event_time, *, account_id="111111111111", user_name="alice"):
        rec = copy.deepcopy(base_records[0]) | {
            "eventID": event_id,
            "eventTime": event_time,
        }
        rec["userIdentity"] = dict(rec["userIdentity"])
        if account_id is None:
            rec.pop("recipientAccountId", None)
            rec["userIdentity"].pop("accountId", None)
        else:
            rec["recipientAccountId"] = account_id
            rec["userIdentity"]["accountId"] = account_id
        rec["userIdentity"]["userName"] = user_name
        return rec

    def make_success(event_id, event_time, *, user_name="alice"):
        rec = make_failure(event_id, event_time, user_name=user_name)
        rec["responseElements"] = {"ConsoleLogin": "Success"}
        rec.pop("errorMessage", None)
        return rec

    burst_10 = [
        make_failure(f"00000000-0000-4000-8000-0000000020{i:02d}", f"2026-12-10T22:30:{i:02d}Z")
        for i in range(10)
    ]

    for label, ok_time, want_severity in [
        ("exact_30m", "2026-12-10T23:00:09Z", "critical"),
        ("equal_crossing", "2026-12-10T22:30:09Z", "medium"),
        ("before_crossing", "2026-12-10T22:30:05Z", "medium"),
    ]:
        st = fixtures.Staged()
        st.stage(
            [*burst_10, make_success("00000000-0000-4000-8000-000000002999", ok_time)],
            "2026-12-10T23:02:00Z",
        )
        hdr_b, raw_b = duckdb_engine(rule, "2026-12-10T22:35:00Z", st)
        got = fixtures.produced(rule, "2026-12-10T22:35:00Z", hdr_b, raw_b)
        assert len(got) == 2, label
        assert all(item["severity"] == want_severity for item in got), label

    # 7. Account-less failure burst stays quiet instead of failing Detect's account check.
    acct_less = fixtures.Staged()
    acct_less.stage(
        [
            make_failure(
                f"00000000-0000-4000-8000-0000000030{i:02d}",
                f"2026-12-10T22:30:{i:02d}Z",
                account_id=None,
            )
            for i in range(10)
        ],
        "2026-12-10T22:32:00Z",
    )
    hdr_a, raw_a = duckdb_engine(rule, "2026-12-10T22:35:00Z", acct_less)
    assert fixtures.produced(rule, "2026-12-10T22:35:00Z", hdr_a, raw_a) == []

    # 8. High-volume (>50) burst: caps at 50 evidence UIDs, always retains crossing + success UIDs,
    # and fills remaining slots with newest failures (event_time DESC, event_uid ASC).
    old_5 = [
        make_failure(
            f"00000000-0000-4000-8000-0000000040{i:02d}",
            f"2026-12-10T22:30:{i:02d}Z",
            user_name="HIDDEN_DUE_TO_SECURITY_REASONS",
        )
        for i in range(5)
    ]
    crossing_uid = "00000000-0000-4000-8000-000000004100"
    peer_60 = [
        make_failure(
            f"00000000-0000-4000-8000-0000000041{i:02d}",
            "2026-12-10T22:30:09Z",
            user_name="HIDDEN_DUE_TO_SECURITY_REASONS",
        )
        for i in range(60)
    ]

    anchor_start, anchor_end = detect.horizon("2026-12-10T22:35:00Z", fixtures.CONFIG)
    hv_med = fixtures.Staged()
    hv_med.stage([*old_5, *peer_60], "2026-12-10T22:32:00Z")
    hdr_m, raw_m = duckdb_engine(rule, "2026-12-10T22:35:00Z", hv_med)
    assert len(raw_m) == 1
    occ_m = detect.occurrence(rule, hdr_m, raw_m[0], anchor_start, anchor_end)
    assert occ_m["severity"] == "medium"
    assert occ_m["event_count"] == 65
    assert len(occ_m["evidence_event_uids"]) == 50
    assert crossing_uid in occ_m["evidence_event_uids"]
    assert set(occ_m["evidence_event_uids"]) == {
        f"00000000-0000-4000-8000-0000000041{i:02d}" for i in range(50)
    }

    followup_uid = "ffffffff-ffff-4fff-8fff-ffffffffffff"
    hv_crit = fixtures.Staged()
    hv_crit.stage(
        [*old_5, *peer_60, make_success(followup_uid, "2026-12-10T22:32:00Z")],
        "2026-12-10T22:34:00Z",
    )
    hdr_c, raw_c = duckdb_engine(rule, "2026-12-10T22:35:00Z", hv_crit)
    assert len(raw_c) == 1
    occ_c = detect.occurrence(rule, hdr_c, raw_c[0], anchor_start, anchor_end)
    assert occ_c["severity"] == "critical"
    assert occ_c["event_count"] == 66
    assert len(occ_c["evidence_event_uids"]) == 50
    assert crossing_uid in occ_c["evidence_event_uids"]
    assert followup_uid in occ_c["evidence_event_uids"]
    assert set(occ_c["evidence_event_uids"]) == {
        *(f"00000000-0000-4000-8000-0000000041{i:02d}" for i in range(49)),
        followup_uid,
    }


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
