"""Every rule's fixture cases on DuckDB (docs/plan.md 8.1 "Rules (fast)").

The Trino SQL Athena runs is transpiled with pinned sqlglot; the same cases run
on real Athena through tools/rules_athena.py ("Rules (truth)").
"""

import copy
import json
from datetime import UTC, date, datetime, timedelta
from types import SimpleNamespace

import duckdb
import pytest
import sqlglot
from test_alerts import ARN as ALERT_ARN
from test_alerts import FakeTable

from pipeline import alerts, detect
from tools import geo_enrichment
from tools import rule_fixtures as fixtures

DUCKDB_TYPES = {
    "string": "VARCHAR",
    "boolean": "BOOLEAN",
    "int": "INTEGER",
    "bigint": "BIGINT",
    "double": "DOUBLE",
    "date": "DATE",
    "timestamp": "TIMESTAMP",
}
RULES = fixtures.load_rules()


def naive(value):
    """DuckDB TIMESTAMP has no zone: store UTC wall time."""
    if hasattr(value, "tzinfo") and value.tzinfo is not None:
        return value.astimezone(UTC).replace(tzinfo=None)
    return value


def _setup_duckdb(staged):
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
    geo_def = ", ".join(
        f'"{c["name"]}" {DUCKDB_TYPES[c["type"]]}' for c in fixtures.GEO_RANGES_COLUMNS
    )
    connection.execute(f'CREATE TABLE "staged"."geo_ranges" ({geo_def})')
    if staged.geo_ranges:
        geo_names = [column["name"] for column in fixtures.GEO_RANGES_COLUMNS]
        marks = ", ".join("?" for _ in geo_names)
        connection.executemany(
            f'INSERT INTO "staged"."geo_ranges" VALUES ({marks})',  # noqa: S608 -- fixed schema names
            [[naive(row[column]) for column in geo_names] for row in staged.geo_ranges],
        )
    obs_def = ", ".join(
        f'"{c["name"]}" {DUCKDB_TYPES[c["type"]]}'
        for c in fixtures.OBS_PRINCIPAL_OPERATION_DAILY_COLUMNS
    )
    connection.execute(f'CREATE TABLE "staged"."obs_principal_operation_daily" ({obs_def})')
    if staged.obs_principal_operation_daily:
        obs_names = [column["name"] for column in fixtures.OBS_PRINCIPAL_OPERATION_DAILY_COLUMNS]
        marks = ", ".join("?" for _ in obs_names)
        connection.executemany(
            f'INSERT INTO "staged"."obs_principal_operation_daily" VALUES ({marks})',  # noqa: S608
            [
                [naive(row[column]) for column in obs_names]
                for row in staged.obs_principal_operation_daily
            ],
        )
    obs_key_def = ", ".join(
        f'"{c["name"]}" {DUCKDB_TYPES[c["type"]]}' for c in fixtures.OBS_KEY_LOCATION_DAILY_COLUMNS
    )
    connection.execute(f'CREATE TABLE "staged"."obs_key_location_daily" ({obs_key_def})')
    if staged.obs_key_location_daily:
        obs_key_names = [column["name"] for column in fixtures.OBS_KEY_LOCATION_DAILY_COLUMNS]
        marks = ", ".join("?" for _ in obs_key_names)
        connection.executemany(
            f'INSERT INTO "staged"."obs_key_location_daily" VALUES ({marks})',  # noqa: S608
            [
                [naive(row[column]) for column in obs_key_names]
                for row in staged.obs_key_location_daily
            ],
        )
    for view_name in detect.CURATED_VIEWS:
        view_sql = sqlglot.transpile(
            geo_enrichment.render_view_sql(view_name, staged_db="staged", curated_db="staged"),
            read="trino",
            write="duckdb",
        )[0]
        connection.execute(f'CREATE OR REPLACE VIEW "staged"."{view_name}" AS {view_sql}')
    return connection


def duckdb_engine(rule, slot, staged):
    connection = _setup_duckdb(staged)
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
    assert {
        "brute_force_burst",
        "discovery_burst",
        "guardduty_correlation",
        "impossible_travel",
        "key_used_from_new_place",
        "logging_tampering",
        "root_account_use",
        "unusual_api_call",
    } <= set(RULES)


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


def test_pairs_include_exact_24h_exclude_24h_plus_1s():
    """Verify the consecutive_pairs CTE interface documented in fixture-inventory.md."""
    rule = RULES["impossible_travel"]
    case = fixtures.load_case(fixtures.case_paths("impossible_travel")["window_boundary"])
    staged = fixtures.Staged()
    staged.stage_geo(case["geo"])
    staged.stage(fixtures.cycle_records(case["cycles"][0]), case["cycles"][0]["staged_at"])
    connection = _setup_duckdb(staged)

    rendered = detect.render(rule, case["cycles"][0]["slot"], fixtures.CONFIG)
    prefix, sep, _ = rendered.partition("\nscored_pairs AS (")
    assert sep, "impossible_travel.sql must expose consecutive_pairs before scored_pairs"
    cte_query = (
        prefix.rstrip(",\n")
        + "\nSELECT principal_key, prev_event_uid, event_uid, gap_ms FROM consecutive_pairs"
    )
    rows = connection.execute(
        sqlglot.transpile(cte_query, read="trino", write="duckdb")[0]
    ).fetchall()
    by_principal = {r[0]: r[3] for r in rows}
    assert by_principal["arn:aws:iam::111111111111:user/user-24h-exact"] == 86_400_000
    assert "arn:aws:iam::111111111111:user/user-24h-plus-1s" not in by_principal


def test_impossible_travel_retraction_allow_lists_geo_and_edge_cases():
    """Verify lookback invariant, ASN/principal allow-lists, missing-geo gap, AssumedRole,
    geo_version update without re-notification, and full retraction -> alert withdrawn."""
    rule = RULES["impossible_travel"]
    assert detect.duration(rule["lookback"]) >= timedelta(hours=rule["params"]["max_gap_hours"])

    fires = fixtures.load_case(fixtures.case_paths("impossible_travel")["fires"])
    base_geo = fires["geo"]
    base_records = copy.deepcopy(fires["cycles"][0]["records"])

    # 1. allow_list.principal_key and allow_list.asn semantics.
    suppressed_principal = rule | {
        "allow_list": {"asn": [], "principal_key": ["arn:aws:iam::111111111111:user/alice"]}
    }
    assert fixtures.run_case(suppressed_principal, fires, duckdb_engine)[0][1] == []

    # Different ASNs in allow_list STILL fire; only matching ASN in allow_list suppresses.
    diff_asn = rule | {"allow_list": {"asn": ["64512", "64517"], "principal_key": []}}
    assert len(fixtures.run_case(diff_asn, fires, duckdb_engine)[0][1]) == 1

    same_asn_case = copy.deepcopy(fires)
    same_asn_case["geo"] = [entry | {"asn": 64512, "asn_org": "AS-Shared"} for entry in base_geo]
    shared_allowed_asn = rule | {"allow_list": {"asn": ["64512"], "principal_key": []}}
    assert fixtures.run_case(shared_allowed_asn, same_asn_case, duckdb_engine)[0][1] == []
    shared_other_asn = rule | {"allow_list": {"asn": ["64599"], "principal_key": []}}
    assert len(fixtures.run_case(shared_other_asn, same_asn_case, duckdb_engine)[0][1]) == 1

    # 2. Missing-geo intermediate login breaks consecutive pairing (A -> nogeo -> B).
    nogeo_mid = copy.deepcopy(fires)
    nogeo_mid["cycles"][0]["records"].append(
        copy.deepcopy(base_records[0])
        | {
            "eventID": "11111111-1111-4111-8111-000000000901",
            "eventTime": "2026-12-10T22:15:00Z",
            "sourceIPAddress": "192.0.2.99",
        }
    )
    assert fixtures.run_case(rule, nogeo_mid, duckdb_engine)[0][1] == []

    # 3. Replacement retraction: late intermediate >= 500 km retracts old pair & emits new pair.
    replace_case = copy.deepcopy(fires)
    replace_case["geo"] = [
        *base_geo,
        {
            "network": "203.0.113.10/32",
            "geo_country": "JP",
            "geo_city": "Far-10000",
            "geo_lat": 0.0,
            "geo_lon": 89.932036,
            "asn": 64590,
            "asn_org": "AS-Far",
        },
    ]
    replace_case["cycles"][0]["records"][1]["sourceIPAddress"] = "203.0.113.10"
    staged_rep = fixtures.Staged()
    staged_rep.stage_geo(replace_case["geo"])
    staged_rep.stage(replace_case["cycles"][0]["records"], "2026-12-10T22:32:00Z")
    hdr_r1, raw_r1 = duckdb_engine(rule, "2026-12-10T22:35:00Z", staged_rep)
    got_r1 = fixtures.produced(rule, "2026-12-10T22:35:00Z", hdr_r1, raw_r1)
    assert [g["occurrence_key"] for g in got_r1] == [
        f"{base_records[0]['eventID']}:{base_records[1]['eventID']}"
    ]
    mid_record = copy.deepcopy(base_records[0]) | {
        "eventID": "11111111-1111-4111-8111-000000000902",
        "eventTime": "2026-12-10T22:15:00Z",
        "sourceIPAddress": "203.0.113.6",
    }
    staged_rep.stage([mid_record], "2026-12-10T22:37:00Z")
    hdr_r2, raw_r2 = duckdb_engine(rule, "2026-12-10T22:40:00Z", staged_rep)
    got_r2 = fixtures.produced(rule, "2026-12-10T22:40:00Z", hdr_r2, raw_r2)
    assert len(got_r2) == 2
    assert {g["occurrence_key"] for g in got_r2} == {
        f"{base_records[0]['eventID']}:{mid_record['eventID']}",
        f"{mid_record['eventID']}:{base_records[1]['eventID']}",
    }

    # 4. AssumedRole logins fire and retract.
    assumed_id = {
        "type": "AssumedRole",
        "principalId": "AROAFEXAMPLE:s1",
        "arn": "arn:aws:sts::111111111111:assumed-role/SecRole/s1",
        "accountId": "111111111111",
        "sessionContext": {
            "sessionIssuer": {
                "type": "Role",
                "principalId": "AROAFEXAMPLE",
                "arn": "arn:aws:iam::111111111111:role/SecRole",
                "accountId": "111111111111",
                "userName": "SecRole",
            }
        },
    }
    assumed_case = copy.deepcopy(fires)
    for rec_item in assumed_case["cycles"][0]["records"]:
        rec_item["userIdentity"] = copy.deepcopy(assumed_id)
    assumed_case["expect"][0][0]["dedup"]["principal_key"] = (
        "arn:aws:iam::111111111111:role/SecRole"
    )
    assert len(fixtures.run_case(rule, assumed_case, duckdb_engine)[0][1]) == 1

    # 5. End-to-end retraction -> alert withdrawn + geo_version update without re-notification.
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

    retraction = fixtures.load_case(fixtures.case_paths("impossible_travel")["retraction"])
    state = _CycleTable(owner=ALERT_ARN, page_size=50)
    published = []

    def fake_publish(**kwargs):
        published.append(json.loads(kwargs["Message"]) | {"Subject": kwargs["Subject"]})

    fake_sns = SimpleNamespace(publish=fake_publish)
    fake_cw = SimpleNamespace(put_metric_data=lambda **_kw: None)
    now_clk = [datetime(2026, 12, 10, 22, 35, 10, tzinfo=UTC)]

    def tick():
        now_clk[0] += timedelta(seconds=1)
        return now_clk[0]

    def step_cycle(slot, staged_env):
        ev = {"slot": slot, "execution_arn": ALERT_ARN}
        h, rows = duckdb_engine(rule, slot, staged_env)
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

    staged_e2e = fixtures.Staged()
    staged_e2e.stage_geo(retraction["geo"])
    staged_e2e.stage(retraction["cycles"][0]["records"], retraction["cycles"][0]["staged_at"])
    r1 = step_cycle(retraction["cycles"][0]["slot"], staged_e2e)
    assert r1 == {"created": 1, "updated": 0, "retracted": 0, "unchanged": 0}
    assert len(published) == 1
    assert published[0]["severity"] == "high"
    alert_key = next(k for k in state.items if k[0].startswith("ALERT#") and k[1] == "ALERT")
    assert state.items[alert_key]["status"] == "open"
    occ_item = next(v for k, v in state.items.items() if k[0] == "OCC#impossible_travel")
    assert occ_item["geo_version"] == "city=fixture-v1;asn=fixture-v1"
    assert occ_item["condition_event_time"] == "2026-12-10T22:30:00.000000Z"
    assert occ_item["condition_staged_at"] == "2026-12-10T22:32:00.000000Z"

    # Refresh geo_version while pair stays active -> updated content, 0 extra SNS notices.
    staged_e2e.geo_ranges.clear()
    staged_e2e.stage_geo(
        [entry | {"geo_version": "city=fixture-v2;asn=fixture-v2"} for entry in retraction["geo"]]
    )
    r_geo = step_cycle(retraction["cycles"][0]["slot"], staged_e2e)
    assert r_geo == {"created": 0, "updated": 1, "retracted": 0, "unchanged": 0}
    assert len(published) == 1

    # Cycle 2: late midpoint retracts A:B and withdraws the alert with 0 new notices.
    staged_e2e.stage(retraction["cycles"][1]["records"], retraction["cycles"][1]["staged_at"])
    r2 = step_cycle(retraction["cycles"][1]["slot"], staged_e2e)
    assert r2 == {"created": 0, "updated": 0, "retracted": 1, "unchanged": 0}
    assert state.items[alert_key]["status"] == "withdrawn"
    assert state.items[alert_key]["event_count"] == 0
    assert len(published) == 1

    # 6. Exact equality checks: >= min_distance_km (fires) and > max_speed_kmh (strict, quiet).
    st_eq = fixtures.Staged()
    st_eq.stage_geo(fires["geo"])
    st_eq.stage(base_records, fires["cycles"][0]["staged_at"])
    con_eq = _setup_duckdb(st_eq)
    rendered_eq = detect.render(rule, fires["cycles"][0]["slot"], fixtures.CONFIG)
    prefix_eq, sep_eq, _ = rendered_eq.partition("\nSELECT\n")
    assert sep_eq
    q_scored = (
        prefix_eq + "\nSELECT distance_km, (distance_km * 3600000.0) / gap_ms FROM scored_pairs"
    )
    exact_dist, exact_speed = con_eq.execute(
        sqlglot.transpile(q_scored, read="trino", write="duckdb")[0]
    ).fetchone()
    assert (
        len(
            fixtures.run_case(
                rule
                | {
                    "params": {
                        "min_distance_km": exact_dist,
                        "max_speed_kmh": 900,
                        "max_gap_hours": 24,
                    }
                },
                fires,
                duckdb_engine,
            )[0][1]
        )
        == 1
    )
    assert (
        fixtures.run_case(
            rule
            | {
                "params": {
                    "min_distance_km": 500,
                    "max_speed_kmh": exact_speed,
                    "max_gap_hours": 24,
                }
            },
            fires,
            duckdb_engine,
        )[0][1]
        == []
    )


def test_unusual_api_call_gating_allow_lists_retraction_and_edge_cases():
    """Verify lookback invariant, allow-lists, brand-new/sensitive/wrong-service ops,
    exact maturity boundary, interior-day retraction E2E, late maturity upgrade,
    baseline gating, horizon contract, and fixture/dbt parity."""
    from pathlib import Path  # noqa: PLC0415

    import jinja2  # noqa: PLC0415

    rule = RULES["unusual_api_call"]
    params = rule["params"]
    assert detect.duration(rule["lookback"]) >= timedelta(days=params["baseline_days"])

    acct = "111111111111"
    slot = "2026-12-20T12:00:00Z"
    staged_at = "2026-12-20T11:55:00Z"
    built_through = date(2026, 12, 19)

    def mk(eid, etime, user, source, name, *, error_code=None):
        item = {
            "eventVersion": "1.11",
            "userIdentity": {
                "type": "IAMUser",
                "principalId": f"AIDAEXAMPLE{user.upper().replace('-', '')[:10]}",
                "arn": f"arn:aws:iam::{acct}:user/{user}",
                "accountId": acct,
                "userName": user,
            },
            "eventTime": etime,
            "eventSource": source,
            "eventName": name,
            "awsRegion": "us-east-1",
            "sourceIPAddress": "192.0.2.10",
            "userAgent": "aws-cli/2.0 fixture",
            "requestParameters": None,
            "responseElements": None,
            "eventID": eid,
            "readOnly": True,
            "eventType": "AwsApiCall",
            "managementEvent": True,
            "recipientAccountId": acct,
        }
        if error_code is not None:
            item["errorCode"] = error_code
        return item

    def eval_staged(st, target_rule=rule, target_slot=slot):
        h, rows = duckdb_engine(target_rule, target_slot, st)
        return fixtures.produced(target_rule, target_slot, h, rows)

    # 1. allow_list.principal_key and allow_list.operations suppress candidates while
    # allow-listed historic calls still establish 30-day maturity.
    st_allow = fixtures.Staged()
    st_allow.stage(
        [
            mk(
                "33333333-3333-4333-8333-000000000101",
                "2026-11-19T10:00:00Z",
                "alice",
                "sts.amazonaws.com",
                "GetCallerIdentity",
            ),
            mk(
                "33333333-3333-4333-8333-000000000102",
                "2026-12-20T10:00:00Z",
                "alice",
                "ec2.amazonaws.com",
                "DescribeInstances",
            ),
            mk(
                "33333333-3333-4333-8333-000000000103",
                "2026-12-20T10:01:00Z",
                "bob",
                "ec2.amazonaws.com",
                "DescribeVpcs",
            ),
        ],
        staged_at,
    )
    st_allow.rebuild_obs_principal_operation_daily(
        built_through=built_through, built_at=fixtures.utc(staged_at)
    )
    allow_ops = rule | {
        "allow_list": {
            "principal_key": [],
            "operations": [
                "sts.amazonaws.com:GetCallerIdentity",
                "ec2.amazonaws.com:DescribeInstances",
            ],
        }
    }
    got_ops = eval_staged(st_allow, target_rule=allow_ops)
    assert [(g["dedup"]["principal_key"], g["dedup"]["event_name"]) for g in got_ops] == [
        (f"arn:aws:iam::{acct}:user/bob", "DescribeVpcs")
    ]
    # Historic allow-listed call still matures alice for non-allow-listed ops.
    allow_hist_only = rule | {
        "allow_list": {"principal_key": [], "operations": ["sts.amazonaws.com:GetCallerIdentity"]}
    }
    got_hist = {
        g["dedup"]["principal_key"]: g for g in eval_staged(st_allow, target_rule=allow_hist_only)
    }
    assert got_hist[f"arn:aws:iam::{acct}:user/alice"]["severity"] == "medium"
    assert got_hist[f"arn:aws:iam::{acct}:user/alice"]["baseline_confidence"] == "high"
    allow_pk = rule | {
        "allow_list": {"principal_key": [f"arn:aws:iam::{acct}:user/alice"], "operations": []}
    }
    assert [g["dedup"]["principal_key"] for g in eval_staged(st_allow, target_rule=allow_pk)] == [
        f"arn:aws:iam::{acct}:user/bob"
    ]

    # 2. Brand-new principal: non-sensitive -> low/low, all 4 sensitive ops -> high/low,
    # wrong-service ec2.amazonaws.com:CreateAccessKey -> low/low.
    st_new = fixtures.Staged()
    st_new.stage(
        [
            mk(
                "33333333-3333-4333-8333-000000000201",
                "2026-12-20T10:00:00Z",
                "brandnew",
                "ec2.amazonaws.com",
                "DescribeInstances",
            ),
            mk(
                "33333333-3333-4333-8333-000000000202",
                "2026-12-20T10:01:00Z",
                "brandnew",
                "iam.amazonaws.com",
                "CreateAccessKey",
            ),
            mk(
                "33333333-3333-4333-8333-000000000203",
                "2026-12-20T10:02:00Z",
                "brandnew",
                "iam.amazonaws.com",
                "AttachUserPolicy",
            ),
            mk(
                "33333333-3333-4333-8333-000000000204",
                "2026-12-20T10:03:00Z",
                "brandnew",
                "s3.amazonaws.com",
                "PutBucketPolicy",
            ),
            mk(
                "33333333-3333-4333-8333-000000000205",
                "2026-12-20T10:04:00Z",
                "brandnew",
                "secretsmanager.amazonaws.com",
                "GetSecretValue",
            ),
            mk(
                "33333333-3333-4333-8333-000000000206",
                "2026-12-20T10:05:00Z",
                "brandnew",
                "ec2.amazonaws.com",
                "CreateAccessKey",
            ),
        ],
        staged_at,
    )
    st_new.rebuild_obs_principal_operation_daily(
        built_through=built_through, built_at=fixtures.utc(staged_at)
    )
    by_op = {
        (g["dedup"]["event_source"], g["dedup"]["event_name"]): (
            g["severity"],
            g["baseline_confidence"],
        )
        for g in eval_staged(st_new)
    }
    assert by_op == {
        ("ec2.amazonaws.com", "DescribeInstances"): ("low", "low"),
        ("iam.amazonaws.com", "CreateAccessKey"): ("high", "low"),
        ("iam.amazonaws.com", "AttachUserPolicy"): ("high", "low"),
        ("s3.amazonaws.com", "PutBucketPolicy"): ("high", "low"),
        ("secretsmanager.amazonaws.com", "GetSecretValue"): ("high", "low"),
        ("ec2.amazonaws.com", "CreateAccessKey"): ("low", "low"),
    }

    # 3. Exact maturity timestamp boundary: t - 30d -> medium/high; t - 30d + 1s -> low/low.
    st_mat = fixtures.Staged()
    st_mat.stage(
        [
            mk(
                "33333333-3333-4333-8333-000000000301",
                "2026-11-20T10:00:00Z",
                "exact",
                "s3.amazonaws.com",
                "ListBuckets",
            ),
            mk(
                "33333333-3333-4333-8333-000000000302",
                "2026-12-20T10:00:00Z",
                "exact",
                "ec2.amazonaws.com",
                "DescribeInstances",
            ),
            mk(
                "33333333-3333-4333-8333-000000000303",
                "2026-11-20T10:00:01Z",
                "minus1s",
                "s3.amazonaws.com",
                "ListBuckets",
            ),
            mk(
                "33333333-3333-4333-8333-000000000304",
                "2026-12-20T10:00:00Z",
                "minus1s",
                "ec2.amazonaws.com",
                "DescribeInstances",
            ),
        ],
        staged_at,
    )
    st_mat.rebuild_obs_principal_operation_daily(
        built_through=built_through, built_at=fixtures.utc(staged_at)
    )
    by_user = {
        g["dedup"]["principal_key"].rsplit("/", 1)[1]: (g["severity"], g["baseline_confidence"])
        for g in eval_staged(st_mat)
    }
    assert by_user == {"exact": ("medium", "high"), "minus1s": ("low", "low")}

    # 4 & 5. Interior-day (t - 5d) retraction E2E + late maturity upgrade (low -> high).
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

    def make_step(state_tbl, published_list, clock_ref):
        fake_sns = SimpleNamespace(
            publish=lambda **kw: published_list.append(
                json.loads(kw["Message"]) | {"Subject": kw["Subject"]}
            )
        )
        fake_cw = SimpleNamespace(put_metric_data=lambda **_kw: None)

        def tick():
            clock_ref[0] += timedelta(seconds=1)
            return clock_ref[0]

        def step(st, cur_slot):
            ev = {"slot": cur_slot, "execution_arn": ALERT_ARN}
            h, rows = duckdb_engine(rule, cur_slot, st)
            rec = detect.reconcile_rule(
                rule,
                h,
                rows,
                slot=cur_slot,
                execution_arn=ALERT_ARN,
                config=fixtures.CONFIG,
                state=state_tbl,
                now=tick,
            )
            alerts.assign_alerts(ev, rules={rule["id"]: rule}, state=state_tbl, now=tick)
            alerts.notify(
                ev,
                state=state_tbl,
                sns=fake_sns,
                topic_arn="arn:aws:sns:us-east-1:111111111111:t",
                cloudwatch=fake_cw,
                namespace="ns",
                now=tick,
            )
            return rec

        return step

    # 4. Pure interior-day (t - 5d) late arrival retracts & withdraws alert with 0 extra notices.
    st_ret = fixtures.Staged()
    st_ret.stage(
        [
            mk(
                "33333333-3333-4333-8333-000000000401",
                "2026-11-19T10:00:00Z",
                "alice",
                "s3.amazonaws.com",
                "ListBuckets",
            ),
            mk(
                "33333333-3333-4333-8333-000000000402",
                "2026-12-20T10:00:00Z",
                "alice",
                "ec2.amazonaws.com",
                "DescribeInstances",
            ),
        ],
        staged_at,
    )
    st_ret.rebuild_obs_principal_operation_daily(
        built_through=built_through, built_at=fixtures.utc(staged_at)
    )
    ret_tbl, ret_pub, ret_clk = (
        _CycleTable(owner=ALERT_ARN, page_size=50),
        [],
        [datetime(2026, 12, 20, 12, 0, 10, tzinfo=UTC)],
    )
    ret_step = make_step(ret_tbl, ret_pub, ret_clk)
    assert ret_step(st_ret, slot) == {"created": 1, "updated": 0, "retracted": 0, "unchanged": 0}
    assert len(ret_pub) == 1
    alert_key = next(k for k in ret_tbl.items if k[0].startswith("ALERT#") and k[1] == "ALERT")
    assert ret_tbl.items[alert_key]["status"] == "open"
    st_ret.stage(
        [
            mk(
                "33333333-3333-4333-8333-000000000403",
                "2026-12-15T10:00:00Z",
                "alice",
                "ec2.amazonaws.com",
                "DescribeInstances",
            )
        ],
        "2026-12-20T12:02:00Z",
    )
    st_ret.rebuild_obs_principal_operation_daily(
        built_through=built_through, built_at=fixtures.utc("2026-12-20T12:02:00Z")
    )
    assert ret_step(st_ret, "2026-12-20T12:05:00Z") == {
        "created": 0,
        "updated": 0,
        "retracted": 1,
        "unchanged": 0,
    }
    assert ret_tbl.items[alert_key]["status"] == "withdrawn"
    assert ret_tbl.items[alert_key]["event_count"] == 0
    assert len(ret_pub) == 1

    # 5. Late historic maturity (t - 31d) upgrades baseline_confidence low->high and low->medium.
    st_upg = fixtures.Staged()
    st_upg.stage(
        [
            mk(
                "33333333-3333-4333-8333-000000000501",
                "2026-12-20T10:00:00Z",
                "alice",
                "ec2.amazonaws.com",
                "DescribeInstances",
            )
        ],
        staged_at,
    )
    st_upg.rebuild_obs_principal_operation_daily(
        built_through=built_through, built_at=fixtures.utc(staged_at)
    )
    upg_tbl, upg_pub, upg_clk = (
        _CycleTable(owner=ALERT_ARN, page_size=50),
        [],
        [datetime(2026, 12, 20, 12, 0, 10, tzinfo=UTC)],
    )
    upg_step = make_step(upg_tbl, upg_pub, upg_clk)
    assert upg_step(st_upg, slot) == {"created": 1, "updated": 0, "retracted": 0, "unchanged": 0}
    assert len(upg_pub) == 1 and upg_pub[0]["severity"] == "low"
    occ_key = next(k for k in upg_tbl.items if k[0] == "OCC#unusual_api_call")
    assert upg_tbl.items[occ_key]["baseline_confidence"] == "low"
    st_upg.stage(
        [
            mk(
                "33333333-3333-4333-8333-000000000502",
                "2026-11-19T10:00:00Z",
                "alice",
                "s3.amazonaws.com",
                "ListBuckets",
            )
        ],
        "2026-12-20T12:02:00Z",
    )
    st_upg.rebuild_obs_principal_operation_daily(
        built_through=built_through, built_at=fixtures.utc("2026-12-20T12:02:00Z")
    )
    assert upg_step(st_upg, "2026-12-20T12:05:00Z") == {
        "created": 0,
        "updated": 1,
        "retracted": 0,
        "unchanged": 0,
    }
    assert upg_tbl.items[occ_key]["baseline_confidence"] == "high"
    assert upg_tbl.items[occ_key]["severity"] == "medium"
    assert len(upg_pub) == 2 and upg_pub[1]["severity"] == "medium"
    assert upg_pub[1]["alert_id"] == upg_pub[0]["alert_id"]

    # 6. Baseline gating via detect.detect.
    for label, marker_item, expect_skipped in [
        ("stale_date", {"obs_built_through": "2026-12-18", "obs_build_status": "ready"}, True),
        (
            "building_status",
            {"obs_built_through": "2026-12-19", "obs_build_status": "building"},
            True,
        ),
        ("failed_status", {"obs_built_through": "2026-12-19", "obs_build_status": "failed"}, True),
        ("fresh_ready", {"obs_built_through": "2026-12-19", "obs_build_status": "ready"}, False),
    ]:
        started = []
        ops_msgs = []
        fake_athena = SimpleNamespace(
            start_query_execution=lambda _s=started, **kw: (
                _s.append(kw) or {"QueryExecutionId": "q1"}
            ),
            get_query_execution=lambda **_kw: {
                "QueryExecution": {"Status": {"State": "SUCCEEDED"}}
            },
            stop_query_execution=lambda **_kw: None,
        )
        fake_state = SimpleNamespace(get_item=lambda _m=marker_item, **_kw: {"Item": _m})
        fake_ops = SimpleNamespace(
            publish=lambda _o=ops_msgs, **kw: _o.append(json.loads(kw["Message"]))
        )
        res = detect.detect(
            {"slot": slot},
            config=fixtures.CONFIG,
            rules={rule["id"]: rule},
            athena=fake_athena,
            state=fake_state,
            sns=fake_ops,
            remaining_ms=lambda: 300_000,
        )
        if expect_skipped:
            assert res["skipped"] == ["unusual_api_call"], label
            assert (
                started == [] and len(ops_msgs) == 1 and ops_msgs[0]["type"] == "baseline_gated"
            ), label
        else:
            assert res["skipped"] == [] and len(started) == 1 and ops_msgs == [], label

    # 7. Horizon contract enforcement.
    unbounded = rule | {
        "sql_text": rule["sql_text"].replace(
            "WHERE event_time BETWEEN $anchor_start AND $anchor_end", "WHERE 1 = 1"
        )
    }
    boundary = fixtures.load_case(fixtures.case_paths("unusual_api_call")["window_boundary"])
    with pytest.raises(detect.DetectionError, match="outside the horizon"):
        fixtures.run_case(unbounded, boundary, duckdb_engine)

    # 8. Fixture rebuild_obs_principal_operation_daily matches dbt model SQL on DuckDB.
    st_par = fixtures.Staged()
    st_par.stage(
        [
            mk(
                "33333333-3333-4333-8333-000000000801",
                "2026-12-15T10:00:00Z",
                "alice",
                "s3.amazonaws.com",
                "ListBuckets",
            ),
            mk(
                "33333333-3333-4333-8333-000000000802",
                "2026-12-15T11:00:00Z",
                "alice",
                "s3.amazonaws.com",
                "ListBuckets",
                error_code="AccessDenied",
            ),
            mk(
                "33333333-3333-4333-8333-000000000803",
                "2026-12-19T12:00:00Z",
                "bob",
                "ec2.amazonaws.com",
                "DescribeVpcs",
            ),
            mk(
                "33333333-3333-4333-8333-000000000804",
                "2026-12-20T09:00:00Z",
                "bob",
                "ec2.amazonaws.com",
                "DescribeVpcs",
            ),
        ],
        staged_at,
    )
    st_par.rebuild_obs_principal_operation_daily(
        built_through=built_through, built_at=fixtures.utc(staged_at)
    )
    con_par = _setup_duckdb(st_par)
    env = jinja2.Environment(autoescape=False, extensions=["jinja2.ext.do"])  # noqa: S701 -- SQL
    env.globals.update(
        var=lambda name, default=None: {
            "end": built_through.isoformat(),
            "built_at": "2026-12-20 11:55:00",
        }.get(name, default),
        config=lambda **_kw: "",
        source=lambda _s, t: f'"staged"."{t}"',
        is_incremental=lambda: False,
        invocation_id="fixture",
    )
    dbt_sql = env.from_string(
        (Path(fixtures.ROOT) / "transform/models/obs_principal_operation_daily.sql").read_text()
    ).render()
    duck_dbt_sql = sqlglot.transpile(dbt_sql, read="trino", write="duckdb")[0]
    dbt_rows = con_par.execute(duck_dbt_sql).fetchall()
    proj = (
        "SELECT obs_date, account_id, principal_key, event_source, event_name, "
        "event_count, success_count, first_event_time, last_event_time, max_staged_at FROM "
    )
    dbt_keys = sorted(
        con_par.execute(f"WITH m AS ({duck_dbt_sql}) {proj} m ORDER BY 1,2,3,4,5").fetchall()
    )
    fix_keys = sorted(
        con_par.execute(
            f'{proj} "staged"."obs_principal_operation_daily" ORDER BY 1,2,3,4,5'
        ).fetchall()
    )
    assert dbt_rows and fix_keys == dbt_keys


def test_discovery_burst_allow_lists_peers_both_branches_cap_and_retraction():
    """Verify lookback invariant, allow-lists, simultaneous branch crossings,
    service scoping & case sensitivity, separated peer bursts, 50-UID evidence cap,
    end-to-end retraction reusing open alerts, Stratus S58 quietness, and horizon check."""
    rule = RULES["discovery_burst"]
    params = rule["params"]
    assert detect.duration(rule["lookback"]) >= 2 * timedelta(minutes=params["window_minutes"])

    acct = "111111111111"
    slot = "2026-12-20T12:15:00Z"
    staged_at = "2026-12-20T12:12:00Z"
    base_dt = datetime(2026, 12, 20, 12, 0, 0, tzinfo=UTC)

    def fmt(dt):
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    def mk(eid, etime, user, source, name, *, error_code=None):
        item = {
            "eventVersion": "1.11",
            "userIdentity": {
                "type": "IAMUser",
                "principalId": f"AIDAEX{user.upper().replace('-', '')[:12]}",
                "arn": f"arn:aws:iam::{acct}:user/{user}",
                "accountId": acct,
                "userName": user,
            },
            "eventTime": etime,
            "eventSource": source,
            "eventName": name,
            "awsRegion": "us-east-1",
            "sourceIPAddress": "192.0.2.30",
            "userAgent": "aws-cli/2.0 fixture",
            "requestParameters": None,
            "responseElements": None,
            "eventID": eid,
            "readOnly": True,
            "eventType": "AwsApiCall",
            "managementEvent": True,
            "recipientAccountId": acct,
        }
        if error_code is not None:
            item["errorCode"] = error_code
        return item

    def eval_staged(st, target_rule=rule, target_slot=slot):
        h, rows = duckdb_engine(target_rule, target_slot, st)
        return fixtures.produced(target_rule, target_slot, h, rows)

    # 1. allow_list.principal_key and allow_list.operations suppress bursts.
    exact = fixtures.load_case(fixtures.case_paths("discovery_burst")["threshold_exact"])
    no_disc_pk = rule | {
        "allow_list": {
            "principal_key": [f"arn:aws:iam::{acct}:user/user-te-disc"],
            "operations": [],
        }
    }
    assert [
        g["dedup"]["burst_type"] for g in fixtures.run_case(no_disc_pk, exact, duckdb_engine)[0][1]
    ] == ["denied"]
    no_den_op = rule | {
        "allow_list": {
            "principal_key": [],
            "operations": ["ec2.amazonaws.com:RunInstances"],
        }
    }
    assert [
        g["dedup"]["burst_type"] for g in fixtures.run_case(no_den_op, exact, duckdb_engine)[0][1]
    ] == ["distinct_ops"]

    # 2. Same event crossing BOTH distinct_ops (30th) and denied (20th) emits both.
    both_recs = [
        mk(
            f"55555555-5555-4555-8555-0000000001{i:02d}",
            fmt(base_dt + timedelta(seconds=i)),
            "both-user",
            "ec2.amazonaws.com",
            f"ListItem{i:02d}",
            error_code="AccessDenied" if i >= 10 else None,
        )
        for i in range(30)
    ]
    st_both = fixtures.Staged()
    st_both.stage(both_recs, staged_at)
    got_both = eval_staged(st_both)
    assert {g["occurrence_key"] for g in got_both} == {
        "distinct_ops:55555555-5555-4555-8555-000000000129",
        "denied:55555555-5555-4555-8555-000000000129",
    }

    # 3. Same event_name across different services counts distinctly; lowercase list* ignored.
    svc_recs = [
        mk(
            f"55555555-5555-4555-8555-0000000002{i:02d}",
            fmt(base_dt + timedelta(seconds=i)),
            "svc-user",
            f"svc{i:02d}.amazonaws.com",
            "ListItems",
        )
        for i in range(29)
    ] + [
        mk(
            "55555555-5555-4555-8555-000000000299",
            fmt(base_dt + timedelta(seconds=29)),
            "svc-user",
            "extra.amazonaws.com",
            "listItems",  # lowercase must NOT match case-sensitive List%
        )
    ]
    st_svc = fixtures.Staged()
    st_svc.stage(svc_recs, staged_at)
    assert eval_staged(st_svc) == []
    st_svc.stage(
        [
            mk(
                "55555555-5555-4555-8555-000000000298",
                fmt(base_dt + timedelta(seconds=30)),
                "svc-user",
                "svc29.amazonaws.com",
                "ListItems",
            )
        ],
        staged_at,
    )
    assert len(eval_staged(st_svc)) == 1

    # 4. Two timestamp-peer bursts separated by >10m (11m) both cross once; >50 caps at 50.
    def peer_burst(prefix, when):
        return [
            mk(
                f"55555555-5555-4555-8555-{prefix:04d}{i:08d}",
                fmt(when),
                "peer-user",
                "ec2.amazonaws.com",
                "RunInstances",
                error_code="AccessDenied",
            )
            for i in range(20)
        ]

    st_peers = fixtures.Staged()
    st_peers.stage(
        peer_burst(301, base_dt) + peer_burst(302, base_dt + timedelta(minutes=11)), staged_at
    )
    assert len(eval_staged(st_peers)) == 2

    cap_crossing_uid = "ffffffff-ffff-4fff-8fff-ffffffffffff"
    # 29 distinct ops at t=0s + 30 repeated calls to List00 at t=5s (still 29 distinct -> no cross),
    # then the 30th distinct op at t=10s with a lexically largest UID (sorts past index 50).
    # Proves raw SQL caps at 50 AND crossing-first + distinct-op-first ranking keeps all 30 ops.
    cap_recs = (
        [
            mk(
                f"11111111-1111-4111-8111-0000000000{i:02d}",
                fmt(base_dt),
                "cap-user",
                "ec2.amazonaws.com",
                f"List{i:02d}",
            )
            for i in range(29)
        ]
        + [
            mk(
                f"22222222-2222-4222-8222-0000000000{i:02d}",
                fmt(base_dt + timedelta(seconds=5)),
                "cap-user",
                "ec2.amazonaws.com",
                "List00",
            )
            for i in range(30)
        ]
        + [
            mk(
                cap_crossing_uid,
                fmt(base_dt + timedelta(seconds=10)),
                "cap-user",
                "ec2.amazonaws.com",
                "List29",
            )
        ]
    )
    st_cap = fixtures.Staged()
    st_cap.stage(cap_recs, staged_at)
    h_cap, r_cap = duckdb_engine(rule, slot, st_cap)
    anchor_start, anchor_end = detect.horizon(slot, fixtures.CONFIG)
    assert len(r_cap) == 1
    raw_evidence = json.loads(r_cap[0][h_cap.index("evidence_event_uids")])
    assert len(raw_evidence) == 50
    assert cap_crossing_uid in raw_evidence
    # Distinct-op-first ranking guarantees all 29 earlier distinct ops appear in evidence
    # despite 30 more-recent duplicate List00 calls.
    distinct_first_uids = {f"11111111-1111-4111-8111-0000000000{i:02d}" for i in range(1, 29)}
    assert distinct_first_uids <= set(raw_evidence)
    occ_cap = detect.occurrence(rule, h_cap, r_cap[0], anchor_start, anchor_end)
    assert occ_cap["event_count"] == 60
    assert len(occ_cap["evidence_event_uids"]) == 50
    assert cap_crossing_uid in occ_cap["evidence_event_uids"]

    # 5. End-to-end retraction: Cycle 1 -> 2 alerts / 2 notices; Cycle 2 -> shifts crossings,
    # retracts old 2 occurrences, reuses same 2 open alerts with 0 extra SNS notices.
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

    retraction = fixtures.load_case(fixtures.case_paths("discovery_burst")["retraction"])
    state = _CycleTable(owner=ALERT_ARN, page_size=50)
    published = []
    fake_sns = SimpleNamespace(
        publish=lambda **kw: published.append(
            json.loads(kw["Message"]) | {"Subject": kw["Subject"]}
        )
    )
    fake_cw = SimpleNamespace(put_metric_data=lambda **_kw: None)
    clock_ref = [datetime(2026, 12, 20, 12, 15, 10, tzinfo=UTC)]

    def tick():
        clock_ref[0] += timedelta(seconds=1)
        return clock_ref[0]

    def step_cycle(st, cur_slot):
        ev = {"slot": cur_slot, "execution_arn": ALERT_ARN}
        h, rows = duckdb_engine(rule, cur_slot, st)
        rec = detect.reconcile_rule(
            rule,
            h,
            rows,
            slot=cur_slot,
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

    st_ret = fixtures.Staged()
    st_ret.stage(retraction["cycles"][0]["records"], retraction["cycles"][0]["staged_at"])
    assert step_cycle(st_ret, retraction["cycles"][0]["slot"]) == {
        "created": 2,
        "updated": 0,
        "retracted": 0,
        "unchanged": 0,
    }
    assert len(published) == 2
    initial_alert_ids = {m["alert_id"] for m in published}
    st_ret.stage(retraction["cycles"][1]["records"], retraction["cycles"][1]["staged_at"])
    assert step_cycle(st_ret, retraction["cycles"][1]["slot"]) == {
        "created": 2,
        "updated": 0,
        "retracted": 2,
        "unchanged": 0,
    }
    assert len(published) == 2
    active_alerts = {
        k[0]: v for k, v in state.items.items() if k[0].startswith("ALERT#") and k[1] == "ALERT"
    }
    assert {v["alert_id"] for v in active_alerts.values()} == initial_alert_ids
    assert all(v["status"] == "open" for v in active_alerts.values())

    # 6. Committed Stratus capture S58 (20 distinct discovery ops, 0 denials) stays quiet.
    s58_records = json.loads(
        (
            fixtures.ROOT / "tests/fixtures/cloudtrail/stratus/cloudtrail-stop/records.json"
        ).read_text()
    )
    st_s58 = fixtures.Staged()
    st_s58.stage(s58_records, "2026-12-10T22:45:00Z")
    s58_slot = max(r["eventTime"] for r in s58_records).replace("Z", "+00:00")
    s58_slot_iso = (
        (datetime.fromisoformat(s58_slot) + timedelta(minutes=5))
        .astimezone(UTC)
        .strftime("%Y-%m-%dT%H:%M:%SZ")
    )
    assert eval_staged(st_s58, target_slot=s58_slot_iso) == []

    # 7. Periodic poller volume check: 20 distinct ops every 15m over 12h (960 events,
    # 960 separate runs) stays quiet and evaluates quickly via bucketed equi-join.
    poll_start = datetime(2026, 12, 20, 0, 0, 0, tzinfo=UTC)
    poll_recs = [
        mk(
            f"66666666-6666-4666-8666-{tick:04d}{op:08d}",
            fmt(poll_start + timedelta(minutes=15 * tick, seconds=op)),
            "poller-role",
            "ec2.amazonaws.com",
            f"DescribeItem{op:02d}",
        )
        for tick in range(48)
        for op in range(20)
    ]
    st_poll = fixtures.Staged()
    st_poll.stage(poll_recs, staged_at)
    assert eval_staged(st_poll) == []

    # 8. Horizon contract enforcement.
    unbounded = rule | {
        "sql_text": rule["sql_text"].replace(
            "AND event_time BETWEEN $anchor_start AND $anchor_end", ""
        )
    }
    boundary = fixtures.load_case(fixtures.case_paths("discovery_burst")["window_boundary"])
    with pytest.raises(detect.DetectionError, match="outside the horizon"):
        fixtures.run_case(unbounded, boundary, duckdb_engine)


def test_key_used_from_new_place_dimensions_allow_lists_retraction_and_parity():
    """Verify lookback invariant, independent country/ASN checks, allow-lists,
    partial enrichment & D6 skips, geo_version propagation/refresh, 30d maturity
    boundary & late upgrade, interior-day retraction E2E, baseline gating,
    horizon contract, and dbt obs_key_location_daily parity."""
    from pathlib import Path  # noqa: PLC0415

    import jinja2  # noqa: PLC0415

    rule = RULES["key_used_from_new_place"]
    assert detect.duration(rule["lookback"]) >= timedelta(days=rule["params"]["baseline_days"])

    acct = "111111111111"
    slot = "2026-12-20T12:00:00Z"
    staged_at = "2026-12-20T11:55:00Z"
    built_through = date(2026, 12, 19)
    base_geo = [
        {
            "network": "198.51.100.1/32",
            "geo_country": "US",
            "geo_city": "New York",
            "geo_lat": 40.7128,
            "geo_lon": -74.006,
            "asn": 64512,
            "asn_org": "AS-HOME",
            "geo_version": "city=v1;asn=v1",
        },
        {
            "network": "198.51.100.2/32",
            "geo_country": "DE",
            "geo_city": "Frankfurt",
            "geo_lat": 50.1109,
            "geo_lon": 8.6821,
            "asn": 64512,
            "asn_org": "AS-HOME",
            "geo_version": "city=v1;asn=v1",
        },
        {
            "network": "198.51.100.3/32",
            "geo_country": "US",
            "geo_city": "New York",
            "geo_lat": 40.7128,
            "geo_lon": -74.006,
            "asn": 64599,
            "asn_org": "AS-NEW",
            "geo_version": "city=v1;asn=v1",
        },
        {
            "network": "203.0.113.1/32",
            "geo_country": "CA",
            "geo_city": "Toronto",
            "geo_lat": 43.6532,
            "geo_lon": -79.3832,
            "asn": 64513,
            "asn_org": "AS-ALT",
            "geo_version": "city=v1;asn=v1",
        },
        {
            "network": "203.0.113.2/32",
            "geo_country": "US",
            "geo_city": "New York",
            "geo_lat": 40.7128,
            "geo_lon": -74.006,
            "asn": 64513,
            "asn_org": "AS-ALT",
            "geo_version": "city=v1;asn=v1",
        },
        {
            "network": "203.0.113.3/32",
            "geo_country": "FR",
            "geo_city": "Paris",
            "geo_lat": 48.8566,
            "geo_lon": 2.3522,
            "asn": 64600,
            "asn_org": "AS-BOTH",
            "geo_version": "city=v1;asn=v1",
        },
        {
            "network": "203.0.113.4/32",
            "geo_country": "JP",
            "geo_version": "city=v1;asn=v1",
        },
        {
            "network": "203.0.113.5/32",
            "asn": 64601,
            "asn_org": "AS-ONLY",
            "geo_version": "city=v1;asn=v1",
        },
    ]

    def mk(uid, ts, user, ip, *, key="AKIAEXAMPLE00001", src="s3.amazonaws.com", op="ListBuckets"):
        identity = {
            "type": "IAMUser",
            "principalId": f"AIDAEXAMPLE{user.upper()}",
            "arn": f"arn:aws:iam::{acct}:user/{user}",
            "accountId": acct,
            "userName": user,
        }
        if key is not None:
            identity["accessKeyId"] = key
        return {
            "eventVersion": "1.11",
            "userIdentity": identity,
            "eventTime": ts,
            "eventSource": src,
            "eventName": op,
            "awsRegion": "us-east-1",
            "sourceIPAddress": ip,
            "userAgent": "aws-cli/2.0 fixture",
            "requestParameters": None,
            "responseElements": None,
            "eventID": uid,
            "readOnly": True,
            "eventType": "AwsApiCall",
            "managementEvent": True,
            "recipientAccountId": acct,
        }

    def eval_rule(records, *, r=rule, geo=base_geo, cur_slot=slot, bt=built_through):
        st = fixtures.Staged()
        st.stage_geo(geo)
        st.stage(records, staged_at)
        st.rebuild_obs_key_location_daily(built_through=bt, built_at=fixtures.utc(staged_at))
        h, rows = duckdb_engine(r, cur_slot, st)
        return h, rows, fixtures.produced(r, cur_slot, h, rows)

    def _u(n):
        return f"55555555-5555-4555-8555-{n:012d}"

    # 1. Independent dimensions: known-combo quiet, both novel emit 2 rows, ties pick min UID.
    recs_ind = [
        # Key 1: mature history with US/64512 and CA/64513 -> US/64513 stays quiet.
        mk(_u(101), "2026-11-19T10:00:00Z", "alice", "198.51.100.1", key="AKIAEXAMPLE00001"),
        mk(_u(107), "2026-12-17T10:00:00Z", "alice", "198.51.100.1", key="AKIAEXAMPLE00001"),
        mk(_u(102), "2026-12-18T10:00:00Z", "alice", "203.0.113.1", key="AKIAEXAMPLE00001"),
        mk(_u(103), "2026-12-20T10:00:00Z", "alice", "203.0.113.2", key="AKIAEXAMPLE00001"),
        # Key 2: mature history US/64512 -> FR/64600 fires BOTH new_country and new_asn.
        mk(_u(104), "2026-11-19T10:00:00Z", "bob", "198.51.100.1", key="AKIAEXAMPLE00002"),
        mk(_u(106), "2026-12-20T10:00:00Z", "bob", "203.0.113.3", key="AKIAEXAMPLE00002"),
        # Same-timestamp duplicate: _u(105) < _u(106) wins deterministically.
        mk(_u(105), "2026-12-20T10:00:00Z", "bob", "203.0.113.3", key="AKIAEXAMPLE00002"),
    ]
    h_ind, rows_ind, got_ind = eval_rule(recs_ind)
    assert [e["occurrence_key"] for e in got_ind] == [
        f"new_asn:{_u(105)}",
        f"new_country:{_u(105)}",
    ]
    assert all(e["severity"] == "medium" and e["baseline_confidence"] == "high" for e in got_ind)
    gv_idx = h_ind.index("geo_version")
    assert all(row[gv_idx] == "city=v1;asn=v1" for row in rows_ind)

    # 2. Allow-lists: key, principal, country-only, and asn-only.
    allow_base = {
        "access_key_id": [],
        "principal_key": [],
        "geo_country": [],
        "asn": [],
    }
    _, _, got_al_key = eval_rule(
        recs_ind,
        r=rule | {"allow_list": allow_base | {"access_key_id": ["AKIAEXAMPLE00002"]}},
    )
    assert got_al_key == []
    _, _, got_al_pr = eval_rule(
        recs_ind,
        r=rule | {"allow_list": allow_base | {"principal_key": [f"arn:aws:iam::{acct}:user/bob"]}},
    )
    assert got_al_pr == []
    _, _, got_al_cc = eval_rule(
        recs_ind,
        r=rule | {"allow_list": allow_base | {"geo_country": ["FR"]}},
    )
    assert [e["occurrence_key"] for e in got_al_cc] == [f"new_asn:{_u(105)}"]
    _, _, got_al_asn = eval_rule(
        recs_ind,
        r=rule | {"allow_list": allow_base | {"asn": ["64600"]}},
    )
    assert [e["occurrence_key"] for e in got_al_asn] == [f"new_country:{_u(105)}"]

    # 3. Partial enrichment, D6 skips, missing key, ASIA temporary key, and geo_version refresh.
    recs_part = [
        mk(_u(201), "2026-11-19T10:00:00Z", "alice", "198.51.100.1", key="AKIAEXAMPLE00003"),
        mk(_u(202), "2026-12-20T10:00:00Z", "alice", "203.0.113.4", key="AKIAEXAMPLE00003"),
        mk(_u(203), "2026-12-20T10:01:00Z", "alice", "203.0.113.5", key="AKIAEXAMPLE00003"),
        mk(_u(204), "2026-12-20T10:02:00Z", "alice", "2001:db8::1", key="AKIAEXAMPLE00003"),
        mk(_u(205), "2026-12-20T10:03:00Z", "alice", "192.0.2.250", key="AKIAEXAMPLE00003"),
        mk(_u(206), "2026-12-20T10:04:00Z", "alice", "203.0.113.3", key=None),
        mk(_u(207), "2026-12-20T10:05:00Z", "alice", "203.0.113.3", key="ASIAEXAMPLE00001"),
    ]
    _, _, got_part = eval_rule(recs_part)
    assert [e["occurrence_key"] for e in got_part] == [
        f"new_asn:{_u(203)}",
        f"new_country:{_u(202)}",
    ]
    refreshed_geo = [g | {"geo_version": "city=v2;asn=v2"} for g in base_geo]
    h_ref, rows_ref, _ = eval_rule(recs_part, geo=refreshed_geo)
    assert all(row[h_ref.index("geo_version")] == "city=v2;asn=v2" for row in rows_ref)

    # 3b. Mixed geo_version (v1 obs interior + empty obs day vs v2 live view) re-enriches
    # stale and missing interior dates scoped to candidate keys.
    st_mix = fixtures.Staged()
    st_mix.stage_geo(base_geo)
    st_mix.stage(
        [
            # Key 1: history from 198.51.100.1 (US/64512 in v1 -> CA/64599 in v2).
            mk(_u(251), "2026-11-19T10:00:00Z", "alice", "198.51.100.1", key="AKIAEXAMPLE00001"),
            mk(_u(252), "2026-12-17T10:00:00Z", "alice", "198.51.100.1", key="AKIAEXAMPLE00001"),
            mk(_u(253), "2026-12-20T10:00:00Z", "alice", "198.51.100.1", key="AKIAEXAMPLE00001"),
            # Key 2: same v1 history (198.51.100.1), then calls from 203.0.113.1 (US/64512 in v2).
            mk(_u(254), "2026-11-19T10:00:00Z", "bob", "198.51.100.1", key="AKIAEXAMPLE00002"),
            mk(_u(255), "2026-12-17T10:00:00Z", "bob", "198.51.100.1", key="AKIAEXAMPLE00002"),
            mk(_u(256), "2026-12-20T10:00:00Z", "bob", "203.0.113.1", key="AKIAEXAMPLE00002"),
            # Key 3: 2026-12-16 has zero obs rows under v1 (unmapped IP), maps to DE/64512 in v2.
            mk(_u(257), "2026-12-16T10:00:00Z", "carol", "192.0.2.250", key="AKIAEXAMPLE00003"),
            mk(_u(258), "2026-12-20T10:00:00Z", "carol", "192.0.2.250", key="AKIAEXAMPLE00003"),
        ],
        staged_at,
    )
    st_mix.rebuild_obs_key_location_daily(
        built_through=built_through, built_at=fixtures.utc(staged_at)
    )
    assert all(r["obs_date"] != date(2026, 12, 16) for r in st_mix.obs_key_location_daily)
    st_mix.geo_ranges = []
    st_mix.stage_geo(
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
    h_mix, rows_mix = duckdb_engine(rule, slot, st_mix)
    got_mix = fixtures.produced(rule, slot, h_mix, rows_mix)
    assert [e["occurrence_key"] for e in got_mix] == [
        f"new_asn:{_u(256)}",
        f"new_country:{_u(256)}",
    ]
    assert all(row[h_mix.index("geo_version")] == "city=v2;asn=v2" for row in rows_mix)

    # 4. Exact 30d maturity boundary (t - 30d + 1s -> low/low, t - 30d -> medium/high) & brand new.
    recs_mat = [
        mk(_u(301), "2026-11-20T10:00:01Z", "alice", "198.51.100.1", key="AKIAEXAMPLE00004"),
        mk(_u(306), "2026-12-18T10:00:00Z", "alice", "198.51.100.1", key="AKIAEXAMPLE00004"),
        mk(_u(302), "2026-12-20T10:00:00Z", "alice", "198.51.100.2", key="AKIAEXAMPLE00004"),
        mk(_u(303), "2026-11-20T10:00:00Z", "bob", "198.51.100.1", key="AKIAEXAMPLE00005"),
        mk(_u(307), "2026-12-18T10:00:00Z", "bob", "198.51.100.1", key="AKIAEXAMPLE00005"),
        mk(_u(304), "2026-12-20T10:00:00Z", "bob", "198.51.100.2", key="AKIAEXAMPLE00005"),
        mk(_u(305), "2026-12-20T10:00:00Z", "carol", "203.0.113.4", key="AKIAEXAMPLE00006"),
    ]
    _, _, got_mat = eval_rule(recs_mat)
    by_k = {e["occurrence_key"]: (e["severity"], e["baseline_confidence"]) for e in got_mat}
    assert by_k == {
        f"new_country:{_u(302)}": ("low", "low"),
        f"new_country:{_u(304)}": ("medium", "high"),
        f"new_country:{_u(305)}": ("low", "low"),
    }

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

    def make_step(state_tbl, published_list, clock_ref):
        fake_sns = SimpleNamespace(
            publish=lambda **kw: published_list.append(
                json.loads(kw["Message"]) | {"Subject": kw["Subject"]}
            )
        )
        fake_cw = SimpleNamespace(put_metric_data=lambda **_kw: None)

        def tick():
            clock_ref[0] += timedelta(seconds=1)
            return clock_ref[0]

        def step(st, cur_slot):
            ev = {"slot": cur_slot, "execution_arn": ALERT_ARN}
            h, rows = duckdb_engine(rule, cur_slot, st)
            rec = detect.reconcile_rule(
                rule,
                h,
                rows,
                slot=cur_slot,
                execution_arn=ALERT_ARN,
                config=fixtures.CONFIG,
                state=state_tbl,
                now=tick,
            )
            alerts.assign_alerts(ev, rules={rule["id"]: rule}, state=state_tbl, now=tick)
            alerts.notify(
                ev,
                state=state_tbl,
                sns=fake_sns,
                topic_arn="arn:aws:sns:us-east-1:111111111111:t",
                cloudwatch=fake_cw,
                namespace="ns",
                now=tick,
            )
            return rec

        return step

    # 5. Pure interior-day (t - 5d) late arrival retracts & withdraws alert with 0 extra notices.
    st_ret = fixtures.Staged()
    st_ret.stage_geo(base_geo)
    st_ret.stage(
        [
            mk(_u(401), "2026-11-19T10:00:00Z", "alice", "198.51.100.1"),
            mk(_u(404), "2026-12-18T10:00:00Z", "alice", "198.51.100.1"),
            mk(_u(402), "2026-12-20T10:00:00Z", "alice", "198.51.100.2"),
        ],
        staged_at,
    )
    st_ret.rebuild_obs_key_location_daily(
        built_through=built_through, built_at=fixtures.utc(staged_at)
    )
    ret_tbl, ret_pub, ret_clk = (
        _CycleTable(owner=ALERT_ARN, page_size=50),
        [],
        [datetime(2026, 12, 20, 12, 0, 10, tzinfo=UTC)],
    )
    ret_step = make_step(ret_tbl, ret_pub, ret_clk)
    assert ret_step(st_ret, slot) == {"created": 1, "updated": 0, "retracted": 0, "unchanged": 0}
    assert len(ret_pub) == 1
    alert_key = next(k for k in ret_tbl.items if k[0].startswith("ALERT#") and k[1] == "ALERT")
    assert ret_tbl.items[alert_key]["status"] == "open"
    st_ret.stage(
        [mk(_u(403), "2026-12-15T10:00:00Z", "alice", "198.51.100.2")],
        "2026-12-20T12:02:00Z",
    )
    st_ret.rebuild_obs_key_location_daily(
        built_through=built_through, built_at=fixtures.utc("2026-12-20T12:02:00Z")
    )
    assert ret_step(st_ret, "2026-12-20T12:05:00Z") == {
        "created": 0,
        "updated": 0,
        "retracted": 1,
        "unchanged": 0,
    }
    assert ret_tbl.items[alert_key]["status"] == "withdrawn"
    assert ret_tbl.items[alert_key]["event_count"] == 0
    assert len(ret_pub) == 1

    # 6. Late historic maturity (t - 31d) upgrades baseline_confidence low->high and low->medium.
    st_upg = fixtures.Staged()
    st_upg.stage_geo(base_geo)
    st_upg.stage([mk(_u(501), "2026-12-20T10:00:00Z", "alice", "203.0.113.4")], staged_at)
    st_upg.rebuild_obs_key_location_daily(
        built_through=built_through, built_at=fixtures.utc(staged_at)
    )
    upg_tbl, upg_pub, upg_clk = (
        _CycleTable(owner=ALERT_ARN, page_size=50),
        [],
        [datetime(2026, 12, 20, 12, 0, 10, tzinfo=UTC)],
    )
    upg_step = make_step(upg_tbl, upg_pub, upg_clk)
    assert upg_step(st_upg, slot) == {"created": 1, "updated": 0, "retracted": 0, "unchanged": 0}
    assert len(upg_pub) == 1 and upg_pub[0]["severity"] == "low"
    occ_key = next(k for k in upg_tbl.items if k[0] == "OCC#key_used_from_new_place")
    assert upg_tbl.items[occ_key]["baseline_confidence"] == "low"
    st_upg.stage(
        [mk(_u(502), "2026-11-19T10:00:00Z", "alice", "198.51.100.1")],
        "2026-12-20T12:02:00Z",
    )
    st_upg.rebuild_obs_key_location_daily(
        built_through=built_through, built_at=fixtures.utc("2026-12-20T12:02:00Z")
    )
    assert upg_step(st_upg, "2026-12-20T12:05:00Z") == {
        "created": 0,
        "updated": 1,
        "retracted": 0,
        "unchanged": 0,
    }
    assert upg_tbl.items[occ_key]["baseline_confidence"] == "high"
    assert upg_tbl.items[occ_key]["severity"] == "medium"
    assert len(upg_pub) == 2 and upg_pub[1]["severity"] == "medium"
    assert upg_pub[1]["alert_id"] == upg_pub[0]["alert_id"]

    # 7. Baseline gating via detect.detect.
    for label, marker_item, expect_skipped in [
        ("stale_date", {"obs_built_through": "2026-12-18", "obs_build_status": "ready"}, True),
        (
            "building_status",
            {"obs_built_through": "2026-12-19", "obs_build_status": "building"},
            True,
        ),
        ("failed_status", {"obs_built_through": "2026-12-19", "obs_build_status": "failed"}, True),
        ("fresh_ready", {"obs_built_through": "2026-12-19", "obs_build_status": "ready"}, False),
    ]:
        started = []
        ops_msgs = []
        fake_athena = SimpleNamespace(
            start_query_execution=lambda _s=started, **kw: (
                _s.append(kw) or {"QueryExecutionId": "q1"}
            ),
            get_query_execution=lambda **_kw: {
                "QueryExecution": {"Status": {"State": "SUCCEEDED"}}
            },
            stop_query_execution=lambda **_kw: None,
        )
        fake_state = SimpleNamespace(get_item=lambda _m=marker_item, **_kw: {"Item": _m})
        fake_ops = SimpleNamespace(
            publish=lambda _o=ops_msgs, **kw: _o.append(json.loads(kw["Message"]))
        )
        res = detect.detect(
            {"slot": slot},
            config=fixtures.CONFIG,
            rules={rule["id"]: rule},
            athena=fake_athena,
            state=fake_state,
            sns=fake_ops,
            remaining_ms=lambda: 300_000,
        )
        if expect_skipped:
            assert res["skipped"] == ["key_used_from_new_place"], label
            assert (
                started == [] and len(ops_msgs) == 1 and ops_msgs[0]["type"] == "baseline_gated"
            ), label
        else:
            assert res["skipped"] == [] and len(started) == 1 and ops_msgs == [], label

    # 8. Horizon contract enforcement.
    unbounded = rule | {
        "sql_text": rule["sql_text"].replace(
            "WHERE event_time BETWEEN $anchor_start AND $anchor_end", "WHERE 1 = 1"
        )
    }
    boundary = fixtures.load_case(fixtures.case_paths("key_used_from_new_place")["window_boundary"])
    with pytest.raises(detect.DetectionError, match="outside the horizon"):
        fixtures.run_case(unbounded, boundary, duckdb_engine)

    # 9. Fixture rebuild_obs_key_location_daily matches dbt model SQL on DuckDB.
    st_par = fixtures.Staged()
    st_par.stage_geo(base_geo)
    st_par.stage(
        [
            mk(_u(801), "2026-12-15T10:00:00Z", "alice", "198.51.100.1"),
            mk(_u(802), "2026-12-15T11:00:00Z", "alice", "198.51.100.1"),
            mk(_u(803), "2026-12-19T12:00:00Z", "bob", "203.0.113.4", key="AKIAEXAMPLE00002"),
            mk(_u(804), "2026-12-19T13:00:00Z", "bob", "203.0.113.5", key="AKIAEXAMPLE00002"),
            mk(_u(805), "2026-12-20T09:00:00Z", "bob", "198.51.100.2", key="AKIAEXAMPLE00002"),
            mk(_u(806), "2026-12-15T12:00:00Z", "alice", "2001:db8::1"),
            mk(_u(807), "2026-12-15T12:05:00Z", "alice", "198.51.100.1", key=None),
        ],
        staged_at,
    )
    st_par.rebuild_obs_key_location_daily(
        built_through=built_through, built_at=fixtures.utc(staged_at)
    )
    con_par = _setup_duckdb(st_par)
    env = jinja2.Environment(autoescape=False, extensions=["jinja2.ext.do"])  # noqa: S701 -- SQL
    env.globals.update(
        var=lambda name, default=None: {
            "end": built_through.isoformat(),
            "built_at": "2026-12-20 11:55:00",
        }.get(name, default),
        config=lambda **_kw: "",
        ref=lambda name: f'"staged"."{name}"',
        is_incremental=lambda: False,
        invocation_id="fixture",
    )
    dbt_sql = env.from_string(
        (Path(fixtures.ROOT) / "transform/models/obs_key_location_daily.sql").read_text()
    ).render()
    duck_dbt_sql = sqlglot.transpile(dbt_sql, read="trino", write="duckdb")[0]
    dbt_rows = con_par.execute(duck_dbt_sql).fetchall()
    proj = (
        "SELECT obs_date, account_id, access_key_id, location_kind, location_value, "
        "event_count, first_event_time, last_event_time, max_staged_at, geo_version FROM "
    )
    dbt_keys = sorted(
        con_par.execute(f"WITH m AS ({duck_dbt_sql}) {proj} m ORDER BY 1,2,3,4,5").fetchall()
    )
    fix_keys = sorted(
        con_par.execute(f'{proj} "staged"."obs_key_location_daily" ORDER BY 1,2,3,4,5').fetchall()
    )
    assert dbt_rows and fix_keys == dbt_keys


def test_guardduty_correlation_arrival_orders_allow_lists_updates_and_retraction():
    """Verify both arrival orders, AKIA+ASIA keys, denied sensitive calls, grouping,
    allow-lists, latest-version-before-filter updates (narrowing, resourceType flip,
    cleared key, severity escalation high->critical), retraction E2E, natural-key
    staging, malformed findings validation, and horizon contract enforcement."""
    rule = RULES["guardduty_correlation"]
    acct = "111111111111"
    slot = "2026-12-20T12:00:00Z"
    staged_at = "2026-12-20T11:55:00Z"

    def _u(n):
        return f"88888888-8888-4888-8888-{n:012d}"

    def mk_call(
        uid,
        ts,
        *,
        key="AKIAEXAMPLE00001",
        src="iam.amazonaws.com",
        op="CreateAccessKey",
        error_code=None,
    ):
        rec = {
            "eventVersion": "1.11",
            "userIdentity": {
                "type": "IAMUser",
                "principalId": "AIDAEXAMPLEALICE",
                "arn": f"arn:aws:iam::{acct}:user/alice",
                "accountId": acct,
                "userName": "alice",
                "accessKeyId": key,
            },
            "eventTime": ts,
            "eventSource": src,
            "eventName": op,
            "awsRegion": "us-east-1",
            "sourceIPAddress": "198.51.100.1",
            "userAgent": "aws-cli/2.0 fixture",
            "requestParameters": None,
            "responseElements": None,
            "eventID": uid,
            "readOnly": False,
            "eventType": "AwsApiCall",
            "managementEvent": True,
            "recipientAccountId": acct,
        }
        if error_code is not None:
            rec["errorCode"] = error_code
        return rec

    def mk_finding(
        fid,
        *,
        updated_at="2026-12-20T10:15:00Z",
        first_seen="2026-12-20T10:00:00Z",
        last_seen="2026-12-20T10:10:00Z",
        severity=5.0,
        resource_type="AccessKey",
        key="AKIAEXAMPLE00001",
        finding_type="UnauthorizedAccess:IAMUser/Example",
        account_id=acct,
    ):
        details = {"principalId": "AIDAEXAMPLEALICE", "userName": "alice"}
        if key is not None:
            details["accessKeyId"] = key
        return {
            "id": fid,
            "accountId": account_id,
            "region": "us-east-1",
            "type": finding_type,
            "severity": severity,
            "title": "Synthetic finding",
            "createdAt": "2026-12-20T10:15:00Z",
            "updatedAt": updated_at,
            "resource": {"resourceType": resource_type, "accessKeyDetails": details},
            "service": {
                "archived": False,
                "count": 1,
                "eventFirstSeen": first_seen,
                "eventLastSeen": last_seen,
            },
        }

    def run_raw(st, *, r=rule, cur_slot=slot):
        h, rows = duckdb_engine(r, cur_slot, st)
        return h, rows, fixtures.produced(r, cur_slot, h, rows)

    # 1. Both arrival orders produce identical occurrence & condition_event_time.
    call = mk_call(_u(101), "2026-12-20T10:05:00Z")
    finding = mk_finding("gd-order-01", updated_at="2026-12-20T10:20:00Z")
    st_ff = fixtures.Staged()
    st_ff.stage_findings([finding], "2026-12-20T11:50:00Z")
    st_ff.stage([call], staged_at)
    h_ff, rows_ff, got_ff = run_raw(st_ff)
    st_cf = fixtures.Staged()
    st_cf.stage([call], "2026-12-20T11:50:00Z")
    st_cf.stage_findings([finding], staged_at)
    h_cf, rows_cf, got_cf = run_raw(st_cf)
    assert got_ff == got_cf and len(got_ff) == 1
    assert rows_ff[0][h_ff.index("condition_event_time")] == "2026-12-20 10:20:00.000000"
    assert rows_cf[0][h_cf.index("condition_event_time")] == "2026-12-20 10:20:00.000000"
    assert json.loads(rows_ff[0][h_ff.index("evidence_event_uids")]) == ["gd-order-01", _u(101)]

    # 2. AKIA + ASIA keys and denied sensitive calls correlate; 2 calls -> 2 occurrences.
    st_multi = fixtures.Staged()
    st_multi.stage_findings(
        [
            mk_finding("gd-akia-01", key="AKIAEXAMPLE00001"),
            mk_finding("gd-asia-01", key="ASIAEXAMPLE00001"),
        ],
        staged_at,
    )
    st_multi.stage(
        [
            mk_call(_u(201), "2026-12-20T10:05:00Z", key="AKIAEXAMPLE00001"),
            mk_call(
                _u(202),
                "2026-12-20T10:06:00Z",
                key="AKIAEXAMPLE00001",
                error_code="AccessDenied",
            ),
            mk_call(_u(203), "2026-12-20T10:05:00Z", key="ASIAEXAMPLE00001"),
        ],
        staged_at,
    )
    _, _, got_multi = run_raw(st_multi)
    assert [e["occurrence_key"] for e in got_multi] == [
        f"gd-akia-01:{_u(201)}",
        f"gd-akia-01:{_u(202)}",
        f"gd-asia-01:{_u(203)}",
    ]

    # 3. Allow-lists: access_key_id, finding_type, operations.
    allow_base = {"access_key_id": [], "finding_type": [], "operations": []}
    _, _, got_ak = run_raw(
        st_multi,
        r=rule | {"allow_list": allow_base | {"access_key_id": ["ASIAEXAMPLE00001"]}},
    )
    assert [e["occurrence_key"] for e in got_ak] == [
        f"gd-akia-01:{_u(201)}",
        f"gd-akia-01:{_u(202)}",
    ]
    _, _, got_ft = run_raw(
        st_multi,
        r=rule
        | {"allow_list": allow_base | {"finding_type": ["UnauthorizedAccess:IAMUser/Example"]}},
    )
    assert got_ft == []
    _, _, got_op = run_raw(
        st_multi,
        r=rule | {"allow_list": allow_base | {"operations": ["iam.amazonaws.com:CreateAccessKey"]}},
    )
    assert got_op == []

    # 4. Latest-version-before-filter updates: narrow below anchor_start-1h,
    #    resourceType flip, cleared accessKeyId, and severity escalation (high -> critical).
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

    def make_step(state_tbl, published_list, clock_ref):
        fake_sns = SimpleNamespace(
            publish=lambda **kw: published_list.append(
                json.loads(kw["Message"]) | {"Subject": kw["Subject"]}
            )
        )
        fake_cw = SimpleNamespace(put_metric_data=lambda **_kw: None)

        def tick():
            clock_ref[0] += timedelta(seconds=1)
            return clock_ref[0]

        def step(st, cur_slot):
            ev = {"slot": cur_slot, "execution_arn": ALERT_ARN}
            h, rows = duckdb_engine(rule, cur_slot, st)
            rec = detect.reconcile_rule(
                rule,
                h,
                rows,
                slot=cur_slot,
                execution_arn=ALERT_ARN,
                config=fixtures.CONFIG,
                state=state_tbl,
                now=tick,
            )
            alerts.assign_alerts(ev, rules={rule["id"]: rule}, state=state_tbl, now=tick)
            alerts.notify(
                ev,
                state=state_tbl,
                sns=fake_sns,
                topic_arn="arn:aws:sns:us-east-1:111111111111:t",
                cloudwatch=fake_cw,
                namespace="ns",
                now=tick,
            )
            return rec

        return step

    for label, update_kwargs in [
        (
            "narrow_below_horizon",
            {"first_seen": "2026-12-19T08:00:00Z", "last_seen": "2026-12-19T09:00:00Z"},
        ),
        ("resource_type_flip", {"resource_type": "Instance"}),
        ("cleared_access_key", {"key": None}),
    ]:
        st_upd = fixtures.Staged()
        st_upd.stage_findings(
            [mk_finding("gd-upd-01", updated_at="2026-12-20T10:15:00Z")], staged_at
        )
        st_upd.stage([mk_call(_u(401), "2026-12-20T10:05:00Z")], staged_at)
        tbl, pub, clk = (
            _CycleTable(owner=ALERT_ARN, page_size=50),
            [],
            [datetime(2026, 12, 20, 12, 0, 10, tzinfo=UTC)],
        )
        step = make_step(tbl, pub, clk)
        assert step(st_upd, slot) == {"created": 1, "updated": 0, "retracted": 0, "unchanged": 0}, (
            label
        )
        assert len(pub) == 1
        st_upd.stage_findings(
            [mk_finding("gd-upd-01", updated_at="2026-12-20T12:01:00Z", **update_kwargs)],
            "2026-12-20T12:02:00Z",
        )
        assert step(st_upd, "2026-12-20T12:05:00Z") == {
            "created": 0,
            "updated": 0,
            "retracted": 1,
            "unchanged": 0,
        }, label
        alert_key = next(k for k in tbl.items if k[0].startswith("ALERT#") and k[1] == "ALERT")
        assert tbl.items[alert_key]["status"] == "withdrawn", label
        assert len(pub) == 1, label

    # Severity escalation (5.0 -> 8.0) sends 1 escalation notice on same alert_id.
    st_esc = fixtures.Staged()
    st_esc.stage_findings(
        [mk_finding("gd-esc-01", updated_at="2026-12-20T10:15:00Z", severity=5.0)], staged_at
    )
    st_esc.stage([mk_call(_u(501), "2026-12-20T10:05:00Z")], staged_at)
    esc_tbl, esc_pub, esc_clk = (
        _CycleTable(owner=ALERT_ARN, page_size=50),
        [],
        [datetime(2026, 12, 20, 12, 0, 10, tzinfo=UTC)],
    )
    esc_step = make_step(esc_tbl, esc_pub, esc_clk)
    assert esc_step(st_esc, slot) == {"created": 1, "updated": 0, "retracted": 0, "unchanged": 0}
    assert len(esc_pub) == 1 and esc_pub[0]["severity"] == "high"
    st_esc.stage_findings(
        [mk_finding("gd-esc-01", updated_at="2026-12-20T12:01:00Z", severity=8.0)],
        "2026-12-20T12:02:00Z",
    )
    assert esc_step(st_esc, "2026-12-20T12:05:00Z") == {
        "created": 0,
        "updated": 1,
        "retracted": 0,
        "unchanged": 0,
    }
    assert len(esc_pub) == 2 and esc_pub[1]["severity"] == "critical"
    assert esc_pub[1]["alert_id"] == esc_pub[0]["alert_id"]

    # 5. Natural-key dedup retains distinct updated_at versions & rejects malformed findings.
    st_nat = fixtures.Staged()
    st_nat.stage_findings([mk_finding("gd-nat", updated_at="2026-12-20T10:15:00Z")], staged_at)
    st_nat.stage_findings(
        [
            mk_finding("gd-nat", updated_at="2026-12-20T10:15:00Z", severity=9.0),
            mk_finding("gd-nat", updated_at="2026-12-20T10:20:00Z", severity=9.0),
        ],
        "2026-12-20T12:02:00Z",
    )
    assert len(st_nat.tables["detection_finding"]) == 2
    first_key = ("gd-nat", fixtures.utc("2026-12-20T10:15:00Z"))
    assert st_nat.tables["detection_finding"][first_key]["severity"] == 5.0

    # 6. Horizon contract enforcement.
    unbounded = rule | {
        "sql_text": rule["sql_text"].replace(
            "AND event_time BETWEEN $anchor_start AND $anchor_end", ""
        )
    }
    boundary = fixtures.load_case(fixtures.case_paths("guardduty_correlation")["window_boundary"])
    with pytest.raises(detect.DetectionError, match="outside the horizon"):
        fixtures.run_case(unbounded, boundary, duckdb_engine)


def test_malformed_findings_are_rejected(tmp_path):
    path = tmp_path / "bad_findings.json"
    path.write_text(
        json.dumps(
            {
                "description": "d",
                "cycles": [
                    {
                        "slot": "2026-12-20T12:00:00Z",
                        "staged_at": "2026-12-20T11:55:00Z",
                        "records": [],
                        "findings": ["not-an-object"],
                    }
                ],
                "expect": [[]],
            }
        )
    )
    with pytest.raises(fixtures.FixtureError, match="findings"):
        fixtures.load_case(path)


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
