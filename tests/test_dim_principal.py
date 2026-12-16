"""End-to-end DuckDB & dbt contract tests for transform/models/dim_principal.sql (#26)."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

import boto3
import duckdb
import pytest
import yaml
from moto import mock_aws

from ingestion.iam_snapshot import handler
from tools import dim_principal

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_COLS = [
    col["name"] for col in json.loads((ROOT / "ingestion/iam_snapshot/schema.json").read_text())
]
POLICY_DOC = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}],
    }
)
TRUST_DOC = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "ec2.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
)


def _rec(
    *,
    record_type: str,
    snapshot_at: str,
    run_id: str,
    account_id: str,
    principal_count: int | None = None,
    principal_key: str | None = None,
    principal_arn: str | None = None,
    principal_id: str | None = None,
    principal_type: str | None = None,
    principal_name: str | None = None,
    path: str | None = None,
    created_at: str | None = None,
    has_console: bool | None = None,
    mfa_enabled: bool | None = None,
    access_key_ids: list[str] | None = None,
    active_access_key_count: int | None = None,
    policies: list[str] | None = None,
    permissions_boundary_arn: str | None = None,
    groups: list[str] | None = None,
    ingest_date: str | None = None,
) -> dict:
    return {
        "record_type": record_type,
        "snapshot_at": snapshot_at,
        "snapshot_run_id": run_id,
        "account_id": account_id,
        "data_origin": "live",
        "principal_count": principal_count,
        "principal_key": principal_key,
        "principal_arn": principal_arn,
        "principal_id": principal_id,
        "principal_type": principal_type,
        "principal_name": principal_name,
        "path": path,
        "created_at": created_at,
        "has_console": has_console,
        "mfa_enabled": mfa_enabled,
        "access_key_ids": access_key_ids,
        "active_access_key_count": active_access_key_count,
        "policies": policies,
        "permissions_boundary_arn": permissions_boundary_arn,
        "groups": groups,
        "ingest_date": ingest_date or snapshot_at[:10],
    }


def _user_row(
    acct: str,
    name: str,
    *,
    snapshot_at: str,
    run_id: str,
    uid: str,
    created_at: str = "2026-12-01T00:00:00Z",
    has_console: bool = False,
    mfa_enabled: bool = False,
    policies: list[str] | None = None,
    key_ids: list[str] | None = None,
    active_keys: int = 0,
    boundary: str | None = None,
    groups: list[str] | None = None,
) -> dict:
    arn = f"arn:aws:iam::{acct}:user/{name}"
    return _rec(
        record_type="principal",
        snapshot_at=snapshot_at,
        run_id=run_id,
        account_id=acct,
        principal_key=arn,
        principal_arn=arn,
        principal_id=uid,
        principal_type="IAMUser",
        principal_name=name,
        path="/",
        created_at=created_at,
        has_console=has_console,
        mfa_enabled=mfa_enabled,
        access_key_ids=key_ids if key_ids is not None else [],
        active_access_key_count=active_keys,
        policies=policies if policies is not None else [],
        permissions_boundary_arn=boundary,
        groups=groups if groups is not None else [],
    )


def _acct_sentinel(acct: str, snapshot_at: str, run_id: str, count: int) -> dict:
    return _rec(
        record_type="account_snapshot",
        snapshot_at=snapshot_at,
        run_id=run_id,
        account_id=acct,
        principal_count=count,
    )


def test_end_to_end_moto_lambda_to_duckdb_dim_principal(monkeypatch):
    class _Ctx:
        def __init__(self, req_id: str) -> None:
            self.aws_request_id = req_id

    with mock_aws():
        s3 = boto3.client("s3", region_name="us-east-1")
        kms = boto3.client("kms", region_name="us-east-1")
        sts = boto3.client("sts", region_name="us-east-1")
        iam = boto3.client("iam", region_name="us-east-1")
        acct = sts.get_caller_identity()["Account"]
        key_arn = kms.create_key(Description="lake")["KeyMetadata"]["Arn"]
        bucket = "sec-live-raw-e2e"
        s3.create_bucket(Bucket=bucket)

        pol = iam.create_policy(PolicyName="P1", PolicyDocument=POLICY_DOC)["Policy"]["Arn"]
        iam.create_user(UserName="alice")
        iam.create_role(RoleName="R1", AssumeRolePolicyDocument=TRUST_DOC)

        monkeypatch.setenv("RAW_BUCKET", bucket)
        monkeypatch.setenv("KMS_KEY_ARN", key_arn)
        monkeypatch.setenv(
            "TARGET_ACCOUNTS_JSON", json.dumps([{"account_id": acct, "role_arn": None}])
        )

        # Anchor snapshot timestamps relative to real UTC time so moto's wall-clock
        # iam.create_user CreateDate stays strictly before S1 on any calendar day.
        s1 = (datetime.now(UTC) + timedelta(days=1)).replace(
            hour=0, minute=15, second=0, microsecond=0
        )
        s2 = s1 + timedelta(days=1)

        res1 = handler.lambda_handler(
            {},
            _Ctx("run-1"),
            now_fn=lambda: s1,
        )
        gz1 = s3.get_object(Bucket=bucket, Key=res1["key"])["Body"].read()

        iam.attach_user_policy(UserName="alice", PolicyArn=pol)
        res2 = handler.lambda_handler(
            {},
            _Ctx("run-2"),
            now_fn=lambda: s2,
        )
        gz2 = s3.get_object(Bucket=bucket, Key=res2["key"])["Body"].read()

        con = duckdb.connect()
        dim_principal.load_snapshots_to_duckdb(
            con,
            [(res1["ingest_date"], gz1), (res2["ingest_date"], gz2)],
        )
        rows = dim_principal.build_on_duckdb(
            con, built_at=(s2 + timedelta(minutes=45)).strftime("%Y-%m-%d %H:%M:%S"), run_id="e2e"
        )
        assert dim_principal.check_invariants_on_duckdb(con) == []

        alice_key = f"arn:aws:iam::{acct}:user/alice"
        alice_rows = sorted(
            (r for r in rows if r["principal_key"] == alice_key),
            key=lambda r: r["valid_from"],
        )
        assert len(alice_rows) == 3  # unknown pre-S1, S1, S2
        assert alice_rows[0]["principal_state_known"] is False
        assert alice_rows[0]["valid_from"] == datetime(1970, 1, 1, 0, 0, 0)
        assert alice_rows[0]["valid_to"] == s1.replace(tzinfo=None)
        assert alice_rows[1]["policies"] == []
        assert alice_rows[1]["valid_to"] == s2.replace(tzinfo=None)
        assert alice_rows[2]["policies"] == [pol]
        assert alice_rows[2]["is_current"] is True
        assert alice_rows[2]["_source_start_date"] == s1.strftime("%Y-%m-%d")
        assert alice_rows[2]["_source_end_date"] == s2.strftime("%Y-%m-%d")


def test_scd2_lifecycle_collapse_deletion_recreation_and_multi_account():
    a1 = "111111111111"
    a2 = "222222222222"
    t1 = "2026-12-15T00:15:00Z"
    t2 = "2026-12-16T00:15:00Z"
    t3 = "2026-12-17T00:15:00Z"
    t4 = "2026-12-18T00:15:00Z"

    records = [
        # Account 1 S1: alice (pre-existing), bob (pre-existing), replace-me (uid 1)
        _acct_sentinel(a1, t1, "r1", 3),
        _user_row(a1, "alice", snapshot_at=t1, run_id="r1", uid="U_ALICE", policies=["P1"]),
        _user_row(a1, "bob", snapshot_at=t1, run_id="r1", uid="U_BOB1", has_console=True),
        _user_row(
            a1,
            "replace-me",
            snapshot_at=t1,
            run_id="r1",
            uid="U_REP1",
            created_at="2026-12-01T00:00:00Z",
            policies=["P1"],
        ),
        # Same-timestamp duplicate run with lower run_id should lose to r2!
        _acct_sentinel(a1, t2, "r1_stale", 1),
        _user_row(a1, "stale-ghost", snapshot_at=t2, run_id="r1_stale", uid="U_STALE"),
        # Account 1 S2: alice unchanged, bob deleted, replace-me recreated, charlie created after S1
        _acct_sentinel(a1, t2, "r2", 3),
        _user_row(a1, "alice", snapshot_at=t2, run_id="r2", uid="U_ALICE", policies=["P1"]),
        _user_row(
            a1,
            "replace-me",
            snapshot_at=t2,
            run_id="r2",
            uid="U_REP2",
            created_at="2026-12-15T12:00:00Z",
            policies=["P1"],
        ),
        _user_row(
            a1,
            "charlie",
            snapshot_at=t2,
            run_id="r2",
            uid="U_CHARLIE",
            created_at="2026-12-15T10:00:00Z",
        ),
        # Account 1 S3: bob still deleted (should collapse), alice updated policy
        _acct_sentinel(a1, t3, "r3", 3),
        _user_row(a1, "alice", snapshot_at=t3, run_id="r3", uid="U_ALICE", policies=["P1", "P2"]),
        _user_row(
            a1,
            "replace-me",
            snapshot_at=t3,
            run_id="r3",
            uid="U_REP2",
            created_at="2026-12-15T12:00:00Z",
            policies=["P1"],
        ),
        _user_row(
            a1,
            "charlie",
            snapshot_at=t3,
            run_id="r3",
            uid="U_CHARLIE",
            created_at="2026-12-15T10:00:00Z",
        ),
        # Account 1 S4: bob recreated with new uid; only bob remains at S4.
        _acct_sentinel(a1, t4, "r4", 1),
        _user_row(
            a1,
            "bob",
            snapshot_at=t4,
            run_id="r4",
            uid="U_BOB2",
            created_at="2026-12-17T08:00:00Z",
            policies=["P_NEW"],
        ),
        # Account 2 starts at S2 independently (first_snapshot_at = t2!)
        _acct_sentinel(a2, t2, "r2", 1),
        _user_row(
            a2,
            "mgmt-user",
            snapshot_at=t2,
            run_id="r2",
            uid="U_MGMT",
            created_at="2026-12-01T00:00:00Z",
        ),
    ]

    con = duckdb.connect()
    dim_principal.load_snapshots_to_duckdb(con, records)
    rows = dim_principal.build_on_duckdb(con, built_at="2026-12-18 01:00:00", run_id="life")
    assert dim_principal.check_invariants_on_duckdb(con) == []

    by_principal: dict[tuple[str, str], list[dict]] = {}
    for r in rows:
        by_principal.setdefault((r["account_id"], r["principal_key"]), []).append(r)
    for items in by_principal.values():
        items.sort(key=lambda r: r["valid_from"])

    assert (a1, f"arn:aws:iam::{a1}:user/stale-ghost") not in by_principal

    # alice: [1970, t1) unknown -> [t1, t3) P1 -> [t3, t4) P1,P2 -> [t4, None) deleted
    alice = by_principal[(a1, f"arn:aws:iam::{a1}:user/alice")]
    assert [
        (r["principal_state_known"], r["is_deleted"], r["policies"], r["is_current"]) for r in alice
    ] == [
        (False, False, None, False),
        (True, False, ["P1"], False),
        (True, False, ["P1", "P2"], False),
        (True, True, None, True),
    ]
    assert alice[3]["principal_id"] == "U_ALICE"

    # bob: [1970, t1) unknown -> [t1, t2) U_BOB1 -> [t2, t4) deleted -> [t4, None) U_BOB2
    bob = by_principal[(a1, f"arn:aws:iam::{a1}:user/bob")]
    assert [(r["principal_id"], r["is_deleted"], r["valid_from"], r["valid_to"]) for r in bob] == [
        ("U_BOB1", False, datetime(1970, 1, 1, 0, 0), datetime(2026, 12, 15, 0, 15)),
        ("U_BOB1", False, datetime(2026, 12, 15, 0, 15), datetime(2026, 12, 16, 0, 15)),
        ("U_BOB1", True, datetime(2026, 12, 16, 0, 15), datetime(2026, 12, 18, 0, 15)),
        ("U_BOB2", False, datetime(2026, 12, 18, 0, 15), None),
    ]

    # replace-me: same posture P1 at S1 & S2, but principal_id/created_at changed between runs
    rep = by_principal[(a1, f"arn:aws:iam::{a1}:user/replace-me")]
    assert [r["principal_id"] for r in rep] == ["U_REP1", "U_REP1", "U_REP2", "U_REP2"]
    assert rep[1]["valid_to"] == datetime(2026, 12, 16, 0, 15)
    assert rep[2]["valid_from"] == datetime(2026, 12, 16, 0, 15)
    assert rep[3]["is_deleted"] is True

    # charlie: observed first at S2 -> NO pre-snapshot 1970-01-01 row!
    charlie = by_principal[(a1, f"arn:aws:iam::{a1}:user/charlie")]
    assert len(charlie) == 2  # [t2, t4) active -> [t4, None) deleted
    assert all(r["principal_state_known"] is True for r in charlie)

    # account 2 starts at t2 -> pre-snapshot ends at t2!
    mgmt = by_principal[(a2, f"arn:aws:iam::{a2}:user/mgmt-user")]
    assert mgmt[0]["valid_to"] == datetime(2026, 12, 16, 0, 15)
    assert mgmt[0]["principal_state_known"] is False
    assert mgmt[1]["valid_from"] == datetime(2026, 12, 16, 0, 15)
    assert mgmt[1]["is_current"] is True


def test_full_backfill_reproducibility_and_bounded_dates():
    a1 = "111111111111"
    s1 = [
        _acct_sentinel(a1, "2026-12-15T00:15:00Z", "r1", 2),
        _user_row(
            a1, "alice", snapshot_at="2026-12-15T00:15:00Z", run_id="r1", uid="U1", policies=["P1"]
        ),
        _user_row(
            a1, "bob", snapshot_at="2026-12-15T00:15:00Z", run_id="r1", uid="U2", mfa_enabled=False
        ),
    ]
    s2 = [
        _acct_sentinel(a1, "2026-12-16T00:15:00Z", "r2", 2),
        _user_row(
            a1,
            "alice",
            snapshot_at="2026-12-16T00:15:00Z",
            run_id="r2",
            uid="U1",
            policies=["P1", "P2"],
        ),
        _user_row(
            a1, "bob", snapshot_at="2026-12-16T00:15:00Z", run_id="r2", uid="U2", mfa_enabled=True
        ),
    ]
    s3 = [
        _acct_sentinel(a1, "2026-12-17T00:15:00Z", "r3", 1),
        _user_row(
            a1,
            "alice",
            snapshot_at="2026-12-17T00:15:00Z",
            run_id="r3",
            uid="U1",
            policies=["P1", "P2"],
        ),
    ]

    daily_builds: list[list[dict]] = []
    con_incremental = duckdb.connect()
    for partial in ([*s1], [*s1, *s2], [*s1, *s2, *s3]):
        dim_principal.load_snapshots_to_duckdb(con_incremental, partial)
        daily_builds.append(
            dim_principal.build_on_duckdb(
                con_incremental, built_at="2026-12-17 01:00:00", run_id="backfill"
            )
        )

    con_backfill = duckdb.connect()
    dim_principal.load_snapshots_to_duckdb(con_backfill, [*s1, *s2, *s3])
    backfill_rows = dim_principal.build_on_duckdb(
        con_backfill, built_at="2026-12-17 01:00:00", run_id="backfill"
    )

    def _row_key(row: dict) -> tuple:
        return (row["account_id"], row["principal_key"], row["valid_from"])

    def _business_attrs(row: dict) -> dict:
        return {
            key: value
            for key, value in row.items()
            if key not in {"_run_id", "_built_at", "_source_end_date"}
        }

    backfill_by_key = {_row_key(row): row for row in backfill_rows}

    # Every closed interval produced on day N stays identical in day N+1 and full backfill.
    for day_idx, day_rows in enumerate(daily_builds[:-1]):
        next_by_key = {_row_key(row): row for row in daily_builds[day_idx + 1]}
        closed_rows = [row for row in day_rows if row["valid_to"] is not None]
        assert closed_rows
        for closed in closed_rows:
            assert _business_attrs(next_by_key[_row_key(closed)]) == _business_attrs(closed)
            assert _business_attrs(backfill_by_key[_row_key(closed)]) == _business_attrs(closed)

    day3_sorted = sorted(daily_builds[-1], key=_row_key)
    bf_sorted = sorted(backfill_rows, key=_row_key)
    assert day3_sorted == bf_sorted

    # Bounded START window builds into a separate window table without touching dim_principal.
    bounded_rows = dim_principal.build_on_duckdb(
        con_backfill,
        start="2026-12-15",
        end="2026-12-16",
        built_at="2026-12-16 01:00:00",
        run_id="bounded",
    )
    assert all(r["_source_end_date"] == "2026-12-16" for r in bounded_rows)
    assert not any(r["is_deleted"] for r in bounded_rows)
    canonical_count = con_backfill.execute(
        "SELECT count(*) FROM sec_live_curated.dim_principal"
    ).fetchone()[0]
    window_count = con_backfill.execute(
        "SELECT count(*) FROM sec_live_curated.dim_principal__window_20261215_20261216"
    ).fetchone()[0]
    assert canonical_count == len(backfill_rows)
    assert window_count == len(bounded_rows)
    assert dim_principal.canonical_or_window_table(None, "2026-12-16") == (
        "dim_principal__window_begin_20261216"
    )
    assert dim_principal.canonical_or_window_table("2026-12-15", None) == (
        "dim_principal__window_20261215_latest"
    )
    assert dim_principal.canonical_or_window_table(None, None) == "dim_principal"
    with pytest.raises(ValueError, match="must not overwrite canonical dim_principal"):
        dim_principal.build_on_duckdb(
            con_backfill,
            target_table="dim_principal",
            end="2026-12-16",
        )
    with pytest.raises(ValueError, match="must not overwrite canonical dim_principal"):
        dim_principal.build_on_duckdb(
            con_backfill,
            target_table="dim_principal",
            start="2026-12-15",
            end="2026-12-16",
        )

    # Point-in-time event lookup works cleanly over [valid_from, valid_to).
    resolved = con_backfill.execute(
        """
        WITH ev(ts, pk) AS (
          VALUES
            (TIMESTAMP '2026-12-14 12:00:00', 'arn:aws:iam::111111111111:user/alice'),
            (TIMESTAMP '2026-12-15 12:00:00', 'arn:aws:iam::111111111111:user/alice'),
            (TIMESTAMP '2026-12-16 12:00:00', 'arn:aws:iam::111111111111:user/alice'),
            (TIMESTAMP '2026-12-17 12:00:00', 'arn:aws:iam::111111111111:user/bob')
        )
        SELECT ev.ts, d.principal_state_known, d.is_deleted, d.policies
        FROM ev
        JOIN sec_live_curated.dim_principal d
          ON ev.pk = d.principal_key
         AND ev.ts >= d.valid_from
         AND (d.valid_to IS NULL OR ev.ts < d.valid_to)
        ORDER BY ev.ts
        """
    ).fetchall()
    assert resolved == [
        (datetime(2026, 12, 14, 12, 0), False, False, None),
        (datetime(2026, 12, 15, 12, 0), True, False, ["P1"]),
        (datetime(2026, 12, 16, 12, 0), True, False, ["P1", "P2"]),
        (datetime(2026, 12, 17, 12, 0), True, True, None),
    ]


@pytest.mark.parametrize(
    ("mutation_sql", "expected_violation"),
    [
        (
            "DELETE FROM sec_live_curated.dim_principal "
            "WHERE valid_from = TIMESTAMP '2026-12-15 00:15:00'",
            "gap_between_intervals",
        ),
        (
            "UPDATE sec_live_curated.dim_principal "
            "SET valid_to = TIMESTAMP '2026-12-16 12:00:00' "
            "WHERE valid_from = TIMESTAMP '1970-01-01 00:00:00'",
            "overlapping_intervals",
        ),
        (
            "UPDATE sec_live_curated.dim_principal SET is_current = false WHERE is_current",
            "is_current_mismatch",
        ),
        (
            "UPDATE sec_live_curated.dim_principal "
            "SET valid_to = TIMESTAMP '2026-12-14 00:00:00' "
            "WHERE valid_from = TIMESTAMP '2026-12-15 00:15:00'",
            "invalid_interval_bounds",
        ),
        (
            "UPDATE sec_live_curated.dim_principal "
            "SET valid_from = TIMESTAMP '1980-01-01 00:00:00' "
            "WHERE NOT principal_state_known",
            "unknown_state_bad_valid_from",
        ),
        (
            "UPDATE sec_live_curated.dim_principal "
            "SET mfa_enabled = true WHERE NOT principal_state_known",
            "non_null_posture_when_unknown_or_deleted",
        ),
    ],
)
def test_scd2_invariant_sql_catches_injected_violations(mutation_sql, expected_violation):
    a1 = "111111111111"
    records = [
        _acct_sentinel(a1, "2026-12-15T00:15:00Z", "r1", 1),
        _user_row(
            a1, "alice", snapshot_at="2026-12-15T00:15:00Z", run_id="r1", uid="U1", policies=["P1"]
        ),
        _acct_sentinel(a1, "2026-12-16T00:15:00Z", "r2", 1),
        _user_row(
            a1, "alice", snapshot_at="2026-12-16T00:15:00Z", run_id="r2", uid="U1", policies=["P2"]
        ),
    ]
    con = duckdb.connect()
    dim_principal.load_snapshots_to_duckdb(con, records)
    dim_principal.build_on_duckdb(con, built_at="2026-12-16 01:00:00")
    con.execute(mutation_sql)
    violations = dim_principal.check_invariants_on_duckdb(con)
    assert any(row[3] == expected_violation for row in violations), violations


def test_zero_principal_snapshot_marks_prior_principal_deleted():
    a1 = "111111111111"
    records = [
        _acct_sentinel(a1, "2026-12-15T00:15:00Z", "r1", 1),
        _user_row(a1, "alice", snapshot_at="2026-12-15T00:15:00Z", run_id="r1", uid="U1"),
        _acct_sentinel(a1, "2026-12-16T00:15:00Z", "r2", 0),
    ]
    con = duckdb.connect()
    dim_principal.load_snapshots_to_duckdb(con, records)
    rows = dim_principal.build_on_duckdb(con, built_at="2026-12-16 01:00:00")
    assert dim_principal.check_invariants_on_duckdb(con) == []
    current = [r for r in rows if r["is_current"]]
    assert len(current) == 1
    assert current[0]["is_deleted"] is True


def test_dbt_yaml_and_date_validation_contracts():
    dbt_project = yaml.safe_load((ROOT / "transform/dbt_project.yml").read_text())
    assert dbt_project["models"]["security_event_lake"]["+table_type"] == "iceberg"
    assert dbt_project["macro-paths"] == ["macros"]
    assert dbt_project["vars"]["landing_database"] is None
    assert (ROOT / "transform/macros/generate_schema_name.sql").is_file()
    model_sql = (ROOT / "transform/models/dim_principal.sql").read_text()
    assert "schema=" not in model_sql
    assert "alias=model_alias" in model_sql
    assert "dim_principal__window_" in model_sql
    assert "bound_start is not none or bound_end is not none" in model_sql

    sources = yaml.safe_load((ROOT / "transform/models/sources.yml").read_text())
    assert "sec_replay_landing" in sources["sources"][0]["schema"]
    assert "CI_LANDING_DB" in sources["sources"][0]["schema"]
    source_cols = [c["name"] for c in sources["sources"][0]["tables"][0]["columns"]]
    assert source_cols == [*SCHEMA_COLS, "ingest_date"]

    schema = yaml.safe_load((ROOT / "transform/models/schema.yml").read_text())
    doc_cols = [c["name"] for c in schema["models"][0]["columns"]]

    con = duckdb.connect()
    dim_principal.load_snapshots_to_duckdb(con, [])
    dim_principal.build_on_duckdb(con, built_at="2026-12-15 01:00:00", verify_invariants=False)
    actual_cols = [
        desc[0] for desc in con.execute("DESCRIBE sec_live_curated.dim_principal").fetchall()
    ]
    assert doc_cols == actual_cols

    with pytest.raises(ValueError, match="start must not be after end"):
        dim_principal.render_model_sql(start="2026-12-16", end="2026-12-15")
    with pytest.raises(ValueError, match="YYYY-MM-DD"):
        dim_principal.render_model_sql(start="bad-date")
    rendered = dim_principal.render_model_sql()
    assert not re.search(r"\{\{|\{%", rendered)
    for ts_col in ("created_at", "valid_from", "valid_to", "_built_at"):
        assert f"AS timestamp(6)) AS {ts_col}" in rendered


def test_build_on_athena_atomic_publish_and_failure_cleanup():
    tf_outputs = json.dumps(
        {
            "landing_database_name": {"value": "sec_live_landing"},
            "staged_database_name": {"value": "sec_live_staged"},
            "platform": {
                "value": {
                    "writer_workgroup": "sec-live-writer",
                    "platform_bucket": "sec-live-platform",
                }
            },
        }
    )

    class _FakeProc:
        stdout = tf_outputs

    def _run_tf(_cmd, **_kwargs):
        return _FakeProc()

    class _StubAthena:
        def __init__(self, fail_invariants: bool = False) -> None:
            self.queries: list[str] = []
            self.fail_invariants = fail_invariants
            self._counter = 0

        def start_query_execution(self, **kwargs):
            self._counter += 1
            self.queries.append(kwargs["QueryString"])
            return {"QueryExecutionId": f"q-{self._counter}"}

        def get_query_execution(self, **_kwargs):
            return {"QueryExecution": {"Status": {"State": "SUCCEEDED"}}}

        def get_query_results(self, **_kwargs):
            last_sql = self.queries[-1]
            if "assert_dim_principal" in last_sql or "row_violations" in last_sql:
                if self.fail_invariants:
                    return {
                        "ResultSet": {"Rows": [{"Data": []}, {"Data": [{"VarCharValue": "bad"}]}]}
                    }
                return {"ResultSet": {"Rows": [{"Data": []}]}}
            return {"ResultSet": {"Rows": [{"Data": []}, {"Data": [{"VarCharValue": "42"}]}]}}

    class _StubGlue:
        class exceptions:
            class EntityNotFoundException(Exception):
                pass

        def __init__(self, exists: bool = True) -> None:
            self.exists = exists
            self.created: list[dict] = []
            self.updated: list[dict] = []
            self.deleted: list[str] = []

        def get_table(self, **_kwargs):
            name = _kwargs["Name"]
            if name == "dim_principal" and not self.exists:
                raise self.exceptions.EntityNotFoundException()
            location = (
                "s3://sec-live-platform/warehouse/sec_live_curated/dim_principal_data/prev-run"
                if name == "dim_principal"
                else f"s3://sec-live-platform/{name}"
            )
            return {
                "Table": {
                    "Name": name,
                    "TableType": "EXTERNAL_TABLE",
                    "StorageDescriptor": {"Location": location},
                    "PartitionKeys": [],
                    "Parameters": {
                        "table_type": "ICEBERG",
                        "metadata_location": f"s3://meta/{name}",
                    },
                }
            }

        def create_table(self, **kwargs):
            self.created.append(kwargs["TableInput"])

        def update_table(self, **kwargs):
            self.updated.append(kwargs["TableInput"])

        def delete_table(self, **kwargs):
            self.deleted.append(kwargs["Name"])

    class _Paginator:
        def paginate(self, **kwargs):
            prefix = kwargs["Prefix"]
            return [{"Contents": [{"Key": f"{prefix}file.parquet"}]}]

    class _StubS3:
        def __init__(self) -> None:
            self.deleted_batches: list = []

        def get_paginator(self, _op):
            return _Paginator()

        def delete_objects(self, **kwargs):
            self.deleted_batches.append(kwargs["Delete"]["Objects"])

    # Existing canonical table updates atomically via glue.update_table and reclaims old _data/.
    glue_ok = _StubGlue(exists=True)
    s3_ok = _StubS3()
    athena_ok = _StubAthena()
    res = dim_principal.build_on_athena(
        "security-live",
        run=_run_tf,
        clients={"athena": athena_ok, "glue": glue_ok, "s3": s3_ok},
    )
    assert res["table"] == "dim_principal"
    assert res["rows"] == 42
    assert len(glue_ok.updated) == 1
    assert glue_ok.updated[0]["Parameters"]["metadata_location"].startswith(
        "s3://meta/dim_principal__build_"
    )
    assert len(glue_ok.deleted) == 1 and glue_ok.deleted[0].startswith("dim_principal__build_")
    assert s3_ok.deleted_batches == [
        [{"Key": "warehouse/sec_live_curated/dim_principal_data/prev-run/file.parquet"}]
    ]
    assert not any(q.startswith("DELETE FROM") for q in athena_ok.queries)

    # Bounded END-only build routes to window table without overwriting canonical dim_principal.
    glue_win = _StubGlue(exists=True)
    res_win = dim_principal.build_on_athena(
        "security-live",
        end="2026-12-16",
        run=_run_tf,
        clients={"athena": _StubAthena(), "glue": glue_win, "s3": _StubS3()},
    )
    assert res_win["table"] == "dim_principal__window_begin_20261216"
    assert glue_win.updated[0]["Name"] == "dim_principal__window_begin_20261216"

    # Invariant failure leaves dim_principal untouched and cleans up unpromoted staging prefix.
    glue_fail = _StubGlue(exists=True)
    s3_fail = _StubS3()
    with pytest.raises(RuntimeError, match="SCD2 invariant check"):
        dim_principal.build_on_athena(
            "security-live",
            run=_run_tf,
            clients={"athena": _StubAthena(fail_invariants=True), "glue": glue_fail, "s3": s3_fail},
        )
    assert glue_fail.updated == []
    assert len(glue_fail.deleted) == 1
    assert len(s3_fail.deleted_batches) == 1
