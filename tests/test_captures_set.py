"""Run every committed capture through the normaliser and the rule fixture engine."""

from datetime import timedelta

import pytest
from test_rules import RULES, duckdb_engine

from tools.replay.replay import DEFAULT_CAPTURES_ROOT, load_capture, parse_utc, prepare_records
from tools.rule_fixtures import Staged

SLOT = "2026-12-15T12:00:00Z"
CAPTURES = sorted(path.name for path in DEFAULT_CAPTURES_ROOT.iterdir() if path.is_dir())


@pytest.mark.parametrize("name", CAPTURES)
def test_capture_rules(name):
    records, manifest, expected = load_capture(name)
    assert manifest["name"] == name
    for field in ("technique", "role_name", "session_prefix"):
        assert isinstance(manifest[field], str) and manifest[field].strip()
    assert parse_utc(manifest["start"]) <= parse_utc(manifest["end"])
    parse_utc(manifest["captured_at"])
    assert type(manifest["record_count"]) is int
    assert manifest["record_count"] == len(records) > 0
    assert expected and set(expected) <= RULES.keys()
    assert len(RULES) == 8
    shifted, start, end = prepare_records(records, now=parse_utc(SLOT), run_id="offline")
    assert end - start < timedelta(hours=23)
    staged = Staged()
    # Staged.stage calls cloudtrail_row on every record and raises on any reject.
    staged.stage(shifted, SLOT)
    fired = {}
    for rule_id, rule in RULES.items():
        columns, rows = duckdb_engine(rule, SLOT, staged)
        if rows:
            fired[rule_id] = [dict(zip(columns, row, strict=True)) for row in rows]
    assert sorted(fired) == sorted(manifest["expected_rules"])
    if name in {"cloudtrail-stop", "org-trail-stop-denied"}:
        severity = "critical" if name == "cloudtrail-stop" else "high"
        assert any(row["severity"] == severity for row in fired["logging_tampering"])
    elif name == "ec2-get-password-data":
        assert any(row["burst_type"] == "denied" for row in fired["discovery_burst"])
    elif name in {"iam-backdoor-user", "s3-backdoor-bucket-policy"}:
        assert any(row["severity"] == "high" for row in fired["unusual_api_call"])
