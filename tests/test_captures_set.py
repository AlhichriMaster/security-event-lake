"""Run every committed capture through the normaliser and the rule fixture engine."""

from datetime import timedelta

import pytest
from test_rules import RULES, duckdb_engine

from tools.replay import replay as rep
from tools.rule_fixtures import Staged

SLOT = "2026-12-15T12:00:00Z"


def test_tracked_capture_directories_are_complete(tracked_capture_files):
    root = rep.DEFAULT_CAPTURES_ROOT
    directories = {
        root / path.relative_to(root).parts[0]
        for path in tracked_capture_files
        if path.parent != root
    }
    for directory in directories:
        for filename in ("manifest.json", "records.json"):
            path = directory / filename
            assert path in tracked_capture_files and path.is_file(), path


@pytest.mark.parametrize("name", rep.discover_captures())
def test_capture_rules(name):
    records, manifest, expected = rep.load_capture(name)
    assert manifest["name"] == name
    for field in ("technique", "role_name", "session_prefix"):
        assert isinstance(manifest[field], str) and manifest[field].strip()
    assert rep.parse_utc(manifest["start"]) <= rep.parse_utc(manifest["end"])
    rep.parse_utc(manifest["captured_at"])
    assert type(manifest["record_count"]) is int
    assert manifest["record_count"] == len(records) > 0
    assert expected and set(expected) <= RULES.keys()
    assert len(RULES) == 8
    shifted, start, end = rep.prepare_records(records, now=rep.parse_utc(SLOT), run_id="offline")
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
