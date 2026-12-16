"""Shared rule-fixture harness (docs/plan.md 8.1, 8.2).

A fixture case is `detections/fixtures/<rule_id>/<case>.json`: raw CloudTrail
records per cycle, mapped by the real normaliser and staged with the merge's
semantics (first delivery of an event_uid wins), then evaluated by an engine:
DuckDB here (tests/test_rules.py), real Athena in tools/rules_athena.py. Every
result row passes through detect.occurrence(), exactly as Reconcile reads it,
and the produced occurrences must equal the case's `expect` for that cycle.
"""

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

import yaml

from ingestion.geoip_refresh.handler import _parse_ipv4_cidr
from ingestion.normaliser import handler
from pipeline import detect

ROOT = Path(__file__).resolve().parents[1]
DETECTIONS = ROOT / "detections"
SCHEMAS = json.loads((ROOT / "ingestion/normaliser/schemas.json").read_text())
STAGED = {
    name: [*columns, {"name": "_staged_at", "type": "timestamp"}]
    for name, columns in SCHEMAS.items()
}
CONFIG = detect.Config(workgroup="fixtures", staged_db="staged", ops_topic_arn="fixtures")
CASES = (
    "fires",
    "quiet",
    "threshold_minus_1",
    "threshold_exact",
    "threshold_plus_1",
    "window_boundary",
    "late_arrival",
    "retraction",
)
CASE_KEYS = {"description", "cycles", "expect"}
OPTIONAL_CASE_KEYS = {"geo"}
GEO_ENTRY_KEYS = {
    "network",
    "geo_country",
    "geo_city",
    "geo_lat",
    "geo_lon",
    "asn",
    "asn_org",
    "geo_version",
}
GEO_RANGES_COLUMNS = (
    {"name": "range_kind", "type": "string"},
    {"name": "ip_bucket_16", "type": "int"},
    {"name": "ip_start_int", "type": "bigint"},
    {"name": "ip_end_int", "type": "bigint"},
    {"name": "network", "type": "string"},
    {"name": "geo_country", "type": "string"},
    {"name": "geo_city", "type": "string"},
    {"name": "geo_lat", "type": "double"},
    {"name": "geo_lon", "type": "double"},
    {"name": "asn", "type": "bigint"},
    {"name": "asn_org", "type": "string"},
    {"name": "geo_version", "type": "string"},
    {"name": "_source_ingest_date", "type": "string"},
    {"name": "_run_id", "type": "string"},
    {"name": "_built_at", "type": "timestamp"},
)
NOT_APPLICABLE_KEYS = {"description", "not_applicable"}
CYCLE_KEYS = {"slot", "staged_at", "records", "records_from", "event_names"}
EXPECT_KEYS = {"occurrence_key", "anchor_time", "severity", "event_count", "dedup"}


class FixtureError(ValueError):
    pass


def load_rules(directory=DETECTIONS):
    """The Python equivalent of detect.tf's Terraform rules.json expression."""
    rules = {}
    for path in sorted((directory / "rules").glob("*.yaml")):
        rule = yaml.safe_load(path.read_text())
        rules[rule["id"]] = rule | {"sql_text": (directory / rule["sql"]).read_text()}
    return rules


def load_case(path):
    case = json.loads(Path(path).read_text())
    if "not_applicable" in case:
        if set(case) != NOT_APPLICABLE_KEYS or case["not_applicable"] is not True:
            raise FixtureError(f"{path}: a not-applicable case has only {NOT_APPLICABLE_KEYS}")
        return case
    if not (CASE_KEYS <= set(case) <= (CASE_KEYS | OPTIONAL_CASE_KEYS)):
        raise FixtureError(
            f"{path}: keys must be {sorted(CASE_KEYS)} (+ optional {sorted(OPTIONAL_CASE_KEYS)})"
        )
    if "geo" in case:
        if not isinstance(case["geo"], list):
            raise FixtureError(f"{path}: geo must be a list")
        for entry in case["geo"]:
            if not isinstance(entry, dict) or not ({"network"} <= set(entry) <= GEO_ENTRY_KEYS):
                keys = sorted(entry) if isinstance(entry, dict) else entry
                raise FixtureError(f"{path}: invalid geo entry keys {keys!r}")
            if _parse_ipv4_cidr(entry["network"]) is None:
                raise FixtureError(f"{path}: invalid IPv4 CIDR in geo entry: {entry['network']!r}")
    if len(case["expect"]) != len(case["cycles"]):
        raise FixtureError(f"{path}: one expect list per cycle")
    for cycle in case["cycles"]:
        if not set(cycle) <= CYCLE_KEYS or not {"slot", "staged_at"} <= set(cycle):
            raise FixtureError(f"{path}: unknown or missing cycle keys")
        if ("records" in cycle) == ("records_from" in cycle):
            raise FixtureError(f"{path}: give exactly one of records and records_from")
    for expected in case["expect"]:
        for entry in expected:
            if set(entry) != EXPECT_KEYS:
                raise FixtureError(f"{path}: expect entries have exactly {sorted(EXPECT_KEYS)}")
    return case


def case_paths(rule_id):
    return {path.stem: path for path in sorted((DETECTIONS / "fixtures" / rule_id).glob("*.json"))}


def utc(text):
    return datetime.fromisoformat(text.replace("Z", "+00:00")).astimezone(UTC)


def cycle_records(cycle):
    if "records" in cycle:
        return cycle["records"]
    records = json.loads((ROOT / cycle["records_from"]).read_text())
    names = cycle.get("event_names")
    return [record for record in records if names is None or record["eventName"] in names]


class Staged:
    """Staged tables after merges: keyed by natural key, first delivery wins."""

    def __init__(self):
        self.tables = {name: {} for name in STAGED}
        self.geo_ranges = []

    def stage_geo(self, entries, *, built_at="2026-12-10T00:00:00Z"):
        built = utc(built_at)
        source_date = built.strftime("%Y-%m-%d")
        for entry in entries:
            parsed = _parse_ipv4_cidr(entry["network"])
            if parsed is None:
                raise FixtureError(f"invalid CIDR network in geo entry: {entry['network']!r}")
            network, start_int, end_int, start_b16, end_b16 = parsed
            version = entry.get("geo_version", "city=fixture-v1;asn=fixture-v1")
            if entry.get("geo_lat") is not None and entry.get("geo_lon") is not None:
                for b16 in range(start_b16, end_b16 + 1):
                    self.geo_ranges.append(
                        {
                            "range_kind": "city",
                            "ip_bucket_16": b16,
                            "ip_start_int": start_int,
                            "ip_end_int": end_int,
                            "network": network,
                            "geo_country": entry.get("geo_country"),
                            "geo_city": entry.get("geo_city"),
                            "geo_lat": float(entry["geo_lat"]),
                            "geo_lon": float(entry["geo_lon"]),
                            "asn": None,
                            "asn_org": None,
                            "geo_version": version,
                            "_source_ingest_date": source_date,
                            "_run_id": "fixture",
                            "_built_at": built,
                        }
                    )
            if entry.get("asn") is not None:
                for b16 in range(start_b16, end_b16 + 1):
                    self.geo_ranges.append(
                        {
                            "range_kind": "asn",
                            "ip_bucket_16": b16,
                            "ip_start_int": start_int,
                            "ip_end_int": end_int,
                            "network": network,
                            "geo_country": None,
                            "geo_city": None,
                            "geo_lat": None,
                            "geo_lon": None,
                            "asn": int(entry["asn"]),
                            "asn_org": entry.get("asn_org"),
                            "geo_version": version,
                            "_source_ingest_date": source_date,
                            "_run_id": "fixture",
                            "_built_at": built,
                        }
                    )

    def stage(self, records, staged_at):
        for record in records:
            mapped, reason = handler.cloudtrail_row(record)
            if mapped is None:
                raise FixtureError(f"fixture record rejected by the normaliser: {reason}")
            name, row = mapped
            # As handler.process_batch: the canonical record hash, which also
            # stands in for a missing eventID.
            record_hash = hashlib.sha256(handler.canonical(record).encode("utf-8")).hexdigest()
            row["event_uid"] = row["event_uid"] or record_hash
            if row["event_uid"] in self.tables[name]:
                continue  # MERGE ... WHEN NOT MATCHED THEN INSERT
            full = {column["name"]: row.get(column["name"]) for column in STAGED[name]}
            full.update(
                _source_file="fixture",
                _record_hash=record_hash,
                _run_id="fixture",
                _ingested_at=utc(staged_at),
                data_origin="fixture",
                _staged_at=utc(staged_at),
            )
            self.tables[name][row["event_uid"]] = full


def produced(rule, slot, header, rows):
    """Result rows read as Reconcile reads them, reduced to the expect shape."""
    # As detect.reconcile_rule: the header is checked even when no row comes back.
    if header != detect.expected_columns(rule):
        raise detect.DetectionError(f"{rule['id']}: result columns do not match the contract")
    anchor_start, anchor_end = detect.horizon(slot, CONFIG)
    found = []
    for row in rows:
        item = detect.occurrence(rule, header, row, anchor_start, anchor_end)
        found.append(
            {
                "occurrence_key": item["occurrence_key"],
                "anchor_time": item["anchor_time"],
                "severity": item["severity"],
                "event_count": item["event_count"],
                "dedup": item["dedup_values"],
            }
        )
    keys = [entry["occurrence_key"] for entry in found]
    if len(keys) != len(set(keys)):
        raise detect.DetectionError(f"{rule['id']}: duplicate occurrence_key")
    return sorted(found, key=lambda entry: entry["occurrence_key"])


def run_case(rule, case, engine):
    """[(cycle index, produced, expected)] for every cycle of a case.

    `engine(rule, slot, staged)` returns (header, rows) with Athena-style string
    cells, as detect.result_rows does.
    """
    staged, results = Staged(), []
    if case.get("geo"):
        staged.stage_geo(case["geo"])
    for index, (cycle, expected) in enumerate(zip(case["cycles"], case["expect"], strict=True)):
        staged.stage(cycle_records(cycle), cycle["staged_at"])
        for entry in expected:
            dedup = entry["dedup"]
            if not isinstance(dedup, dict) or list(dedup) != rule["dedup_fields"]:
                raise FixtureError(f"{rule['id']}: dedup maps the rule's dedup_fields in order")
        header, rows = engine(rule, cycle["slot"], staged)
        results.append(
            (
                index,
                produced(rule, cycle["slot"], header, rows),
                sorted(expected, key=lambda entry: entry["occurrence_key"]),
            )
        )
    return results


def cell(value):
    """A value as Athena's GetQueryResults returns it: text, or None for NULL."""
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.strftime("%Y-%m-%d %H:%M:%S.%f")
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)
