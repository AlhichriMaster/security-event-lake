"""Offline checks for the public inventory; private evidence is not needed in CI."""

import re
from pathlib import Path

import pytest

from tools.capture.sanitize import check_privacy

DOCUMENT = Path(__file__).resolve().parents[1] / "docs" / "fixture-inventory.md"
PINNED_COMMIT = "34687547f01df0c3fe36710f23ee8bda1698acc1"
RULES = (
    "Impossible travel",
    "Brute-force burst",
    "Unusual API call",
    "Logging tampering",
    "Root account use",
    "Discovery burst",
    "Key used from new place",
    "GuardDuty correlation",
)
GENERAL_CASES = (
    "fires",
    "quiet",
    "threshold_minus_1",
    "threshold_exact",
    "threshold_plus_1",
    "window_boundary",
    "late_arrival",
    "retraction",
)


@pytest.fixture(scope="module")
def document():
    return DOCUMENT.read_text(encoding="utf-8")


def test_rule_sections_are_unique_and_in_plan_order(document):
    headings = re.findall(r"^## (.+)$", document, re.MULTILINE)
    assert [heading for heading in headings if heading in RULES] == list(RULES)


@pytest.mark.parametrize("rule", RULES)
def test_general_cases_in_each_rule_section(document, rule):
    section = re.search(
        rf"^## {re.escape(rule)}\n(.*?)(?=^## |\Z)", document, re.MULTILINE | re.DOTALL
    )
    assert section is not None, f"Missing rule section: {rule}"
    for case in GENERAL_CASES:
        assert re.search(rf"^\| `{case}` \| .+ \|$", section[1], re.MULTILINE), (
            f"Missing case {case} in {rule}"
        )


@pytest.mark.parametrize("rule", RULES)
def test_scenario_index_matches_recipes_and_summary(document, rule):
    section = re.search(
        rf"^## {re.escape(rule)}\n(.*?)(?=^## |\Z)", document, re.MULTILINE | re.DOTALL
    )
    index = re.search(
        rf"^### {re.escape(rule)}\n(.*?)(?=^### |\Z)", document, re.MULTILINE | re.DOTALL
    )
    assert section is not None and index is not None
    recipes = set(re.findall(r"Synthetic `([a-z][a-z0-9_]*)`:", section[1]))
    indexed = re.findall(r"^- `([a-z][a-z0-9_]*)`$", index[1], re.MULTILINE)
    assert recipes, f"No synthetic recipes for {rule}"
    assert len(indexed) == len(set(indexed)), f"Duplicate scenario in {rule} index"
    assert set(indexed) == recipes, f"Scenario index differs from recipes for {rule}"
    summary = re.search(
        rf"^\| {re.escape(rule)} \| [^|]* \| [^|]* \| (\d+) \|",
        document,
        re.MULTILINE,
    )
    assert summary is not None
    assert int(summary[1]) == len(recipes), f"Incorrect scenario count for {rule}"


def test_pinned_commit_and_source_checksums(document):
    assert PINNED_COMMIT in document
    # Inspect the provenance cells, so malformed hashes cannot evade the test
    # merely by failing to match a regex that only finds already-valid hashes.
    sources = re.findall(
        r'^\| (?:<a id="s\d+"></a>S\d+|\[S\d+\]\(#s\d+\)): `([^`]+)` \| ([^|]+) \|',
        document,
        re.MULTILINE,
    )
    assert sources, "No source provenance rows"
    hashes_by_path = {}
    for path, provenance in sources:
        if path.startswith("tests/fixtures/cloudtrail/stratus/"):
            assert provenance.strip() == "in repo"
            continue
        assert path.startswith("datasets/")
        match = re.fullmatch(r"`([0-9a-f]{40})` / `([0-9a-f]{64})`", provenance.strip())
        assert match is not None, f"Invalid commit/sha256 for {path}"
        commit, digest = match.groups()
        assert commit == PINNED_COMMIT
        assert hashes_by_path.setdefault(path, digest) == digest
    assert hashes_by_path, "No Splunk checksums cited"


def test_inventory_privacy(document):
    check_privacy(document)
    # The shared guard covers accounts, addresses and emails; also forbid key
    # IDs and literal ARNs, which this document has no reason to contain.
    assert not re.search(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|\barn:", document)
