"""The same privacy guard runs on sanitiser output and every CloudTrail fixture."""

import json
from pathlib import Path

import pytest

from tools.capture.sanitize import FAKE_ACCOUNTS, FAKE_ORGANIZATION, check_privacy

FIXTURES = Path(__file__).parent / "fixtures" / "cloudtrail"


def test_all_cloudtrail_json_fixtures_are_private():
    for path in sorted(FIXTURES.rglob("*.json")):
        try:
            check_privacy(json.loads(path.read_text(encoding="utf-8")))
        except ValueError as exc:
            pytest.fail(f"{path.relative_to(FIXTURES)}: {exc}")


def test_guard_allowlist_is_documented():
    readme = (FIXTURES / "stratus" / "README.md").read_text()
    assert all(account in readme for account in FAKE_ACCOUNTS)
    assert FAKE_ORGANIZATION in readme


def test_documented_values_allowed():
    check_privacy(
        {
            "accounts": sorted(FAKE_ACCOUNTS),
            "organization": FAKE_ORGANIZATION,
            "ips": ["192.0.2.0", "198.51.100.255", "203.0.113.1"],
            "arn": "arn:aws:iam::333333333333:role/example-role",
        }
    )


@pytest.mark.parametrize(
    "value",
    [
        "9" * 12,
        int("9" * 12),
        "arn:aws:iam::" + "9" * 12 + ":role/example-role",
        "o-" + "z" * 10,
        "arn:aws:organizations::111111111111:organization/o-" + "z" * 10,
        ".".join(["10", "0", "0", "1"]),
        ".".join(["203", "0", "114", "1"]),
    ],
)
def test_guard_checks_nested_values_and_keys(value):
    with pytest.raises(ValueError):
        check_privacy({"nested": [{"value": value}]})
    with pytest.raises(ValueError):
        check_privacy({str(value): None})
