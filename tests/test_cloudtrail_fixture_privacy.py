"""The same privacy guard runs on sanitiser output and every CloudTrail fixture."""

import json
from pathlib import Path

import pytest

from tools.capture.sanitize import (
    DOCUMENTATION_EMAIL_DOMAINS,
    DOCUMENTATION_IPV6,
    FAKE_ACCOUNTS,
    FAKE_ORGANIZATION,
    check_privacy,
)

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
    assert str(DOCUMENTATION_IPV6) in readme
    assert all(domain in readme for domain in DOCUMENTATION_EMAIL_DOMAINS)


def test_documented_values_allowed():
    check_privacy(
        {
            "accounts": sorted(FAKE_ACCOUNTS),
            "organization": FAKE_ORGANIZATION,
            "ips": ["192.0.2.0", "198.51.100.255", "203.0.113.1"],
            "arn": "arn:aws:iam::333333333333:role/example-role",
            "ipv6": ["2001:db8::1", "[2001:DB8:ffff:ffff:ffff:ffff:ffff:ffff]:443"],
            "email": ["user@example.com", "user+tag@EXAMPLE.ORG", "User <user@example.net>"],
            "eventTime": "2026-01-01T00:00:00Z",
            "message": "IPv6 source: 2001:db8::1. IPv4 source: 203.0.113.1.",
            "labelledIPv6": ["source:2001:db8::1", "IP:2001:db8::1"],
        }
    )


@pytest.mark.parametrize(
    "value",
    [
        "arn:aws:s3:::bucket",
        "arn:aws:s3:::abc/key",
        "AWS::S3::Bucket",
        "abc:::abc",
        "prefix2001:db9::1suffix",
        "2001:db8:::abc",
    ],
)
def test_ipv6_scan_requires_a_complete_address_and_skips_aws_tokens(value):
    check_privacy({value: [value]})


def test_aws_token_exclusions_do_not_hide_separate_ipv6_addresses():
    for token in ("arn:aws:s3:::abc/key", "AWS::S3::Bucket"):
        with pytest.raises(ValueError, match="IPv6"):
            check_privacy(token + " source:2001:" + "db9::1")


@pytest.mark.parametrize("field", ["eventID", "requestID", "sharedEventID"])
def test_uuid_with_decimal_final_group_is_allowed(field):
    identifier = "abcdefab-abcd-4abc-8abc-" + "9" * 12
    check_privacy({field: identifier, identifier: "UUID key"})
    with pytest.raises(ValueError, match="account"):
        check_privacy({field: identifier + "/" + "9" * 12})


def test_sha256_with_decimal_run_is_allowed():
    digest = "abcdef" * 4 + "123456789012" + "abcd" * 7
    assert len(digest) == 64
    check_privacy({"sha256": digest, digest: "hash key"})
    with pytest.raises(ValueError, match="account"):
        check_privacy({"sha256": digest + "/b" + "123456789012"})


@pytest.mark.parametrize(
    "value",
    [
        "9" * 12,
        int("9" * 12),
        "arn:aws:iam::" + "9" * 12 + ":role/example-role",
        ":" + "9" * 12 + "/",
        "/" + "9" * 12 + ":",
        "b" + "123456789012",
        "o-" + "z" * 10,
        "arn:aws:organizations::111111111111:organization/o-" + "z" * 10,
        ".".join(["10", "0", "0", "1"]),
        ".".join(["10", "0", "0", "1"]) + ".",
        "from " + ".".join(["10", "0", "0", "1"]) + ".",
        ".".join(["203", "0", "114", "1"]),
        "2001:" + "db9::1",
        "source:2001:" + "db9::1",
        "IP:fe80" + "::1",
        "[2001:" + "db9::1]:443",
        "2001:" + "db9:0:0:0:0:0:1",
        "2001:" + "db9::1.",
        "fe80" + "::1%eth0",
        "::" + "1",
        "::ffff:" + "203.0.113.1",
        "synthetic@" + "invalid.test",
        "Synthetic <synthetic@" + "invalid.test>",
        "synthetic@sub." + "example.com",
        "synthetic@example.com." + "invalid",
    ],
)
def test_guard_checks_nested_values_and_keys(value):
    with pytest.raises(ValueError):
        check_privacy({"nested": [{"value": value}]})
    with pytest.raises(ValueError):
        check_privacy({str(value): None})


def test_all_capture_json_files_are_private(tracked_capture_files):
    root = Path(__file__).resolve().parents[1] / "captures"
    for path in sorted(p for p in tracked_capture_files if p.suffix == ".json"):
        try:
            check_privacy(json.loads(path.read_text(encoding="utf-8")))
        except ValueError as exc:
            pytest.fail(f"{path.relative_to(root)}: {exc}")
