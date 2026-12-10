"""Deterministically sanitise JSON with a private, never-committed mapping file.

Format: {"salt": "private fixed salt", "replace": {"real": "fake", ...}}.
Supply exact mappings for accounts, organization, SSO role suffix/user, source
IPs, and any other identifying names (including bucket names) present in input.
Use a stable private salt to reproduce generic ID and session-token replacements.
String keys and values undergo single-pass literal substring replacement (longest
match at each position), then generic ID/token replacement. Other JSON types and
structure are retained.
Before writing, refuse changes to key paths, protected event fields (including
event identifiers and version), and any ISO timestamp string.
Error messages retain their text except for these sensitive substitutions.
"""

import argparse
import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import sys
import tempfile
from datetime import datetime
from pathlib import Path

FAKE_ACCOUNTS = frozenset({"111111111111", "222222222222", "333333333333"})
FAKE_ORGANIZATION = "o-exampleorg1"
ACCOUNT = re.compile(r"(?<!\d)\d{12}(?!\d)")
HEX_HASH = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{32,}(?![0-9A-Fa-f])")
ORGANIZATION = re.compile(r"(?<![a-zA-Z0-9])o-[a-z0-9]{10,32}(?![a-zA-Z0-9])")
IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)")
UUID = re.compile(
    r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}"
    r"(?![0-9A-Fa-f])"
)
AWS_IPV6_EXCLUSIONS = re.compile(r'arn:aws[^\s"]*|\bAWS::[A-Za-z0-9]+::[A-Za-z0-9]+\b')
IPV6 = re.compile(
    r"(?<![\w:.%~-])"
    # Consume a non-address label such as 'source:' without taking a hex group.
    r"(?:(?![0-9A-Fa-f]{1,4}:)[A-Za-z_][\w-]*:)?"
    r"(?P<address>[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*(?:%[\w.~-]+)?)"
    r"(?![\w:.%~-])"
)
TOKEN = re.compile(r"[A-Za-z0-9+/=_-]{16,}")
PROTECTED_FIELDS = frozenset(
    {
        "eventName",
        "eventSource",
        "eventType",
        "errorCode",
        "eventTime",
        "eventID",
        "sharedEventID",
        "requestID",
        "eventVersion",
    }
)
DOCUMENTATION_IPV6 = ipaddress.ip_network("2001:db8::/32")
EMAIL = re.compile(r"[\w.!#$%&'*+/=?^`{|}~-]+@([A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?)")
DOCUMENTATION_EMAIL_DOMAINS = frozenset({"example.com", "example.org", "example.net"})
DOCUMENTATION_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
)
# AWS unique IDs share a four-character A-prefixed resource-type identifier.
AWS_ID = re.compile(
    r"(?<![A-Za-z0-9])(?:(?:AKIA|ASIA)[A-Z0-9]{16}|A[A-Z0-9]{3}[A-Z0-9]{17,21})"
    r"(?![A-Za-z0-9])"
)


def strings(value):
    if isinstance(value, dict):
        for key, item in value.items():
            yield key
            yield from strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from strings(item)
    elif isinstance(value, str):
        yield value
    elif isinstance(value, (int, float)):
        yield str(value)


def check_privacy(value, real_values=()):
    """Shared output/fixture guard. Errors deliberately omit sensitive values."""
    folded_real_values = tuple(real.casefold() for real in real_values)
    for text in strings(value):
        if any(real in text.casefold() for real in folded_real_values):
            raise ValueError("A private mapping source value survives sanitisation")
        # UUID final groups and long hex hashes can contain twelve decimal digits.
        account_text = HEX_HASH.sub("", UUID.sub("", text))
        if any(account not in FAKE_ACCOUNTS for account in ACCOUNT.findall(account_text)):
            raise ValueError("Undocumented 12-digit account number")
        if any(org != FAKE_ORGANIZATION for org in ORGANIZATION.findall(text)):
            raise ValueError("Undocumented organization ID")
        for address in IPV4.findall(text):
            try:
                parsed = ipaddress.ip_address(address)
            except ValueError:
                raise ValueError("Invalid IPv4-like value") from None
            if not any(parsed in network for network in DOCUMENTATION_NETWORKS):
                raise ValueError("IPv4 address outside documentation ranges")
        for match in IPV6.finditer(AWS_IPV6_EXCLUSIONS.sub(" ", text)):
            address = match["address"].rstrip(".")
            # Require a nonempty address side; never retry shorter suffixes.
            if not re.search(r"[0-9A-Fa-f]", address.split("%", 1)[0]):
                continue
            try:
                parsed = ipaddress.IPv6Address(address)
            except ValueError:
                # Colon-delimited timestamps and other non-address tokens are ignored.
                continue
            if parsed not in DOCUMENTATION_IPV6:
                raise ValueError("IPv6 address outside documentation range")
        if any(domain.lower() not in DOCUMENTATION_EMAIL_DOMAINS for domain in EMAIL.findall(text)):
            raise ValueError("Email address outside documentation domains")


def sanitise(value, mapping):
    salt, replacements = mapping.get("salt"), mapping.get("replace")
    if not isinstance(salt, str) or not salt or not isinstance(replacements, dict):
        raise ValueError("Mapping requires a nonempty string salt and a replace object")
    if any(
        not isinstance(real, str) or not real or not isinstance(fake, str)
        for real, fake in replacements.items()
    ):
        raise ValueError("Mapping replacements must be strings with nonempty source values")
    ordered = sorted(replacements, key=lambda real: (-len(real), real))
    exact_pattern = re.compile("|".join(map(re.escape, ordered))) if ordered else None

    def exact(text):
        return (
            exact_pattern.sub(lambda match: replacements[match[0]], text) if exact_pattern else text
        )

    def digest(text, length):
        hashed = hmac.new(salt.encode(), text.encode(), hashlib.sha256).digest()
        encoded = base64.b32encode(hashed).decode().rstrip("=")
        return (encoded * (length // len(encoded) + 1))[:length]

    tokens = {}

    def find_tokens(item):
        if isinstance(item, dict):
            for key, child in item.items():
                normalized = re.sub(r"[^a-z]", "", key.lower())
                if (
                    ("sessiontoken" in normalized or "securitytoken" in normalized)
                    and isinstance(child, str)
                    and TOKEN.fullmatch(child)
                ):
                    token = exact(child)
                    if TOKEN.fullmatch(token):
                        tokens[token] = digest(token, max(32, len(token)))
                find_tokens(child)
        elif isinstance(item, list):
            for child in item:
                find_tokens(child)

    find_tokens(value)
    token_pattern = (
        re.compile("|".join(map(re.escape, sorted(tokens, key=lambda t: (-len(t), t)))))
        if tokens
        else None
    )

    def transform(text):
        text = exact(text)
        if token_pattern:
            text = token_pattern.sub(lambda m: tokens[m[0]], text)
        return AWS_ID.sub(lambda m: m[0][:4] + digest(m[0], len(m[0]) - 4), text)

    def walk(item):
        if isinstance(item, dict):
            result = {}
            for key, child in item.items():
                clean_key = transform(key)
                if clean_key in result:
                    raise ValueError("Sanitised keys collide; revise the mapping")
                result[clean_key] = walk(child)
            return result
        if isinstance(item, list):
            return [walk(child) for child in item]
        return transform(item) if isinstance(item, str) else item

    return walk(value)


def check_preservation(original, result):
    """Refuse structural or protected event-field changes before any output write."""

    def key_paths(item, path=()):
        yield path, item
        if isinstance(item, dict):
            for key, child in item.items():
                child_path = (*path, key)
                yield from key_paths(child, child_path)
        elif isinstance(item, list):
            for index, child in enumerate(item):
                yield from key_paths(child, (*path, index))

    before, after = dict(key_paths(original)), dict(key_paths(result))
    if before.keys() != after.keys():
        raise ValueError("Sanitisation changes key paths; revise the mapping")
    if any(before[path] != after[path] for path in before if path and path[-1] in PROTECTED_FIELDS):
        raise ValueError("Sanitisation changes a protected event field; revise the mapping")
    for path, value in before.items():
        if not isinstance(value, str) or not re.match(r"\d{4}.*[Tt ]\d{2}", value):
            continue
        try:
            datetime.fromisoformat(value)
        except ValueError:
            continue
        if value != after[path]:
            raise ValueError("Sanitisation changes an ISO timestamp; revise the mapping")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mapping", required=True, type=Path)
    parser.add_argument("--in", dest="source", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args(argv)
    if args.out.resolve() in {args.source.resolve(), args.mapping.resolve()}:
        print("Sanitisation refused: output must differ from input and mapping", file=sys.stderr)
        return 1
    temporary = None
    try:
        mapping = json.loads(args.mapping.read_text(encoding="utf-8"))
        value = json.loads(args.source.read_text(encoding="utf-8"))
        result = sanitise(value, mapping)
        check_preservation(value, result)
        check_privacy(result, mapping["replace"])
        serialized = json.dumps(result, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
        check_privacy(json.loads(serialized), mapping["replace"])
        args.out.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=args.out.parent, prefix=".sanitize-", delete=False
        ) as output:
            temporary = Path(output.name)
            output.write(serialized)
        os.replace(temporary, args.out)
    except (OSError, ValueError, TypeError, AttributeError) as exc:
        print(f"Sanitisation refused: {exc}", file=sys.stderr)
        return 1
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    print("Sanitised JSON written; privacy checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
