"""Offline, privacy-preserving facts for the eight fixture-inventory rules.

JSONL is parsed line by line from verified bytes; JSON arrays and pretty-printed
wrappers are decoded as documents. Records are processed in (eventTime, eventID)
order before assigning labels by first appearance in that order. Windows
use event time, inclusive endpoints and complete timestamp peer groups. Crossing
times compare consecutive observed windows, not an unobserved expiry instant.
Brute-force success_within_30_minutes requires a strictly later success; successes
at the crossing timestamp are ambiguous and counted separately for each group.
This is evidence for the later inventory, not a detector or a GeoIP substitute.
"""

import argparse
import hashlib
import ipaddress
import json
import os
import re
import sys
import tempfile
from bisect import bisect_right
from collections import Counter, defaultdict, deque
from datetime import UTC, datetime, timedelta
from io import StringIO
from itertools import groupby, pairwise
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SENSITIVE = frozenset({"CreateAccessKey", "AttachUserPolicy", "PutBucketPolicy", "GetSecretValue"})
TAMPERING = ("StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors", "DeleteDetector")
DENIED = frozenset(
    {
        "AccessDenied",
        "AccessDeniedException",
        "UnauthorizedOperation",
        "Client.UnauthorizedOperation",
    }
)
IDENTITY_TYPES = frozenset(
    {
        "Root",
        "IAMUser",
        "AssumedRole",
        "FederatedUser",
        "AWSAccount",
        "AWSService",
        "IdentityCenterUser",
        "Directory",
        "Unknown",
    }
)
PRIVATE = re.compile(
    r"\d{12}|(?:\d{1,3}\.){3}\d{1,3}|AKIA|ASIA|arn:|@|:|\bo-[a-z0-9]{10,32}\b", re.IGNORECASE
)
HIDDEN = "HIDDEN_DUE_TO_SECURITY_REASONS"


class InventoryError(ValueError):
    """An inventory validation failure whose message is safe to report."""


def string(value):
    return value if isinstance(value, str) else ""


def mapping(value):
    return value if isinstance(value, dict) else {}


def public_name(value):
    """Preserve service/operation/error identifiers, never arbitrary payloads."""
    value = string(value)
    if value and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]*", value) and not PRIVATE.search(value):
        return value
    return "unknown" if not value else "redacted"


def timestamp(value):
    try:
        result = datetime.fromisoformat(string(value))
        return result.astimezone(UTC) if result.tzinfo is not None else None
    except (ValueError, OverflowError):
        return None


def utc(value):
    return value.isoformat().replace("+00:00", "Z")


def span(times):
    times = list(times)
    if not times:
        return {"first": None, "last": None, "days": 0}
    first, last = min(times), max(times)
    return {
        "first": utc(first),
        "last": utc(last),
        "days": round((last - first).total_seconds() / 86400, 9),
    }


class Labels:
    def __init__(self):
        self.values = {}

    def get(self, value, prefix):
        if value not in self.values:
            self.values[value] = f"{prefix}:{len(self.values) + 1}"
        return self.values[value]


def objects(value, stats):
    stack = [value]
    while stack:
        value = stack.pop()
        if isinstance(value, list):
            stack.extend(reversed(value))
        elif isinstance(value, dict):
            for key in ("Records", "Findings", "findings"):
                if isinstance(value.get(key), list):
                    stack.append(value[key])
                    break
            else:
                yield value
        else:
            stats["invalid_records"] += 1


def read_records(content, stats):
    """Fall back to line recovery if an attempted whole JSON document is invalid."""
    document = content.decode("utf-8-sig", errors="replace")
    with StringIO(document) as handle:
        first = True
        for line in handle:
            if not line.strip():
                continue
            try:
                value = json.loads(line)
            except (ValueError, RecursionError):
                if first and line.lstrip().startswith(("{", "[")):
                    try:
                        value = json.loads(document)
                    except (ValueError, RecursionError):
                        pass
                    else:
                        yield from objects(value, stats)
                        return
                stats["unparseable_lines"] += 1
            else:
                yield from objects(value, stats)
            first = False


def window_facts(events, seconds, threshold, distinct=False):
    """O(n log n) sorting followed by an O(n) inclusive RANGE sweep."""
    pending = deque()
    counts = Counter()
    maximum = previous = 0
    crossings, boundaries = [], []
    near = {
        name: {"count": count, "window_count": 0, "times": []}
        for name, count in (
            ("threshold_minus_1", threshold - 1),
            ("threshold_exact", threshold),
            ("threshold_plus_1", threshold + 1),
        )
    }
    for time, peers in groupby(sorted(events, key=lambda event: event[0]), key=lambda e: e[0]):
        lower = time - timedelta(seconds=seconds)
        while pending and pending[0][0] < lower:
            _, value = pending.popleft()
            counts[value] -= 1
            if not counts[value]:
                del counts[value]
        for event in peers:
            pending.append(event)
            counts[event[1]] += 1
        count = len(counts) if distinct else len(pending)
        maximum = max(maximum, count)
        if count >= threshold > previous:
            crossings.append({"time": utc(time), "count": count})
        for evidence in near.values():
            if count == evidence["count"]:
                evidence["window_count"] += 1
                evidence["times"].append(utc(time))
        if pending[0][0] == lower:
            boundaries.append(utc(time))
        previous = count
    return {
        "max_count": maximum,
        "meets_threshold": maximum >= threshold,
        "crossings": crossings,
        "threshold_counts": near,
        "inclusive_boundary_times": boundaries,
    }


def brute_facts(groups):
    result = []
    for label, outcomes in groups.items():
        facts = window_facts([(t, None) for t in outcomes["failures"]], 300, 10)
        successes = sorted(outcomes["successes"])
        success_counts = Counter(successes)
        same_timestamp_count = 0
        for crossing in facts["crossings"]:
            time = timestamp(crossing["time"])
            crossing["success_same_timestamp_count"] = success_counts[time]
            same_timestamp_count += success_counts[time]
            index = bisect_right(successes, time)
            following = successes[index] if index < len(successes) else None
            within = following is not None and following <= time + timedelta(minutes=30)
            crossing["success_within_30_minutes"] = within
            crossing["success_time"] = utc(following) if within else None
        result.append(
            {
                "label": label,
                "failure_count": len(outcomes["failures"]),
                "success_same_timestamp": same_timestamp_count > 0,
                "success_same_timestamp_count": same_timestamp_count,
                **facts,
            }
        )
    return result


def is_finding(record):
    while (
        isinstance(record, dict)
        and record.get("source") == "aws.guardduty"
        and isinstance(record.get("detail"), dict)
    ):
        record = record["detail"]
    service = mapping(record.get("service"))
    return bool(
        record.get("type")
        and isinstance(record.get("resource"), dict)
        and (service.get("serviceName") == "guardduty" or record.get("schemaVersion"))
    )


def principal_key(identity, account):
    """Use the stable identity from plan 6.2, never a role session or access key."""
    kind = string(identity.get("type"))
    arn = string(identity.get("arn"))
    if kind == "AssumedRole":
        issuer = mapping(mapping(identity.get("sessionContext")).get("sessionIssuer"))
        return string(issuer.get("arn")) or arn.rpartition("/")[0] or None
    if kind == "IAMUser":
        return arn or None
    if kind == "Root":
        return ("root", account) if account else None
    return arn or string(identity.get("principalId")) or None


def event_order(record):
    """Keep event IDs internal; missing/invalid times sort after timed records."""
    return (
        timestamp(record.get("eventTime")) or datetime.max.replace(tzinfo=UTC),
        string(record.get("eventID")),
    )


def analyse(source):
    """Analyse a path or an immutable buffer already verified against its manifest."""
    content = source.read_bytes() if isinstance(source, Path) else source
    stats = {
        "unparseable_lines": 0,
        "invalid_records": 0,
        "invalid_event_times": 0,
        "missing_principal_records": 0,
        "non_ip_source_records": 0,
    }
    principals, ips, users, keys = (Labels() for _ in range(4))
    all_times, logins = [], defaultdict(list)
    operations, sensitive = defaultdict(set), Counter()
    discovery, denied = defaultdict(list), defaultdict(list)
    by_ip = defaultdict(lambda: {"failures": [], "successes": []})
    by_user = defaultdict(lambda: {"failures": [], "successes": []})
    key_data = {}
    tampering = {name: {"success": 0, "errors": Counter()} for name in TAMPERING}
    roots = Counter()
    hidden = hidden_failures = unknown_users = unknown_outcomes = 0
    finding_count = call_count = record_count = 0
    untimed_successful_logins = 0
    for record in sorted(read_records(content, stats), key=event_order):
        record_count += 1
        if is_finding(record):
            finding_count += 1
            continue
        time = timestamp(record.get("eventTime"))
        if time is None:
            stats["invalid_event_times"] += 1
        else:
            all_times.append(time)
        identity = mapping(record.get("userIdentity"))
        kind = string(identity.get("type"))
        kind = kind if kind in IDENTITY_TYPES else "Unknown"
        account = string(identity.get("accountId")) or string(record.get("recipientAccountId"))
        key = string(identity.get("accessKeyId"))
        identifier = principal_key(identity, account)
        principal = principals.get(identifier, kind) if identifier else None
        if principal is None:
            stats["missing_principal_records"] += 1
        source_ip = string(record.get("sourceIPAddress"))
        if source_ip:
            try:
                source_ip = str(ipaddress.ip_address(source_ip))
            except ValueError:
                stats["non_ip_source_records"] += 1
                source_ip = ""
        ip = ips.get(source_ip, "ip") if source_ip else None
        operation = string(record.get("eventName"))
        service = string(record.get("eventSource"))
        error = string(record.get("errorCode"))
        if principal:
            pairs = operations[principal]
            if operation:
                pairs.add((service, operation))
            if time is not None:
                if operation.startswith(("List", "Describe", "Get")):
                    discovery[principal].append((time, (service, operation)))
                if error in DENIED:
                    denied[principal].append((time, None))
        if operation in SENSITIVE:
            sensitive[operation] += 1
            call_count += bool(key)
        if operation in tampering:
            if error:
                tampering[operation]["errors"][public_name(error)] += 1
            else:
                tampering[operation]["success"] += 1
        if kind == "Root":
            roots[public_name(operation)] += 1
        if key:
            label = keys.get(key, "key")
            data = key_data.setdefault(
                label, {"temporary": key.startswith("ASIA"), "ips": set(), "times": []}
            )
            if ip:
                data["ips"].add(ip)
            if time is not None:
                data["times"].append(time)
        if operation != "ConsoleLogin":
            continue
        extra = mapping(record.get("additionalEventData"))
        user = string(identity.get("userName")) or next(
            (
                string(extra.get(field))
                for field in ("userName", "UserName", "username")
                if string(extra.get(field))
            ),
            "",
        )
        hidden += user == HIDDEN
        unknown_users += not user
        user_label = users.get((account, user), "user") if user and user != HIDDEN else None
        outcome = mapping(record.get("responseElements")).get("ConsoleLogin")
        success = outcome == "Success" and not error
        failure = outcome == "Failure" or bool(error)
        hidden_failures += user == HIDDEN and failure
        if not success and not failure:
            unknown_outcomes += 1
        if time is None:
            untimed_successful_logins += success
            continue
        if success and principal:
            logins[principal].append((time, ip))
        if success or failure:
            category = "successes" if success else "failures"
            if ip:
                by_ip[ip][category].append(time)
            if user_label:
                by_user[user_label][category].append(time)

    travel = []
    for principal, events in logins.items():
        ordered = sorted(events, key=lambda e: e[0])
        pairs = []
        for (first, first_ip), (last, last_ip) in pairwise(ordered):
            gap = (last - first).total_seconds()
            if gap <= 86400:
                pairs.append(
                    {
                        "first": utc(first),
                        "last": utc(last),
                        "gap_seconds": gap,
                        "different_ips": first_ip != last_ip if first_ip and last_ip else None,
                        "first_ip": first_ip,
                        "last_ip": last_ip,
                    }
                )
        travel.append(
            {
                "label": principal,
                "successful_logins": len(events),
                "distinct_ips": len({ip for _, ip in events if ip}),
                "pairs": pairs,
            }
        )
    brute_ip, brute_user = brute_facts(by_ip), brute_facts(by_user)
    discovery_facts = [
        {
            "label": principal,
            "distinct_operations": window_facts(discovery[principal], 600, 30, distinct=True),
            "access_denied": window_facts(denied[principal], 600, 20),
        }
        for principal in operations
    ]
    permanent = any(not data["temporary"] for data in key_data.values())
    time_span = span(all_times)
    unusual = []
    for principal, pairs in operations.items():
        public_pairs = {
            (public_name(service), public_name(operation)) for service, operation in pairs
        }
        unusual.append(
            {
                "label": principal,
                "distinct_operation_count": len(public_pairs),
                # Count original distinct pairs whose service or operation was redacted.
                "redacted_operation_count": sum(
                    public_name(service) == "redacted" or public_name(operation) == "redacted"
                    for service, operation in pairs
                ),
                "operations": [
                    {"service": service, "operation": operation}
                    for service, operation in sorted(public_pairs)
                ],
            }
        )
    return {
        "record_count": record_count,
        **stats,
        "time_span": time_span,
        "rules": {
            "impossible_travel": {
                "geography": "IP-level only; plausible; verify with GeoIP in week 3",
                "principals": travel,
                "untimed_successful_logins": untimed_successful_logins,
                "principals_with_multiple_logins_and_ips": sum(
                    p["successful_logins"] >= 2 and p["distinct_ips"] >= 2 for p in travel
                ),
            },
            "brute_force_burst": {
                "by_ip": brute_ip,
                "by_user": brute_user,
                "hidden_user_login_count": hidden,
                "missing_user_login_count": unknown_users,
                "hidden_user_failure_count": hidden_failures,
                "unknown_outcome_login_count": unknown_outcomes,
                "meets_threshold": any(p["meets_threshold"] for p in brute_ip + brute_user),
            },
            "unusual_api_call": {
                "time_span": time_span,
                "has_30_day_baseline": bool(all_times)
                and max(all_times) - min(all_times) >= timedelta(days=30),
                "sensitive_operations": dict(sorted(sensitive.items())),
                "has_sensitive_operation": bool(sensitive),
                "principals": unusual,
            },
            "logging_tampering": {"operations": tampering},
            "root_account_use": {"count": sum(roots.values()), "by_event_name": roots},
            "discovery_burst": {
                "principals": discovery_facts,
                "meets_threshold": any(
                    p["distinct_operations"]["meets_threshold"]
                    or p["access_denied"]["meets_threshold"]
                    for p in discovery_facts
                ),
            },
            "key_used_from_new_place": {
                "geography": "IP-level only; plausible; verify with GeoIP in week 3",
                "selection": "non_temporary" if permanent else "temporary_fallback",
                "excluded_temporary_keys": sum(d["temporary"] for d in key_data.values())
                if permanent
                else 0,
                "keys": [
                    {
                        "label": label,
                        "temporary": data["temporary"],
                        "distinct_ips": len(data["ips"]),
                        "time_span": span(data["times"]),
                    }
                    for label, data in key_data.items()
                    if not permanent or not data["temporary"]
                ],
            },
            "guardduty_correlation": {
                "has_findings": finding_count > 0,
                "finding_count": finding_count,
                "sensitive_calls_with_access_key": call_count,
            },
        },
    }


def digest(path):
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def manifest_sources(data, manifest):
    """Verify every input before analysing anything. Paths stay inside --data."""
    sources, seen = [], set()
    base = data.resolve()
    for number, line in enumerate(manifest.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        match = re.fullmatch(r"([a-fA-F0-9]{64}) [ *](.+)", line)
        if not match:
            raise InventoryError(f"Invalid manifest entry at line {number}")
        expected, name = match.groups()
        relative = Path(name)
        path = (base / relative).resolve()
        if relative.is_absolute() or ".." in relative.parts or not path.is_relative_to(base):
            raise InventoryError(f"Manifest path escapes data directory at line {number}")
        if PRIVATE.search(name):
            raise InventoryError(f"Manifest path contains private identifiers at line {number}")
        if path in seen:
            raise InventoryError(f"Duplicate manifest path at line {number}")
        seen.add(path)
        content = path.read_bytes()
        actual = hashlib.sha256(content).hexdigest()
        if actual != expected.lower():
            raise InventoryError(f"SHA256 mismatch at manifest line {number}")
        sources.append((relative.as_posix(), content, actual))
    return sorted(sources)


def build_report(data, manifest, commit):
    if not re.fullmatch(r"[a-fA-F0-9]{40}", commit):
        raise InventoryError("Commit must be a full 40-character hexadecimal SHA")
    sources = []
    for name, content, sha in manifest_sources(data, manifest):
        sources.append(
            {
                "path": name,
                "sha256": sha,
                "commit": commit.lower(),
                "source_type": "splunk-attack-data",
                **analyse(content),
            }
        )
    for path in sorted((ROOT / "tests/fixtures/cloudtrail/stratus").glob("*/records.json")):
        name = path.relative_to(ROOT).as_posix()
        if PRIVATE.search(name):
            raise InventoryError("Stratus path contains private identifiers")
        content = path.read_bytes()
        sources.append(
            {
                "path": name,
                "sha256": hashlib.sha256(content).hexdigest(),
                "commit": "repo",
                "source_type": "stratus-capture",
                **analyse(content),
            }
        )
    return {"schema_version": 1, "sources": sources}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    temporary = None
    try:
        report = build_report(args.data, args.manifest, args.commit)
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=args.out.parent, delete=False
        ) as handle:
            temporary = Path(handle.name)
            json.dump(report, handle, indent=2, sort_keys=True, allow_nan=False)
            handle.write("\n")
        os.replace(temporary, args.out)
    except InventoryError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    except (ValueError, OSError):
        # Unexpected exceptions may expose private input values or source paths.
        print(
            "Inventory failed: check manifest paths, SHA256 hashes, commit and output access.",
            file=sys.stderr,
        )
        return 1
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
