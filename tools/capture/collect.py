"""Collect raw CloudTrail records using the host's AWS CLI and inherited AWS_PROFILE.

The UTC event window includes both endpoints. Only us-east-1 date prefixes are
scanned, with listing slack on either side (default 60 minutes). Run after delivery
completes; increase listing slack for later files without widening the event
window. No CloudTrail event-history calls.
"""

import argparse
import gzip
import json
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from statistics import median

REGION = "us-east-1"


def utc_time(value):
    parsed = datetime.fromisoformat(value)
    if "T" not in value or parsed.tzinfo is None or parsed.utcoffset() != timedelta(0):
        raise ValueError("Expected an ISO-8601 UTC timestamp with Z or +00:00")
    return parsed.astimezone(UTC)


def cli(*args, binary=False):
    command = ["aws", "--region", REGION, "--no-cli-pager", *args]
    # No shell or environment override: inherit the host's profile and credentials.
    result = subprocess.run(command, capture_output=True, check=False)  # noqa: S603
    if result.returncode:
        raise RuntimeError(result.stderr.decode(errors="replace").strip() or "AWS CLI failed")
    return result.stdout if binary else json.loads(result.stdout)


def objects(bucket, organization, account, start, end):
    day = start.date()
    while day <= end.date():
        prefix = f"cloudtrail/AWSLogs/{organization}/{account}/CloudTrail/{REGION}/{day:%Y/%m/%d}/"
        token = None
        seen = set()
        while True:
            args = [
                "s3api",
                "list-objects-v2",
                "--bucket",
                bucket,
                "--prefix",
                prefix,
                "--no-paginate",
                "--output",
                "json",
            ]
            if token:
                args += ["--continuation-token", token]
            page = cli(*args)
            for obj in page.get("Contents", []):
                key = obj["Key"]
                if key.startswith(prefix) and key.endswith(".json.gz"):
                    yield obj
            if not page.get("IsTruncated", False):
                break
            token = page.get("NextContinuationToken")
            if not token or token in seen:
                raise ValueError("Truncated S3 listing has no new continuation token")
            seen.add(token)
        day += timedelta(days=1)


def matches(record, account, role, session_prefix):
    identity = record.get("userIdentity") or {}
    arn_prefix = f"arn:aws:sts::{account}:assumed-role/{role}/"
    arn = identity.get("arn", "")
    if (
        identity.get("type") == "AssumedRole"
        and isinstance(arn, str)
        and arn.startswith(arn_prefix)
    ):
        session = arn[len(arn_prefix) :]
        if session and "/" not in session and session.startswith(session_prefix):
            return True
    params = record.get("requestParameters") or {}
    return (
        record.get("eventSource") == "sts.amazonaws.com"
        and record.get("eventName") == "AssumeRole"
        and params.get("roleArn") == f"arn:aws:iam::{account}:role/{role}"
        and isinstance(params.get("roleSessionName"), str)
        and bool(params["roleSessionName"])
        and params["roleSessionName"].startswith(session_prefix)
    )


def collect(args):
    start, end = utc_time(args.start), utc_time(args.end)
    if start > end:
        raise ValueError("--start must not be after --end")
    if args.listing_slack_minutes < 0:
        raise ValueError("--listing-slack-minutes must be nonnegative")
    slack = timedelta(minutes=args.listing_slack_minutes)
    pairs = []
    for obj in objects(
        args.bucket, args.organization_id, args.account_id, start - slack, end + slack
    ):
        payload = cli("s3", "cp", f"s3://{args.bucket}/{obj['Key']}", "-", binary=True)
        records = json.loads(gzip.decompress(payload))["Records"]
        for record in records:
            event_time = utc_time(record["eventTime"])
            if not start <= event_time <= end or not matches(
                record, args.account_id, args.role_name, args.session_prefix
            ):
                continue
            delivery = {
                "eventID": record["eventID"],
                "eventName": record["eventName"],
                "eventTime": record["eventTime"],
                "objectKey": obj["Key"],
                "LastModified": obj["LastModified"],
                "delaySeconds": (utc_time(obj["LastModified"]) - event_time).total_seconds(),
            }
            pairs.append((record, delivery))
    if not pairs:
        raise ValueError("No matching CloudTrail records; check the window and wait for delivery")
    pairs.sort(key=lambda pair: (utc_time(pair[0]["eventTime"]), pair[0]["eventID"]))
    delays = [delivery["delaySeconds"] for _, delivery in pairs]
    report = {
        "records": [delivery for _, delivery in pairs],
        "delaySeconds": {"min": min(delays), "median": median(delays), "max": max(delays)},
    }
    args.out.mkdir(parents=True, exist_ok=True)
    for name, data in (("records", [record for record, _ in pairs]), ("delivery", report)):
        (args.out / f"{name}.json").write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return len(pairs)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("bucket", "organization-id", "account-id", "start", "end"):
        parser.add_argument(f"--{name}", required=True)
    parser.add_argument("--role-name", default="sec-stratus-runner")
    parser.add_argument("--session-prefix", default="stratus-")
    parser.add_argument(
        "--listing-slack-minutes",
        type=int,
        default=60,
        help="Extend listed UTC date prefixes on both sides, not event filtering (default: 60)",
    )
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        count = collect(args)
    except (OSError, ValueError, KeyError, TypeError, EOFError, RuntimeError) as exc:
        print(f"Collection failed: {exc}", file=sys.stderr)
        return 1
    print(f"Collected {count} records; wrote records.json and delivery.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
