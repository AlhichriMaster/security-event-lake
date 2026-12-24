"""Generate routine read-only CloudTrail activity for sandbox measurements (#41)."""

from __future__ import annotations

import json
import logging
import os
import time
from collections.abc import Callable
from functools import cache, partial
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

LOG = logging.getLogger(__name__)
LOG.setLevel(logging.INFO)

OPERATIONS = (
    ("sts", "get_caller_identity", {}, "sts:GetCallerIdentity"),
    ("iam", "get_account_summary", {}, "iam:GetAccountSummary"),
    ("iam", "list_roles", {"MaxItems": 10}, "iam:ListRoles"),
    ("s3", "list_buckets", {}, "s3:ListAllMyBuckets"),
    ("ec2", "describe_regions", {}, "ec2:DescribeRegions"),
    ("ec2", "describe_vpcs", {"MaxResults": 10}, "ec2:DescribeVpcs"),
    ("events", "list_rules", {"Limit": 10}, "events:ListRules"),
    ("lambda", "list_functions", {"MaxItems": 10}, "lambda:ListFunctions"),
)

DEFAULT_CONFIG = Config(
    connect_timeout=2,
    read_timeout=3,
    retries={"max_attempts": 2, "mode": "standard"},
)


def _error_code(exc: Exception) -> str:
    # Only emit known service codes. Even an unexpected Code field can contain payloads.
    if isinstance(exc, ClientError):
        code = exc.response.get("Error", {}).get("Code")
        if code in (
            "AccessDenied",
            "AccessDeniedException",
            "UnauthorizedOperation",
            "Client.UnauthorizedOperation",
            "Throttling",
            "ThrottlingException",
            "TooManyRequestsException",
            "RequestLimitExceeded",
            "ExpiredToken",
            "InvalidClientTokenId",
            "ServiceUnavailable",
            "InternalError",
        ):
            return code
        return "ClientError"
    return type(exc).__name__


def run_activity(
    *,
    region: str = "us-east-1",
    client_factory: Callable[[str], Any] | None = None,
    remaining_ms: Callable[[], int] | None = None,
    monotonic: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Account for every operation and report failures only after emitting the summary."""
    started = monotonic()
    if client_factory is None:
        client_factory = partial(boto3.client, region_name=region, config=DEFAULT_CONFIG)
    client = cache(client_factory)
    results = []
    for service, operation, kwargs, _ in OPERATIONS:
        result = {"service": service, "operation": operation, "ok": True}
        if remaining_ms is not None and remaining_ms() <= 12_000:
            result.update(ok=False, error_code="DeadlineExceeded", duration_ms=0)
            results.append(result)
            continue

        before = monotonic()
        try:
            getattr(client(service), operation)(**kwargs)
        except Exception as exc:
            result.update(ok=False, error_code=_error_code(exc))
        result["duration_ms"] = round((monotonic() - before) * 1000)
        results.append(result)

    succeeded = sum(result["ok"] for result in results)
    failed = len(results) - succeeded
    summary = {
        "status": "failed" if failed else "succeeded",
        "region": region,
        "executed": len(results),
        "succeeded": succeeded,
        "duration_ms": round((monotonic() - started) * 1000),
        "operations": results,
    }
    LOG.info(json.dumps(summary, separators=(",", ":")))
    if failed:
        raise RuntimeError(f"{failed} sandbox activity operations failed")
    return summary


def lambda_handler(event: dict[str, Any] | None, context: Any) -> dict[str, Any]:
    return run_activity(
        region=os.environ.get("AWS_REGION", "us-east-1"),
        remaining_ms=getattr(context, "get_remaining_time_in_millis", None),
    )
