"""Cross-account daily IAM inventory snapshot Lambda (#26, docs/plan.md 6.1/6.5)."""

from __future__ import annotations

import gzip
import json
import logging
import os
import re
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

LOG = logging.getLogger(__name__)
LOG.setLevel(logging.INFO)

VALID_ORIGINS = frozenset({"live", "capture", "synthetic", "import"})
ACCOUNT_ID_RE = re.compile(r"^[0-9]{12}$")
ROLE_ARN_RE = re.compile(r"^arn:aws[a-z-]*:iam::([0-9]{12}):role/[A-Za-z0-9_+=,.@/-]+$")
RUN_ID_INVALID_RE = re.compile(r"[^A-Za-z0-9_-]")
DEFAULT_CONFIG = Config(
    retries={"max_attempts": 3, "mode": "adaptive"},
    connect_timeout=5,
    read_timeout=30,
)
SCHEMA = json.loads((Path(__file__).resolve().with_name("schema.json")).read_text())
SCHEMA_COLUMNS = tuple(col["name"] for col in SCHEMA)


def _format_timestamp(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sanitize_run_id(raw_run_id: Any) -> str:
    if raw_run_id is not None:
        cleaned = RUN_ID_INVALID_RE.sub("-", str(raw_run_id)).strip("-")[:64]
        if cleaned:
            return cleaned
    return uuid.uuid4().hex


def parse_target_accounts(raw_json: str) -> list[dict[str, str | None]]:
    """Validate and normalize TARGET_ACCOUNTS_JSON, sorted by account_id."""
    if not raw_json:
        raise ValueError("TARGET_ACCOUNTS_JSON is required")
    parsed = json.loads(raw_json)
    if not isinstance(parsed, list) or not parsed:
        raise ValueError("TARGET_ACCOUNTS_JSON must be a non-empty JSON list")

    seen_accounts: set[str] = set()
    targets: list[dict[str, str | None]] = []
    for entry in parsed:
        if not isinstance(entry, dict):
            raise ValueError("Each target account entry must be an object")
        account_id = entry.get("account_id")
        role_arn = entry.get("role_arn")
        if not isinstance(account_id, str) or not ACCOUNT_ID_RE.match(account_id):
            raise ValueError("Each target account_id must be a 12-digit string")
        if account_id in seen_accounts:
            raise ValueError(f"Duplicate target account_id: {account_id}")
        seen_accounts.add(account_id)
        if role_arn is not None:
            if not isinstance(role_arn, str):
                raise ValueError("role_arn must be a string or null")
            match = ROLE_ARN_RE.match(role_arn)
            if not match or match.group(1) != account_id:
                raise ValueError("role_arn must be an IAM role ARN in the target account")
        targets.append({"account_id": account_id, "role_arn": role_arn})

    targets.sort(key=lambda item: str(item["account_id"]))
    return targets


def _base_record(
    *,
    record_type: str,
    snapshot_at: str,
    snapshot_run_id: str,
    account_id: str,
    data_origin: str,
    principal_count: int | None = None,
    **fields: Any,
) -> dict[str, Any]:
    record: dict[str, Any] = dict.fromkeys(SCHEMA_COLUMNS, None)
    record.update(
        record_type=record_type,
        snapshot_at=snapshot_at,
        snapshot_run_id=snapshot_run_id,
        account_id=account_id,
        data_origin=data_origin,
        principal_count=principal_count,
    )
    record.update(fields)
    return record


def _collect_group_policies(group: dict[str, Any]) -> list[str]:
    group_name = group["GroupName"]
    policies: list[str] = [
        f"group:{group_name}:{policy['PolicyArn']}"
        for policy in group.get("AttachedManagedPolicies", [])
    ]
    policies.extend(
        f"group:{group_name}:inline:{policy['PolicyName']}"
        for policy in group.get("GroupPolicyList", [])
    )
    return policies


def _has_login_profile(iam_client: Any, user_name: str) -> bool:
    try:
        iam_client.get_login_profile(UserName=user_name)
        return True
    except iam_client.exceptions.NoSuchEntityException:
        return False


def _user_mfa_and_keys(
    iam_client: Any,
    user_name: str,
) -> tuple[bool, list[str], int] | None:
    """Return (mfa_enabled, sorted_key_ids, active_key_count), or None if user vanished."""
    try:
        mfa_paginator = iam_client.get_paginator("list_mfa_devices")
        mfa_enabled = False
        for page in mfa_paginator.paginate(UserName=user_name):
            if page.get("MFADevices"):
                mfa_enabled = True
                break

        keys_paginator = iam_client.get_paginator("list_access_keys")
        key_ids: list[str] = []
        active_count = 0
        for page in keys_paginator.paginate(UserName=user_name):
            for meta in page.get("AccessKeyMetadata", []):
                key_ids.append(meta["AccessKeyId"])
                if meta.get("Status") == "Active":
                    active_count += 1
        key_ids.sort()
        return mfa_enabled, key_ids, active_count
    except iam_client.exceptions.NoSuchEntityException:
        return None


def _collect_account_records(
    iam_client: Any,
    *,
    account_id: str,
    snapshot_at: str,
    snapshot_run_id: str,
    data_origin: str,
) -> list[dict[str, Any]]:
    summary = iam_client.get_account_summary().get("SummaryMap", {})
    root_record = _base_record(
        record_type="principal",
        snapshot_at=snapshot_at,
        snapshot_run_id=snapshot_run_id,
        account_id=account_id,
        data_origin=data_origin,
        principal_key=f"root:{account_id}",
        principal_arn=f"arn:aws:iam::{account_id}:root",
        principal_id=account_id,
        principal_type="Root",
        principal_name="root",
        path=None,
        created_at=None,
        has_console=None,
        mfa_enabled=bool(summary.get("AccountMFAEnabled", 0)),
        access_key_ids=[],
        active_access_key_count=int(summary.get("AccountAccessKeysPresent", 0)),
        policies=[],
        permissions_boundary_arn=None,
        groups=[],
    )

    users: list[dict[str, Any]] = []
    roles: list[dict[str, Any]] = []
    group_policies: dict[str, list[str]] = {}
    auth_paginator = iam_client.get_paginator("get_account_authorization_details")
    for page in auth_paginator.paginate(Filter=["User", "Role", "Group"]):
        users.extend(page.get("UserDetailList", []))
        roles.extend(page.get("RoleDetailList", []))
        for group in page.get("GroupDetailList", []):
            group_policies[group["GroupName"]] = _collect_group_policies(group)

    principal_records: list[dict[str, Any]] = [root_record]

    for user in sorted(users, key=lambda item: item["Arn"]):
        user_name = user["UserName"]
        has_console = _has_login_profile(iam_client, user_name)
        mfa_and_keys = _user_mfa_and_keys(iam_client, user_name)
        if mfa_and_keys is None:
            LOG.info(
                "iam_snapshot user vanished mid-run account_id=%s run_id=%s",
                account_id,
                snapshot_run_id,
            )
            continue
        mfa_enabled, access_key_ids, active_key_count = mfa_and_keys
        groups = sorted(set(user.get("GroupList", [])))
        policies_set: set[str] = {
            policy["PolicyArn"] for policy in user.get("AttachedManagedPolicies", [])
        }
        policies_set.update(
            f"inline:{policy['PolicyName']}" for policy in user.get("UserPolicyList", [])
        )
        for group_name in groups:
            policies_set.update(group_policies.get(group_name, []))
        boundary = (user.get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn")
        principal_records.append(
            _base_record(
                record_type="principal",
                snapshot_at=snapshot_at,
                snapshot_run_id=snapshot_run_id,
                account_id=account_id,
                data_origin=data_origin,
                principal_key=user["Arn"],
                principal_arn=user["Arn"],
                principal_id=user["UserId"],
                principal_type="IAMUser",
                principal_name=user_name,
                path=user.get("Path"),
                created_at=_format_timestamp(user.get("CreateDate")),
                has_console=has_console,
                mfa_enabled=mfa_enabled,
                access_key_ids=access_key_ids,
                active_access_key_count=active_key_count,
                policies=sorted(policies_set),
                permissions_boundary_arn=boundary,
                groups=groups,
            )
        )

    for role in sorted(roles, key=lambda item: item["Arn"]):
        policies_set = {policy["PolicyArn"] for policy in role.get("AttachedManagedPolicies", [])}
        policies_set.update(
            f"inline:{policy['PolicyName']}" for policy in role.get("RolePolicyList", [])
        )
        boundary = (role.get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn")
        principal_records.append(
            _base_record(
                record_type="principal",
                snapshot_at=snapshot_at,
                snapshot_run_id=snapshot_run_id,
                account_id=account_id,
                data_origin=data_origin,
                principal_key=role["Arn"],
                principal_arn=role["Arn"],
                principal_id=role["RoleId"],
                principal_type="IAMRole",
                principal_name=role["RoleName"],
                path=role.get("Path"),
                created_at=_format_timestamp(role.get("CreateDate")),
                has_console=False,
                mfa_enabled=None,
                access_key_ids=[],
                active_access_key_count=0,
                policies=sorted(policies_set),
                permissions_boundary_arn=boundary,
                groups=[],
            )
        )

    sentinel = _base_record(
        record_type="account_snapshot",
        snapshot_at=snapshot_at,
        snapshot_run_id=snapshot_run_id,
        account_id=account_id,
        data_origin=data_origin,
        principal_count=len(principal_records),
    )
    return [sentinel, *principal_records]


def encode_ndjson_gzip(records: list[dict[str, Any]]) -> bytes:
    """Serialize snapshot records to deterministic UTF-8 compact NDJSON and gzip."""
    lines = [
        json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        for record in records
    ]
    payload = ("\n".join(lines) + "\n").encode("utf-8")
    return gzip.compress(payload, mtime=0)


def _iam_client_for_account(
    *,
    account_id: str,
    role_arn: str | None,
    run_id: str,
    sts_client: Any,
    iam_factory: Any,
    local_iam_client: Any,
) -> Any:
    if role_arn is None:
        caller_account = sts_client.get_caller_identity()["Account"]
        if caller_account != account_id:
            raise ValueError(
                f"Local caller account {caller_account} does not match target {account_id}"
            )
        return local_iam_client

    assumed = sts_client.assume_role(
        RoleArn=role_arn,
        RoleSessionName=f"iam-snapshot-{run_id}"[:64],
    )["Credentials"]
    return iam_factory(
        aws_access_key_id=assumed["AccessKeyId"],
        aws_secret_access_key=assumed["SecretAccessKey"],
        aws_session_token=assumed["SessionToken"],
    )


def _publish_ops_alert(
    sns_client: Any,
    topic_arn: str,
    *,
    stage: str,
    account_id: str | None,
    run_id: str,
    error_code: str,
) -> None:
    if not topic_arn:
        return
    try:
        if sns_client is None:
            arn_parts = topic_arn.split(":")
            sns_region = arn_parts[3] if len(arn_parts) >= 4 and arn_parts[3] else None
            sns_client = boto3.client("sns", region_name=sns_region, config=DEFAULT_CONFIG)
        sns_client.publish(
            TopicArn=topic_arn,
            Subject="IAM snapshot failed",
            Message=json.dumps(
                {
                    "job": "iam_snapshot",
                    "run_id": run_id,
                    "stage": stage,
                    "account_id": account_id,
                    "error": error_code,
                },
                sort_keys=True,
            ),
        )
    except (ClientError, BotoCoreError):
        LOG.warning("iam_snapshot ops alert publish failed run_id=%s", run_id)


def lambda_handler(
    event: dict[str, Any] | None = None,
    context: Any = None,
    *,
    now_fn: Any = None,
    clients: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Collect IAM inventory across configured accounts and upload gzipped NDJSON."""
    raw_bucket = os.environ.get("RAW_BUCKET", "").strip()
    kms_key_arn = os.environ.get("KMS_KEY_ARN", "").strip()
    data_origin = os.environ.get("DATA_ORIGIN", "live").strip()
    ops_topic_arn = os.environ.get("OPS_TOPIC_ARN", "").strip()
    targets_raw = os.environ.get("TARGET_ACCOUNTS_JSON", "").strip()

    if not raw_bucket:
        raise ValueError("RAW_BUCKET is required")
    if not kms_key_arn:
        raise ValueError("KMS_KEY_ARN is required")
    if data_origin not in VALID_ORIGINS:
        raise ValueError(f"Unsupported DATA_ORIGIN: {data_origin}")

    now = (
        (now_fn() if now_fn is not None else datetime.now(UTC))
        .astimezone(UTC)
        .replace(microsecond=0)
    )
    snapshot_at = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    ingest_date = now.strftime("%Y-%m-%d")
    raw_run_id = getattr(context, "aws_request_id", None) or (
        event.get("run_id") if isinstance(event, dict) else None
    )
    run_id = _sanitize_run_id(raw_run_id)

    client_map = clients or {}
    s3_client = client_map.get("s3") or boto3.client("s3", config=DEFAULT_CONFIG)
    sts_client = client_map.get("sts") or boto3.client("sts", config=DEFAULT_CONFIG)
    local_iam_client = client_map.get("iam") or boto3.client("iam", config=DEFAULT_CONFIG)
    sns_client = client_map.get("sns")

    def default_iam_factory(**creds: str) -> Any:
        return boto3.client("iam", config=DEFAULT_CONFIG, **creds)

    iam_factory = client_map.get("iam_factory") or default_iam_factory

    stage = "parse_targets"
    current_account_id: str | None = None
    try:
        targets = parse_target_accounts(targets_raw)
        all_records: list[dict[str, Any]] = []
        account_counts: dict[str, int] = {}

        for target in targets:
            current_account_id = str(target["account_id"])
            stage = "assume_or_verify_account"
            account_iam = _iam_client_for_account(
                account_id=current_account_id,
                role_arn=target["role_arn"],
                run_id=run_id,
                sts_client=sts_client,
                iam_factory=iam_factory,
                local_iam_client=local_iam_client,
            )
            stage = "collect_account"
            account_records = _collect_account_records(
                account_iam,
                account_id=current_account_id,
                snapshot_at=snapshot_at,
                snapshot_run_id=run_id,
                data_origin=data_origin,
            )
            account_counts[current_account_id] = int(account_records[0]["principal_count"])
            all_records.extend(account_records)

        current_account_id = None
        stage = "write_s3"
        key = f"iam/inventory/ingest_date={ingest_date}/{run_id}.json.gz"
        body = encode_ndjson_gzip(all_records)
        s3_client.put_object(
            Bucket=raw_bucket,
            Key=key,
            Body=body,
            ContentType="application/x-ndjson",
            ContentEncoding="gzip",
            ServerSideEncryption="aws:kms",
            SSEKMSKeyId=kms_key_arn,
        )
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "ClientError")
        LOG.error(
            "iam_snapshot failed stage=%s account_id=%s run_id=%s code=%s",
            stage,
            current_account_id,
            run_id,
            code,
        )
        _publish_ops_alert(
            sns_client,
            ops_topic_arn,
            stage=stage,
            account_id=current_account_id,
            run_id=run_id,
            error_code=code,
        )
        raise
    except Exception as exc:
        code = type(exc).__name__
        LOG.error(
            "iam_snapshot failed stage=%s account_id=%s run_id=%s error=%s",
            stage,
            current_account_id,
            run_id,
            code,
        )
        _publish_ops_alert(
            sns_client,
            ops_topic_arn,
            stage=stage,
            account_id=current_account_id,
            run_id=run_id,
            error_code=code,
        )
        raise

    total_principals = sum(account_counts.values())
    LOG.info(
        "iam_snapshot succeeded run_id=%s bucket=%s key=%s accounts=%s total_principals=%s",
        run_id,
        raw_bucket,
        key,
        len(account_counts),
        total_principals,
    )
    return {
        "run_id": run_id,
        "snapshot_at": snapshot_at,
        "ingest_date": ingest_date,
        "bucket": raw_bucket,
        "key": key,
        "accounts": account_counts,
        "total_principals": total_principals,
    }
