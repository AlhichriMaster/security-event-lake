"""Normalise CloudTrail and GuardDuty objects into flat, reconciled landing rows."""

import gzip
import hashlib
import io
import ipaddress
import json
import math
import os
from collections import Counter
from datetime import UTC, datetime
from fnmatch import fnmatchcase

import pyarrow as pa
import pyarrow.parquet as pq

PARQUET_COMPRESSION = "snappy"
TIMESTAMP = pa.timestamp("us", tz="UTC")
PROVENANCE = [
    ("_source_file", pa.string()),
    ("_record_hash", pa.string()),
    ("_run_id", pa.string()),
    ("_ingested_at", TIMESTAMP),
    ("data_origin", pa.string()),
]
CLASSIFICATION = [
    (name, pa.int32())
    for name in ("class_uid", "category_uid", "activity_id", "type_uid", "status_id")
]
CLOUDTRAIL = [
    ("event_uid", pa.string()),
    ("event_time", TIMESTAMP),
    *[
        (name, pa.string())
        for name in (
            "account_id",
            "principal_account_id",
            "region",
            "event_source",
            "event_name",
            "event_type",
            "principal_type",
            "principal_key",
            "principal_arn",
            "user_name",
        )
    ],
    ("user_known", pa.bool_()),
    *[
        (name, pa.string())
        for name in (
            "access_key_id",
            "src_ip",
            "src_endpoint_name",
            "user_agent",
            "error_code",
            "error_message",
            "request_parameters",
            "response_elements",
            "additional_event_data",
        )
    ],
    ("read_only", pa.bool_()),
]
SCHEMAS = {
    "api_activity": pa.schema(CLOUDTRAIL + CLASSIFICATION + PROVENANCE),
    "authentication": pa.schema(
        CLOUDTRAIL
        + [
            ("outcome", pa.string()),
            ("mfa_used", pa.bool_()),
            ("login_to", pa.string()),
        ]
        + CLASSIFICATION
        + PROVENANCE
    ),
    "detection_finding": pa.schema(
        [
            ("finding_id", pa.string()),
            ("updated_at", TIMESTAMP),
            ("created_at", TIMESTAMP),
            ("account_id", pa.string()),
            ("region", pa.string()),
            ("type", pa.string()),
            ("severity", pa.float64()),
            ("title", pa.string()),
            *[
                (name, pa.string())
                for name in (
                    "resource_type",
                    "access_key_id",
                    "principal_id",
                    "user_name",
                )
            ],
            ("activity_first_seen", TIMESTAMP),
            ("activity_last_seen", TIMESTAMP),
            ("count", pa.int64()),
            ("archived", pa.bool_()),
            ("event_uid", pa.string()),
            ("event_time", TIMESTAMP),
        ]
        + CLASSIFICATION
        + PROVENANCE
    ),
}
ACTIVITY_PREFIXES = {
    1: ("Create", "Run", "Start"),
    2: ("Get", "List", "Describe", "Head", "Lookup"),
    3: ("Update", "Put", "Modify", "Attach", "Set", "Enable", "Stop"),
    4: ("Delete", "Detach", "Remove", "Disable"),
}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def reject_json(reject):
    """Preserve deep raw JSON in rejects without using the Python call stack."""
    parts = []
    pending = [(reject, False)]
    while pending:
        value, literal = pending.pop()
        if literal:
            parts.append(value)
        elif isinstance(value, (dict, list)):
            is_object = isinstance(value, dict)
            parts.append("{" if is_object else "[")
            pending.append(("}" if is_object else "]", True))
            entries = sorted(value.items()) if is_object else list(enumerate(value))
            for index in range(len(entries) - 1, -1, -1):
                key, item = entries[index]
                pending.append((item, False))
                if is_object:
                    pending.append((canonical(key) + ":", True))
                if index:
                    pending.append((",", True))
        else:
            parts.append(canonical(value))
    return "".join(parts)


def text(value):
    return value if isinstance(value, str) and value else None


def mapping(value):
    return value if isinstance(value, dict) else {}


def timestamp(value):
    """Require an explicit zone; never interpret source times in the host's zone."""
    try:
        parsed = datetime.fromisoformat(value)
        return parsed.astimezone(UTC) if parsed.tzinfo is not None else None
    except (TypeError, ValueError, OverflowError):
        return None


def boolean(value):
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.lower() in {"true", "false"}:
        return value.lower() == "true"
    return None


def classification(class_uid, category_uid, activity_id, status_id):
    return dict(
        class_uid=class_uid,
        category_uid=category_uid,
        activity_id=activity_id,
        type_uid=class_uid * 100 + activity_id,
        status_id=status_id,
    )


def principal_key(identity, issuer):
    kind = text(identity.get("type"))
    arn = text(identity.get("arn"))
    fallback = arn or text(identity.get("principalId")) or f"unknown:{kind or 'none'}"
    if kind == "AssumedRole":
        if text(issuer.get("arn")):
            return issuer["arn"]
        if arn:
            parts = arn.split(":", 5)
            if len(parts) == 6 and parts[2] == "sts" and parts[5].startswith("assumed-role/"):
                role, separator, session = parts[5][len("assumed-role/") :].rpartition("/")
                if role and separator and session:
                    return f"arn:{parts[1]}:iam::{parts[4]}:role/{role}"
    elif kind == "Root":
        return f"root:{text(identity.get('accountId')) or 'unknown'}"
    elif kind == "FederatedUser":
        return text(issuer.get("arn")) or fallback
    elif kind == "AWSService":
        return f"service:{text(identity.get('invokedBy')) or 'unknown'}"
    elif kind == "AWSAccount":
        return (
            f"account:{text(identity.get('accountId')) or 'unknown'}:"
            f"{text(identity.get('principalId')) or 'unknown'}"
        )
    return fallback


def cloudtrail_row(record):
    if not record.get("eventTime"):
        return None, "missing_event_time"
    event_time = timestamp(record["eventTime"])
    if event_time is None:
        return None, "unparseable_event_time"
    if not text(record.get("eventName")):
        return None, "missing_event_name"
    if not text(record.get("eventSource")):
        return None, "missing_event_source"
    identity = mapping(record.get("userIdentity"))
    issuer = mapping(mapping(identity.get("sessionContext")).get("sessionIssuer"))
    kind = text(identity.get("type"))
    user_name = text(identity.get("userName"))
    if kind == "Root":
        user_name = "root"
    elif kind == "AssumedRole":
        user_name = text(issuer.get("userName"))
    address = text(record.get("sourceIPAddress"))
    try:
        ipaddress.ip_address(address)
        src_ip, endpoint = address, None
    except ValueError:
        src_ip, endpoint = None, address
    row = {
        "event_time": event_time,
        "event_uid": text(record.get("eventID")),
        "account_id": text(record.get("recipientAccountId")) or text(identity.get("accountId")),
        "principal_account_id": text(identity.get("accountId")),
        "principal_type": kind,
        "principal_key": principal_key(identity, issuer),
        "principal_arn": text(identity.get("arn")),
        "user_name": user_name,
        "user_known": user_name not in {None, "HIDDEN_DUE_TO_SECURITY_REASONS"},
        "access_key_id": text(identity.get("accessKeyId")),
        "src_ip": src_ip,
        "src_endpoint_name": endpoint,
        "read_only": boolean(record.get("readOnly")),
    }
    for column, source in {
        "region": "awsRegion",
        "event_source": "eventSource",
        "event_name": "eventName",
        "event_type": "eventType",
        "user_agent": "userAgent",
        "error_code": "errorCode",
        "error_message": "errorMessage",
    }.items():
        row[column] = text(record.get(source))
    for column, source in {
        "request_parameters": "requestParameters",
        "response_elements": "responseElements",
        "additional_event_data": "additionalEventData",
    }.items():
        row[column] = canonical(record[source]) if record.get(source) is not None else None
    if record["eventName"] == "ConsoleLogin":
        outcome = mapping(record.get("responseElements")).get("ConsoleLogin")
        outcome = outcome if outcome in ("Success", "Failure") else None
        additional = mapping(record.get("additionalEventData"))
        mfa = additional.get("MFAUsed")
        row.update(
            outcome=outcome,
            mfa_used=True if mfa == "Yes" else False if mfa == "No" else None,
            login_to=text(additional.get("LoginTo")),
        )
        status = (
            2 if row["error_code"] or outcome == "Failure" else 1 if outcome == "Success" else 0
        )
        return ("authentication", row | classification(3002, 3, 1, status)), None
    activity = next(
        (
            aid
            for aid, prefixes in ACTIVITY_PREFIXES.items()
            if record["eventName"].startswith(prefixes)
        ),
        99,
    )
    return (
        "api_activity",
        row | classification(6003, 6, activity, 2 if row["error_code"] else 1),
    ), None


def guardduty_row(record):
    if not text(record.get("id")):
        return None, "missing_finding_id"
    if not record.get("updatedAt"):
        return None, "missing_updated_at"
    updated = timestamp(record["updatedAt"])
    if updated is None:
        return None, "unparseable_updated_at"
    created = timestamp(record.get("createdAt"))
    resource = mapping(record.get("resource"))
    access_key = mapping(resource.get("accessKeyDetails"))
    service = mapping(record.get("service"))
    severity = record.get("severity")
    severity = (
        float(severity) if type(severity) in (float, int) and math.isfinite(severity) else None
    )
    count = service.get("count")
    count = count if type(count) is int and -(2**63) <= count < 2**63 else None
    row = {
        "finding_id": record["id"],
        "updated_at": updated,
        "created_at": created,
        "event_uid": record["id"],
        "event_time": updated,
        "account_id": text(record.get("accountId")),
        "region": text(record.get("region")),
        "type": text(record.get("type")),
        "severity": severity,
        "title": text(record.get("title")),
        "resource_type": text(resource.get("resourceType")),
        "access_key_id": text(access_key.get("accessKeyId")),
        "principal_id": text(access_key.get("principalId")),
        "user_name": text(access_key.get("userName")),
        "activity_first_seen": timestamp(service.get("eventFirstSeen")),
        "activity_last_seen": timestamp(service.get("eventLastSeen")),
        "count": count,
        "archived": boolean(service.get("archived")),
    }
    return (
        "detection_finding",
        row | classification(2004, 2, 1 if created == updated else 2, None),
    ), None


def invalid_json_constant(_value):
    """Python accepts NaN/Infinity by default, but neither is valid source JSON."""
    raise ValueError("invalid_json_constant")


def parse_records(payload, source_kind):
    """Validate the whole envelope before any output; retain JSONL physical indexes."""
    if source_kind == "cloudtrail":
        document = json.loads(payload, parse_constant=invalid_json_constant)
        if not isinstance(document, dict) or not isinstance(document.get("Records"), list):
            raise ValueError("invalid_cloudtrail_envelope")
        return [(record, None) for record in document["Records"]]
    records = []
    parseable = False
    lines = payload.decode("utf-8").split("\n")
    if lines[-1] == "":
        lines.pop()
    for line in lines:
        line = line.removesuffix("\r")
        try:
            records.append((json.loads(line, parse_constant=invalid_json_constant), None))
            parseable = True
        except (ValueError, RecursionError):
            records.append((line, "unparseable_line"))
    if not parseable:
        raise ValueError("no_parseable_guardduty_line")
    return records


def process_batch(event, *, s3, landing_bucket, now, run_id):
    """Process SQS messages independently with injected S3 and an arrival clock."""
    failures = []
    for message in event["Records"]:
        key = None
        message_id = message["messageId"]
        try:
            data_origin = os.environ["DATA_ORIGIN"]
            normaliser_version = os.environ["NORMALISER_VERSION"]
            detail = json.loads(message["body"])["detail"]
            obj = detail["object"]
            key = obj["key"]
            if "/CloudTrail-Digest/" in key:
                source_kind, reason = None, "cloudtrail_digest"
            elif fnmatchcase(key, "cloudtrail/AWSLogs/*/CloudTrail/*.json.gz"):
                source_kind = "cloudtrail"
            elif fnmatchcase(key, "guardduty/AWSLogs/*/GuardDuty/*.jsonl.gz"):
                source_kind = "guardduty"
            else:
                source_kind, reason = None, "non_matching_key"
            if source_kind is None:
                print(json.dumps({"action": "skipped", "reason": reason, "key": key}))
                continue
            bucket, etag = detail["bucket"]["name"], obj["etag"]
            version_id = obj.get("version-id")
            request = {"Bucket": bucket, "Key": key}
            if version_id is not None:
                request["VersionId"] = version_id
            with s3.get_object(**request)["Body"] as body:
                records = parse_records(gzip.decompress(body.read()), source_kind)
            object_hash = hashlib.sha256((key + etag).encode()).hexdigest()
            source_file = f"s3://{bucket}/{key}"
            if version_id is not None:
                source_file += f"?versionId={version_id}"
            rows = {table: [] for table in SCHEMAS}
            rejects = []
            mapper = cloudtrail_row if source_kind == "cloudtrail" else guardduty_row
            for index, (record, reason) in enumerate(records):
                if reason is None:
                    if not isinstance(record, dict):
                        reason = "not_an_object"
                    else:
                        try:
                            result, reason = mapper(record)
                            if reason is None:
                                record_hash = hashlib.sha256(
                                    canonical(record).encode("utf-8")
                                ).hexdigest()
                        except RecursionError:
                            reason = (
                                "record_too_deep"
                                if source_kind == "cloudtrail"
                                else "unparseable_line"
                            )
                if reason:
                    rejects.append({"reason": reason, "index": index, "record": record})
                    continue
                table_name, row = result
                row["_record_hash"] = record_hash
                row["event_uid"] = row["event_uid"] or record_hash
                rows[table_name].append(row)
            # One landing-time reading per object, also used for arrival partitions.
            t = now().astimezone(UTC)
            partition = f"arrival_date={t:%Y-%m-%d}/arrival_hour={t:%H}"
            provenance = {
                "_source_file": source_file,
                "_run_id": run_id,
                "_ingested_at": t,
                "data_origin": data_origin,
            }
            for table_name, table_rows in rows.items():
                if not table_rows:
                    continue
                table = pa.Table.from_pylist(
                    [row | provenance for row in table_rows], schema=SCHEMAS[table_name]
                )
                output = io.BytesIO()
                pq.write_table(table, output, compression=PARQUET_COMPRESSION)
                s3.put_object(
                    Bucket=landing_bucket,
                    Key=f"landing/{table_name}/{partition}/{object_hash}.parquet",
                    Body=output.getvalue(),
                )
            if rejects:
                data = "".join(reject_json(reject) + "\n" for reject in rejects).encode("utf-8")
                s3.put_object(
                    Bucket=landing_bucket,
                    Key=f"landing/_rejects/{partition}/{object_hash}.jsonl.gz",
                    Body=gzip.compress(data, mtime=0),
                    ContentType="application/gzip",
                )
            receipt = {
                "object_hash": object_hash,
                "source_file": source_file,
                "source_bucket": bucket,
                "source_key": key,
                "source_version_id": version_id,
                "etag": etag,
                "source_kind": source_kind,
                "source_record_count": len(records),
                "rows_per_table": {table: len(values) for table, values in rows.items()},
                "rejected_count": len(rejects),
                "rejects_by_reason": dict(Counter(reject["reason"] for reject in rejects)),
                "_ingested_at": t.isoformat().replace("+00:00", "Z"),
                "_run_id": run_id,
                "data_origin": provenance["data_origin"],
                "normaliser_version": normaliser_version,
            }
            # The receipt is the completion marker and must always be written last.
            s3.put_object(
                Bucket=landing_bucket,
                Key=f"landing/_receipts/{partition}/{object_hash}.json",
                Body=canonical(receipt).encode("utf-8"),
                ContentType="application/json",
            )
        except Exception as exc:
            # Exception messages may contain raw input (gzip/JSON/Arrow); omit them.
            print(
                json.dumps(
                    {
                        "action": "failed",
                        "messageId": message_id,
                        "key": key,
                        "reason": type(exc).__name__,
                    }
                )
            )
            failures.append({"itemIdentifier": message_id})
    return {"batchItemFailures": failures}


def lambda_handler(event, context):
    import boto3

    return process_batch(
        event,
        s3=boto3.client("s3"),
        landing_bucket=os.environ["LANDING_BUCKET"],
        now=lambda: datetime.now(UTC),
        run_id=context.aws_request_id,
    )
