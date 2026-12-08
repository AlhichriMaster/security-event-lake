"""CloudTrail landing skeleton: one placeholder row and a completion receipt per object."""

import gzip
import hashlib
import io
import json
import os
from datetime import UTC, datetime
from fnmatch import fnmatchcase

import pyarrow as pa
import pyarrow.parquet as pq

# The managed layer's pyarrow 24 supports only snappy and gzip codecs.
PARQUET_COMPRESSION = "snappy"

SCHEMA = pa.schema(
    [
        ("source_bucket", pa.string()),
        ("source_key", pa.string()),
        ("source_version_id", pa.string()),
        ("etag", pa.string()),
        ("size", pa.int64()),
        ("record_count", pa.int64()),
        ("_ingested_at", pa.timestamp("us", tz="UTC")),
        ("_run_id", pa.string()),
    ]
)


def process_batch(event, *, s3, landing_bucket, now, run_id):
    """Process SQS records independently, using an injected S3 client and UTC clock."""
    failures = []
    for record in event["Records"]:
        key = None
        message_id = record["messageId"]
        try:
            detail = json.loads(record["body"])["detail"]
            obj = detail["object"]
            key = obj["key"]
            reason = None
            if "/CloudTrail-Digest/" in key:
                reason = "cloudtrail_digest"
            elif not fnmatchcase(key, "cloudtrail/AWSLogs/*/CloudTrail/*.json.gz"):
                reason = "non_matching_key"
            if reason:
                print(json.dumps({"action": "skipped", "reason": reason, "key": key}))
                continue

            bucket = detail["bucket"]["name"]
            etag = obj["etag"]
            size = obj["size"]
            version_id = obj.get("version-id")
            request = {"Bucket": bucket, "Key": key}
            if version_id is not None:
                request["VersionId"] = version_id
            with s3.get_object(**request)["Body"] as body:
                records = json.loads(gzip.decompress(body.read()))["Records"]
            if not isinstance(records, list):
                raise ValueError("CloudTrail Records must be a list")

            object_hash = hashlib.sha256((key + etag).encode()).hexdigest()
            # Arrival is landing write time, not the object's/event's time: backfills
            # must land in partitions the merge window reads. Use this same reading
            # for both partition values and _ingested_at.
            t = now().astimezone(UTC)
            partition = f"arrival_date={t:%Y-%m-%d}/arrival_hour={t:%H}"
            provenance = {
                "source_bucket": bucket,
                "source_key": key,
                "source_version_id": version_id,
                "etag": etag,
                "_ingested_at": t,
                "_run_id": run_id,
            }
            table = pa.Table.from_pylist(
                [provenance | {"size": size, "record_count": len(records)}], schema=SCHEMA
            )
            output = io.BytesIO()
            pq.write_table(table, output, compression=PARQUET_COMPRESSION)
            s3.put_object(
                Bucket=landing_bucket,
                Key=f"landing/_skeleton/{partition}/{object_hash}.parquet",
                Body=output.getvalue(),
            )
            receipt = provenance | {
                "object_hash": object_hash,
                "source_record_count": len(records),
                "rows_per_table": {"_skeleton": 1},
                "rejects": [],
                "_ingested_at": t.isoformat(),
                "normaliser_version": "skeleton",
            }
            # The receipt is the completion marker; never write it before Parquet.
            # Keep skeleton receipts with the disposable skeleton outputs, outside
            # the real normaliser's receipt prefix.
            s3.put_object(
                Bucket=landing_bucket,
                Key=f"landing/_skeleton/_receipts/{partition}/{object_hash}.json",
                Body=json.dumps(receipt).encode(),
                ContentType="application/json",
            )
        except Exception as exc:
            print(
                json.dumps(
                    {"action": "failed", "key": key, "messageId": message_id, "error": str(exc)}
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
