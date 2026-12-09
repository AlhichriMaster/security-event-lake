"""Normaliser contract proofs using in-memory S3, with no boto3 or AWS calls."""

import gzip
import hashlib
import inspect
import io
import json
import sys
from datetime import UTC, datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import Mock

import pyarrow as pa
import pyarrow.parquet as pq
import pytest

from ingestion.normaliser import handler
from ingestion.normaliser.handler import lambda_handler, process_batch

ARRIVAL = datetime(2026, 12, 8, 23, 59, 58, 123456, tzinfo=UTC)
RUN_ID = "offline-request-id"
LANDING = "sec-live-landing-offline"
RAW = "sec-live-raw-offline"


def notification(message_id, account="111111111111", *, key=None, version="version-1"):
    key = key or (
        f"cloudtrail/AWSLogs/o-exampleorgid/{account}/CloudTrail/us-east-1/2026/12/01/"
        f"{message_id}.json.gz"
    )
    obj = {"key": key, "etag": f"etag-{message_id}", "size": 123, "sequencer": "001"}
    if version is not None:
        obj["version-id"] = version
    return {
        "messageId": message_id,
        "body": json.dumps(
            {
                "source": "aws.s3",
                "detail-type": "Object Created",
                "time": "2026-12-01T01:02:03Z",
                "detail": {"bucket": {"name": RAW}, "object": obj},
            }
        ),
    }


class FakeS3:
    def __init__(self):
        self.objects = {}
        self.gets = []
        self.puts = []
        self.bodies = []
        self.fail_get = set()
        self.fail_put_suffix = None

    def add(self, record, records=None, *, data=None):
        obj = json.loads(record["body"])["detail"]["object"]
        self.objects[obj["key"]] = (
            data if data is not None else gzip.compress(json.dumps({"Records": records}).encode())
        )

    def get_object(self, **request):
        self.gets.append(request)
        if request["Key"] in self.fail_get:
            raise OSError("get failed")
        body = io.BytesIO(self.objects[request["Key"]])
        self.bodies.append(body)
        return {"Body": body, "LastModified": ARRIVAL - timedelta(days=7)}

    def put_object(self, **request):
        if self.fail_put_suffix and request["Key"].endswith(self.fail_put_suffix):
            raise OSError("put failed")
        self.puts.append(request)


def run(s3, records, now=None):
    return process_batch(
        {"Records": records},
        s3=s3,
        landing_bucket=LANDING,
        now=now or (lambda: ARRIVAL),
        run_id=RUN_ID,
    )


def assert_outputs(s3, record, count, offset=0, arrival=ARRIVAL):
    obj = json.loads(record["body"])["detail"]["object"]
    digest = hashlib.sha256((obj["key"] + obj["etag"]).encode()).hexdigest()
    partition = f"arrival_date={arrival:%Y-%m-%d}/arrival_hour={arrival:%H}"
    parquet, receipt = s3.puts[offset : offset + 2]
    assert parquet["Bucket"] == receipt["Bucket"] == LANDING
    assert parquet["Key"] == f"landing/_skeleton/{partition}/{digest}.parquet"
    assert receipt["Key"] == f"landing/_skeleton/_receipts/{partition}/{digest}.json"
    assert receipt["ContentType"] == "application/json"
    file = pq.ParquetFile(io.BytesIO(parquet["Body"]))
    expected_schema = pa.schema(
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
    assert file.schema_arrow == expected_schema
    assert file.schema_arrow.field("source_version_id").nullable
    assert file.metadata.num_rows == 1
    for i in range(file.metadata.num_columns):
        assert file.metadata.row_group(0).column(i).compression == "SNAPPY"
    provenance = {
        "source_bucket": RAW,
        "source_key": obj["key"],
        "source_version_id": obj.get("version-id"),
        "etag": obj["etag"],
        "_ingested_at": arrival,
        "_run_id": RUN_ID,
    }
    assert file.read().to_pylist() == [provenance | {"size": obj["size"], "record_count": count}]
    assert json.loads(receipt["Body"]) == provenance | {
        "_ingested_at": arrival.isoformat(),
        "object_hash": digest,
        "source_record_count": count,
        "rows_per_table": {"_skeleton": 1},
        "rejects": [],
        "normaliser_version": "skeleton",
    }


def test_two_accounts_exact_outputs_and_versioned_reads():
    s3 = FakeS3()
    records = [notification("one"), notification("two", "222222222222", version="version-2")]
    for i, record in enumerate(records):
        s3.add(record, [{"eventID": str(n)} for n in range(i + 1)])
    clock = Mock(return_value=ARRIVAL)
    assert run(s3, records, clock) == {"batchItemFailures": []}
    assert clock.call_count == 2
    assert len(s3.puts) == 4
    for i, record in enumerate(records):
        obj = json.loads(record["body"])["detail"]["object"]
        assert s3.gets[i] == {"Bucket": RAW, "Key": obj["key"], "VersionId": obj["version-id"]}
        assert_outputs(s3, record, i + 1, offset=i * 2)
    assert all(body.closed for body in s3.bodies)


def test_parquet_codec_matches_managed_layer():
    assert handler.PARQUET_COMPRESSION == "snappy"
    source = inspect.getsource(handler).lower()
    for unsupported_codec in ("zstd", "lz4", "brotli"):
        assert unsupported_codec not in source


def test_all_outputs_stay_under_disposable_skeleton_prefix():
    s3 = FakeS3()
    records = [notification("one"), notification("two", "222222222222")]
    for record in records:
        s3.add(record, [{"eventID": record["messageId"]}])
    assert run(s3, records) == {"batchItemFailures": []}
    assert len(s3.puts) == 4
    assert all(put["Key"].startswith("landing/_skeleton/") for put in s3.puts)


def test_old_event_object_and_record_times_use_landing_clock():
    s3 = FakeS3()
    record = notification("backfill", version=None)
    s3.add(record, [{"eventTime": "2026-12-01T01:02:03Z"}])
    # A non-UTC injected clock is normalised before deriving either partition.
    clock = Mock(return_value=ARRIVAL.astimezone(timezone(timedelta(hours=2))))
    assert run(s3, [record], clock) == {"batchItemFailures": []}
    clock.assert_called_once_with()
    assert "VersionId" not in s3.gets[0]
    assert_outputs(s3, record, 1)


def test_clock_is_read_per_message_across_hour_boundary():
    s3 = FakeS3()
    records = [notification("first"), notification("second")]
    for record in records:
        s3.add(record, [])
    later = ARRIVAL + timedelta(seconds=2)
    assert run(s3, records, Mock(side_effect=[ARRIVAL, later])) == {"batchItemFailures": []}
    assert_outputs(s3, records[0], 0)
    assert_outputs(s3, records[1], 0, offset=2, arrival=later)


@pytest.mark.parametrize(
    "key, reason",
    [
        ("cloudtrail/AWSLogs/111111111111/CloudTrail-Digest/x.json.gz", "cloudtrail_digest"),
        ("cloudtrail/AWSLogs/111111111111/CloudTrail/", "non_matching_key"),
        ("guardduty/AWSLogs/111111111111/GuardDuty/x.json.gz", "non_matching_key"),
        ("cloudtrail/AWSLogs/111111111111/CloudTrail/xXjsonYgz", "non_matching_key"),
        ("cloudtrail/AWSLogs/111111111111/CloudTrail/x.json.gz.extra", "non_matching_key"),
        ("prefix/cloudtrail/AWSLogs/111111111111/CloudTrail/x.json.gz", "non_matching_key"),
    ],
)
def test_filtered_keys_are_successful_without_io(key, reason, capsys):
    s3 = FakeS3()
    clock = Mock(side_effect=AssertionError("Skipped keys must not read the clock"))
    assert run(s3, [notification("skip", key=key)], clock) == {"batchItemFailures": []}
    assert s3.gets == s3.puts == []
    assert json.loads(capsys.readouterr().out) == {
        "action": "skipped",
        "reason": reason,
        "key": key,
    }


def test_mixed_batch_continues_after_bad_gzip_and_missing_etag(capsys):
    s3 = FakeS3()
    before, corrupt, missing, after = [notification(name) for name in ["a", "bad", "missing", "z"]]
    s3.add(before, [])
    s3.add(corrupt, data=b"not gzip")
    body = json.loads(missing["body"])
    del body["detail"]["object"]["etag"]
    missing["body"] = json.dumps(body)
    s3.add(after, [{"eventID": "good"}])
    assert run(s3, [before, corrupt, missing, after]) == {
        "batchItemFailures": [{"itemIdentifier": "bad"}, {"itemIdentifier": "missing"}]
    }
    assert len(s3.puts) == 4
    assert_outputs(s3, before, 0)
    assert_outputs(s3, after, 1, offset=2)
    logs = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    for log, record in zip(logs, [corrupt, missing], strict=True):
        assert log["action"] == "failed"
        assert log["messageId"] == record["messageId"]
        assert log["key"] == json.loads(record["body"])["detail"]["object"]["key"]
        assert log["error"]
    assert all(body.closed for body in s3.bodies)


@pytest.mark.parametrize("records", [None, {}, "not a list", 1])
def test_records_must_be_a_list(records):
    s3 = FakeS3()
    record = notification("bad-records")
    s3.add(record, records)
    assert run(s3, [record]) == {"batchItemFailures": [{"itemIdentifier": "bad-records"}]}
    assert s3.puts == []


@pytest.mark.parametrize("failure", ["get", "parquet", "receipt", "json", "body"])
def test_other_failures_retry_only_the_failed_record(failure, capsys):
    s3 = FakeS3()
    record = notification("failure")
    s3.add(record, [])
    key = json.loads(record["body"])["detail"]["object"]["key"]
    if failure == "get":
        s3.fail_get.add(key)
    elif failure in {"parquet", "receipt"}:
        s3.fail_put_suffix = ".parquet" if failure == "parquet" else ".json"
    elif failure == "json":
        s3.add(record, data=gzip.compress(b"invalid JSON"))
    else:
        record["body"] = "invalid JSON"
    assert run(s3, [record]) == {"batchItemFailures": [{"itemIdentifier": "failure"}]}
    assert len(s3.puts) == (1 if failure == "receipt" else 0)
    assert all(put["Key"].endswith(".parquet") for put in s3.puts)
    log = json.loads(capsys.readouterr().out)
    assert log["messageId"] == "failure"
    assert log["key"] == (None if failure == "body" else key)


def test_lambda_adapter_uses_env_request_id_and_lazy_client(monkeypatch):
    s3 = FakeS3()
    client = Mock(return_value=s3)
    monkeypatch.setitem(sys.modules, "boto3", SimpleNamespace(client=client))
    monkeypatch.setenv("LANDING_BUCKET", LANDING)
    core = Mock(return_value={"batchItemFailures": []})
    monkeypatch.setattr("ingestion.normaliser.handler.process_batch", core)
    event = {"Records": []}
    assert lambda_handler(event, SimpleNamespace(aws_request_id=RUN_ID)) == {
        "batchItemFailures": []
    }
    client.assert_called_once_with("s3")
    assert core.call_args.args == (event,)
    kwargs = core.call_args.kwargs
    assert kwargs["s3"] is s3
    assert kwargs["landing_bucket"] == LANDING
    assert kwargs["run_id"] == RUN_ID
    assert kwargs["now"]().tzinfo == UTC
