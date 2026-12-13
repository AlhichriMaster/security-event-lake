"""Normaliser contract proofs using in-memory S3, with no boto3 or AWS calls."""

import gzip
import hashlib
import inspect
import io
import json
import sys
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pyarrow.parquet as pq
import pytest

from ingestion.normaliser import handler
from ingestion.normaliser.handler import lambda_handler, process_batch
from tools.capture.sanitize import check_privacy

ARRIVAL = datetime(2026, 12, 8, 23, 59, 58, 123456, tzinfo=UTC)
RUN_ID = "offline-request-id"
LANDING = "sec-live-landing-offline"
RAW = "sec-live-raw-offline"


def notification(message_id, account="111111111111", *, key=None, version="version-1"):
    key = key or (
        f"cloudtrail/AWSLogs/o-exampleorg1/{account}/CloudTrail/us-east-1/2026/12/01/"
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


GOLDEN = Path(__file__).parent / "golden/normaliser"
VALID = {
    "eventTime": "2026-12-01T01:02:03Z",
    "eventName": "GetObject",
    "eventSource": "s3.amazonaws.com",
}


@pytest.fixture(autouse=True)
def normaliser_environment(monkeypatch):
    monkeypatch.setenv("DATA_ORIGIN", "synthetic")
    monkeypatch.setenv("NORMALISER_VERSION", "offline-archive-sha256")


def json_rows(path):
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def iso_rows(rows):
    return [
        {
            key: value.isoformat().replace("+00:00", "Z") if isinstance(value, datetime) else value
            for key, value in row.items()
        }
        for row in rows
    ]


def decoded(s3):
    rows = {name: [] for name in handler.SCHEMAS}
    rejects, receipts = [], []
    for put in s3.puts:
        assert put["Bucket"] == LANDING
        if put["Key"].endswith(".parquet"):
            name = put["Key"].split("/")[1]
            file = pq.ParquetFile(io.BytesIO(put["Body"]))
            assert file.schema_arrow == handler.SCHEMAS[name]
            for i in range(file.metadata.num_columns):
                assert file.metadata.row_group(0).column(i).compression == "SNAPPY"
            rows[name].extend(iso_rows(file.read().to_pylist()))
        elif put["Key"].endswith(".jsonl.gz"):
            rejects.extend(json.loads(line) for line in gzip.decompress(put["Body"]).splitlines())
        else:
            assert put["Key"].startswith("landing/_receipts/")
            receipt = json.loads(put["Body"])
            assert receipt["source_record_count"] == (
                sum(receipt["rows_per_table"].values()) + receipt["rejected_count"]
            )
            assert receipt["rejected_count"] == sum(receipt["rejects_by_reason"].values())
            receipts.append(receipt)
    return rows, rejects, receipts


@pytest.mark.parametrize("case", sorted(GOLDEN.iterdir()), ids=lambda path: path.name)
def test_golden_objects(case):
    expected = json.loads((case / "expected/receipt.json").read_text())
    message = notification(case.name, key=expected["source_key"])
    s3 = FakeS3()
    body = (case / "input.json").read_bytes()
    check_privacy(body.decode())
    for path in (case / "expected").iterdir():
        check_privacy(path.read_text())
    s3.add(message, data=gzip.compress(body))
    clock = Mock(return_value=ARRIVAL)
    assert run(s3, [message], clock) == {"batchItemFailures": []}
    clock.assert_called_once_with()
    rows, rejects, receipts = decoded(s3)
    for name, actual in rows.items():
        assert actual == json_rows(case / "expected" / f"{name}.jsonl")
    assert rejects == json_rows(case / "expected/rejects.jsonl")
    assert receipts == [expected]
    assert s3.puts[-1]["Key"].startswith("landing/_receipts/")
    partition = "arrival_date=2026-12-08/arrival_hour=23"
    suffix = {"_receipts": "json", "_rejects": "jsonl.gz"}
    for put in s3.puts:
        name = put["Key"].split("/")[1]
        assert put["Key"] == (
            f"landing/{name}/{partition}/{expected['object_hash']}.{suffix.get(name, 'parquet')}"
        )
    assert all(body.closed for body in s3.bodies)


@pytest.mark.parametrize(
    "fixture",
    sorted((Path(__file__).parent / "fixtures/cloudtrail/stratus").glob("*/records.json")),
    ids=lambda path: path.parent.name,
)
def test_stratus_fixtures_reconcile_and_preserve_tampering_errors(fixture):
    records = json.loads(fixture.read_text())
    message, s3 = notification(fixture.parent.name), FakeS3()
    s3.add(message, records)
    assert run(s3, [message]) == {"batchItemFailures": []}
    rows, rejects, receipts = decoded(s3)
    assert not rejects
    assert receipts[0]["source_record_count"] == len(records)
    tampering = [
        r
        for r in records
        if r["eventName"] in {"StopLogging", "DeleteTrail", "UpdateTrail", "DeleteDetector"}
    ]
    assert tampering
    by_id = {row["event_uid"]: row for row in rows["api_activity"]}
    for raw in tampering:
        assert by_id[raw["eventID"]]["event_name"] == raw["eventName"]
        assert by_id[raw["eventID"]]["error_code"] == raw.get("errorCode")


@pytest.mark.parametrize("case_name", ["cloudtrail_mixed", "guardduty_mixed"])
def test_same_notification_overwrites_same_keys_and_preserves_content(case_name):
    case = GOLDEN / case_name
    key = json.loads((case / "expected/receipt.json").read_text())["source_key"]
    message = notification(case_name, key=key)
    runs = []
    for offset in (0, 1):
        s3 = FakeS3()
        s3.add(message, data=gzip.compress((case / "input.json").read_bytes()))
        assert process_batch(
            {"Records": [message]},
            s3=s3,
            landing_bucket=LANDING,
            now=lambda offset=offset: ARRIVAL + timedelta(seconds=offset),
            run_id=f"run-{offset}",
        ) == {"batchItemFailures": []}
        rows, rejects, receipts = decoded(s3)
        for row in [r for values in rows.values() for r in values] + receipts:
            assert row.pop("_run_id") == f"run-{offset}"
            assert row.pop("_ingested_at") == (
                ARRIVAL + timedelta(seconds=offset)
            ).isoformat().replace("+00:00", "Z")
        runs.append(([p["Key"] for p in s3.puts], rows, rejects, receipts))
    assert runs[0] == runs[1]


def test_two_accounts_exact_versioned_reads_and_clock_per_object():
    s3 = FakeS3()
    messages = [notification("one"), notification("two", "222222222222", version="version-2")]
    for message in messages:
        s3.add(message, [VALID])
    later = ARRIVAL + timedelta(seconds=2)
    clock = Mock(side_effect=[ARRIVAL, later])
    assert run(s3, messages, clock) == {"batchItemFailures": []}
    assert clock.call_count == 2
    for i, message in enumerate(messages):
        obj = json.loads(message["body"])["detail"]["object"]
        assert s3.gets[i] == {"Bucket": RAW, "Key": obj["key"], "VersionId": obj["version-id"]}
    assert "arrival_date=2026-12-08/arrival_hour=23" in s3.puts[0]["Key"]
    assert "arrival_date=2026-12-09/arrival_hour=00" in s3.puts[2]["Key"]
    assert all(body.closed for body in s3.bodies)


def test_backfill_uses_utc_landing_clock_without_version():
    s3, message = FakeS3(), notification("backfill", version=None)
    s3.add(message, [VALID])
    clock = Mock(return_value=ARRIVAL.astimezone(timezone(timedelta(hours=2))))
    assert run(s3, [message], clock) == {"batchItemFailures": []}
    clock.assert_called_once_with()
    assert "VersionId" not in s3.gets[0]
    row = decoded(s3)[0]["api_activity"][0]
    assert row["event_time"] == VALID["eventTime"]
    assert row["_ingested_at"] == "2026-12-08T23:59:58.123456Z"
    assert "?versionId=" not in row["_source_file"]
    assert row["event_uid"] == hashlib.sha256(handler.canonical(VALID).encode()).hexdigest()
    assert decoded(s3)[2][0]["source_version_id"] is None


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


@pytest.mark.parametrize(
    "body",
    [
        b"invalid JSON",
        b"{}",
        b"[]",
        b'{"Records":null}',
        b'{"Records":{}}',
        b'{"Records":"text"}',
        b'{"Records":1}',
    ],
)
def test_invalid_cloudtrail_envelopes_write_nothing(body):
    s3, message = FakeS3(), notification("bad")
    s3.add(message, data=gzip.compress(body))
    assert run(s3, [message]) == {"batchItemFailures": [{"itemIdentifier": "bad"}]}
    assert s3.puts == []


@pytest.mark.parametrize("body", [b"", b"\n", b"bad\n{bad}", b"\xff"])
def test_guardduty_without_parseable_lines_retries_without_writes(body):
    message = notification("bad", key="guardduty/AWSLogs/111111111111/GuardDuty/bad.jsonl.gz")
    s3 = FakeS3()
    s3.add(message, data=gzip.compress(body))
    assert run(s3, [message]) == {"batchItemFailures": [{"itemIdentifier": "bad"}]}
    assert s3.puts == []


def test_parseable_guardduty_scalar_is_a_record_reject():
    message = notification("scalar", key="guardduty/AWSLogs/111111111111/GuardDuty/scalar.jsonl.gz")
    s3 = FakeS3()
    s3.add(message, data=gzip.compress(b"null\n"))
    assert run(s3, [message]) == {"batchItemFailures": []}
    rows, rejects, receipts = decoded(s3)
    assert not any(rows.values())
    assert rejects == [{"reason": "not_an_object", "index": 0, "record": None}]
    assert receipts[0]["source_record_count"] == 1


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
@pytest.mark.parametrize("terminal_newline", [False, True])
def test_guardduty_physical_lines_preserve_unicode_and_blank_indexes(newline, terminal_newline):
    finding = {
        "id": "unicode-finding",
        "updatedAt": "2026-12-01T01:02:03Z",
        "title": "a\u2028b\u0085c",
    }
    line = json.dumps(finding, ensure_ascii=False)
    body = newline.join(["", line, "", "invalid"])
    if terminal_newline:
        body += newline
    message = notification("unicode", key="guardduty/AWSLogs/111111111111/GuardDuty/u.jsonl.gz")
    s3 = FakeS3()
    s3.add(message, data=gzip.compress(body.encode()))
    assert run(s3, [message]) == {"batchItemFailures": []}
    rows, rejects, receipts = decoded(s3)
    assert len(rows["detection_finding"]) == 1
    assert rows["detection_finding"][0]["title"] == finding["title"]
    assert rejects == [
        {"reason": "unparseable_line", "index": index, "record": raw}
        for index, raw in [(0, ""), (2, ""), (3, "invalid")]
    ]
    assert receipts[0]["source_record_count"] == 4


def test_guardduty_ignores_only_one_terminal_empty_element_and_strips_only_one_cr():
    assert handler.parse_records(b"{}\n\n", "guardduty") == [({}, None), ("", "unparseable_line")]
    assert handler.parse_records(b"{}\ninvalid\r\r\n", "guardduty") == [
        ({}, None),
        ("invalid\r", "unparseable_line"),
    ]


@pytest.mark.parametrize("missing", ["DATA_ORIGIN", "NORMALISER_VERSION"])
def test_missing_provenance_environment_fails_each_message_before_s3_io(monkeypatch, missing):
    monkeypatch.delenv(missing)
    messages = [notification("first"), notification("second")]
    s3 = FakeS3()
    assert run(s3, messages) == {
        "batchItemFailures": [{"itemIdentifier": m["messageId"]} for m in messages]
    }
    assert s3.gets == s3.puts == []


def test_provenance_environment_is_read_once_before_s3_io(monkeypatch):
    s3, message = FakeS3(), notification("env")
    s3.add(message, [VALID])
    original_get = s3.get_object

    def get_without_env(**request):
        monkeypatch.delenv("DATA_ORIGIN")
        monkeypatch.delenv("NORMALISER_VERSION")
        return original_get(**request)

    s3.get_object = get_without_env
    assert run(s3, [message]) == {"batchItemFailures": []}
    rows, _, receipts = decoded(s3)
    assert rows["api_activity"][0]["data_origin"] == "synthetic"
    assert receipts[0]["data_origin"] == "synthetic"
    assert receipts[0]["normaliser_version"] == "offline-archive-sha256"


@pytest.mark.parametrize("include_valid", [False, True])
def test_guardduty_parser_recursion_is_a_line_reject(include_valid):
    # Python 3.13's C JSON parser has a separate recursion limit.
    deep_line = "[" * 10000 + "0" + "]" * 10000
    finding = {"id": "valid", "updatedAt": "2026-12-01T01:02:03Z"}
    body = deep_line + "\n" + (json.dumps(finding) + "\n" if include_valid else "")
    message = notification("deep", key="guardduty/AWSLogs/111111111111/GuardDuty/deep.jsonl.gz")
    s3 = FakeS3()
    s3.add(message, data=gzip.compress(body.encode()))
    if not include_valid:
        assert run(s3, [message]) == {"batchItemFailures": [{"itemIdentifier": "deep"}]}
        assert s3.puts == []
        return
    assert run(s3, [message]) == {"batchItemFailures": []}
    rows, rejects, receipts = decoded(s3)
    assert len(rows["detection_finding"]) == 1
    assert rejects == [{"reason": "unparseable_line", "index": 0, "record": deep_line}]
    assert receipts[0]["source_record_count"] == 2


@pytest.mark.parametrize(
    "source_kind, nested_field, reason",
    [
        ("cloudtrail", "requestParameters", "record_too_deep"),
        ("cloudtrail", "unused", "record_too_deep"),
        ("guardduty", "unused", "unparseable_line"),
    ],
)
def test_canonical_recursion_rejects_record_and_preserves_raw_json(
    monkeypatch, source_kind, nested_field, reason
):
    valid = (
        VALID
        if source_kind == "cloudtrail"
        else {"id": "valid", "updatedAt": "2026-12-01T01:02:03Z"}
    )
    raw = json.dumps(valid)[:-1] + f',"{nested_field}":' + "[" * 300 + "0" + "]" * 300 + "}"
    if source_kind == "cloudtrail":
        message = notification("deep")
        body = '{"Records":[' + raw + "," + json.dumps(valid) + "]}"
    else:
        message = notification("deep", key="guardduty/AWSLogs/111111111111/GuardDuty/deep.jsonl.gz")
        body = raw + "\n" + json.dumps(valid) + "\n"
    original_canonical = handler.canonical
    # Use the stdlib Python encoder so sys.setrecursionlimit controls this test.
    monkeypatch.setattr(json.encoder, "c_make_encoder", None)

    def canonical_with_lower_recursion_limit(value):
        # Exercise real JSON encoder exhaustion independently of the parser's limit.
        limit = sys.getrecursionlimit()
        try:
            sys.setrecursionlimit(200)
            return original_canonical(value)
        finally:
            sys.setrecursionlimit(limit)

    monkeypatch.setattr(handler, "canonical", canonical_with_lower_recursion_limit)
    s3 = FakeS3()
    s3.add(message, data=gzip.compress(body.encode()))
    assert run(s3, [message]) == {"batchItemFailures": []}
    rows, rejects, receipts = decoded(s3)
    assert sum(map(len, rows.values())) == 1
    assert len(rejects) == 1
    reject = rejects[0]
    assert (reject["reason"], reject["index"]) == (reason, 0)
    nested = reject["record"].pop(nested_field)
    for _ in range(300):
        assert isinstance(nested, list) and len(nested) == 1
        nested = nested[0]
    assert nested == 0
    assert reject["record"] == valid
    assert receipts[0]["source_record_count"] == 2
    assert receipts[0]["rejects_by_reason"] == {reason: 1}
    assert s3.puts[-1]["Key"].startswith("landing/_receipts/")


@pytest.mark.parametrize(
    "failure", ["get", "gzip", "parquet", "rejects", "receipt", "body", "etag"]
)
def test_failures_retry_only_failed_message_and_receipt_is_last(failure, capsys):
    s3 = FakeS3()
    before, message, after = [notification(n) for n in ("before", "failure", "after")]
    for record in (before, message, after):
        s3.add(record, [VALID, None])
    key = json.loads(message["body"])["detail"]["object"]["key"]
    if failure == "get":
        s3.fail_get.add(key)
    elif failure == "gzip":
        s3.add(message, data=b"private raw data is not gzip")
    elif failure in {"parquet", "rejects", "receipt"}:
        suffix = {"parquet": ".parquet", "rejects": ".jsonl.gz", "receipt": ".json"}[failure]
        original_put = s3.put_object
        digest = hashlib.sha256((key + "etag-failure").encode()).hexdigest()

        def fail_one(**request):
            if request["Key"].endswith(digest + suffix):
                raise OSError("private exception details")
            original_put(**request)

        s3.put_object = fail_one
    elif failure == "etag":
        body = json.loads(message["body"])
        del body["detail"]["object"]["etag"]
        message["body"] = json.dumps(body)
    else:
        message["body"] = "private raw data"
    assert run(s3, [before, message, after]) == {
        "batchItemFailures": [{"itemIdentifier": "failure"}]
    }
    receipts = decoded(s3)[2]
    assert len(receipts) == 2
    assert [r["etag"] for r in receipts] == ["etag-before", "etag-after"]
    logs = capsys.readouterr().out
    assert "private" not in logs
    log = json.loads(logs)
    assert set(log) == {"action", "messageId", "key", "reason"}
    assert log["action"] == "failed"
    assert log["messageId"] == "failure"
    assert len(s3.puts) == 6 + {"rejects": 1, "receipt": 2}.get(failure, 0)
    assert all(body.closed for body in s3.bodies)


def test_parquet_codec_matches_managed_layer():
    assert handler.PARQUET_COMPRESSION == "snappy"
    source = inspect.getsource(handler).lower()
    for unsupported_codec in ("zstd", "lz4", "brotli"):
        assert unsupported_codec not in source


def test_lambda_adapter_uses_env_request_id_and_lazy_client(monkeypatch):
    s3 = FakeS3()
    client = Mock(return_value=s3)
    monkeypatch.setitem(sys.modules, "boto3", SimpleNamespace(client=client))
    monkeypatch.setenv("LANDING_BUCKET", LANDING)
    core = Mock(return_value={"batchItemFailures": []})
    monkeypatch.setattr(handler, "process_batch", core)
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


@pytest.mark.parametrize("constant", ["NaN", "Infinity", "-Infinity"])
def test_non_json_constants_fail_cloudtrail_object_but_reject_guardduty_line(constant):
    cloudtrail, findings = (
        notification("bad-json"),
        notification("bad-line", key="guardduty/AWSLogs/111111111111/GuardDuty/bad-line.jsonl.gz"),
    )
    s3 = FakeS3()
    s3.add(cloudtrail, data=gzip.compress(('{"Records":[' + constant + "]}").encode()))
    s3.add(findings, data=gzip.compress(("{}\n" + constant + "\n").encode()))
    assert run(s3, [cloudtrail, findings]) == {
        "batchItemFailures": [{"itemIdentifier": "bad-json"}]
    }
    rows, rejects, receipts = decoded(s3)
    assert not any(rows.values())
    assert rejects == [
        {"reason": "missing_finding_id", "index": 0, "record": {}},
        {"reason": "unparseable_line", "index": 1, "record": constant},
    ]
    assert len(receipts) == 1
    assert receipts[0]["source_kind"] == "guardduty"
    assert receipts[0]["source_record_count"] == 2


def test_all_parquet_timestamps_have_the_frozen_utc_microsecond_type():
    import pyarrow as pa

    for schema in handler.SCHEMAS.values():
        assert "event_time_us" not in schema.names
        for field in schema:
            assert not pa.types.is_nested(field.type)
            if pa.types.is_timestamp(field.type):
                assert field.type == pa.timestamp("us", tz="UTC")
