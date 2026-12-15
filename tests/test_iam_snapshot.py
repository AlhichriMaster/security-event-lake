"""Moto tests for the cross-account IAM inventory snapshot Lambda (#26)."""

from __future__ import annotations

import gzip
import json
from datetime import UTC, datetime
from pathlib import Path

import boto3
import pytest
from botocore.exceptions import BotoCoreError, ClientError
from moto import mock_aws

from ingestion.iam_snapshot import handler
from tools import iam_snapshot as iam_snapshot_cli

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_COLS = [
    col["name"] for col in json.loads((ROOT / "ingestion/iam_snapshot/schema.json").read_text())
]
POLICY_DOC = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}],
    }
)
TRUST_DOC = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "ec2.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
)


class _Context:
    def __init__(self, request_id: str) -> None:
        self.aws_request_id = request_id


def _create_bucket_and_topic(region: str = "us-east-1") -> tuple[str, str, str]:
    s3 = boto3.client("s3", region_name=region)
    kms = boto3.client("kms", region_name=region)
    sns = boto3.client("sns", region_name=region)
    key_arn = kms.create_key(Description="lake-test")["KeyMetadata"]["Arn"]
    bucket = "sec-live-raw-test"
    s3.create_bucket(Bucket=bucket)
    topic_arn = sns.create_topic(Name="sec-live-ops")["TopicArn"]
    return bucket, key_arn, topic_arn


def _seed_security_account(iam) -> None:
    boundary_arn = iam.create_policy(PolicyName="SecBoundary", PolicyDocument=POLICY_DOC)["Policy"][
        "Arn"
    ]
    read_arn = iam.create_policy(PolicyName="SecRead", PolicyDocument=POLICY_DOC)["Policy"]["Arn"]
    grp_arn = iam.create_policy(PolicyName="SecGrpPolicy", PolicyDocument=POLICY_DOC)["Policy"][
        "Arn"
    ]

    iam.create_group(GroupName="admins")
    iam.attach_group_policy(GroupName="admins", PolicyArn=grp_arn)
    iam.put_group_policy(GroupName="admins", PolicyName="GrpInline", PolicyDocument=POLICY_DOC)

    iam.create_user(UserName="alice", Path="/eng/", PermissionsBoundary=boundary_arn)
    iam.create_login_profile(UserName="alice", Password="Password123!")  # noqa: S106 -- moto fixture
    iam.add_user_to_group(GroupName="admins", UserName="alice")
    iam.attach_user_policy(UserName="alice", PolicyArn=read_arn)
    iam.put_user_policy(UserName="alice", PolicyName="AliceInline", PolicyDocument=POLICY_DOC)
    k1 = iam.create_access_key(UserName="alice")["AccessKey"]["AccessKeyId"]
    k2 = iam.create_access_key(UserName="alice")["AccessKey"]["AccessKeyId"]
    iam.update_access_key(UserName="alice", AccessKeyId=k2, Status="Inactive")
    assert k1 != k2
    mfa = iam.create_virtual_mfa_device(VirtualMFADeviceName="alice-mfa")["VirtualMFADevice"][
        "SerialNumber"
    ]
    iam.enable_mfa_device(
        UserName="alice",
        SerialNumber=mfa,
        AuthenticationCode1="123456",
        AuthenticationCode2="654321",
    )

    iam.create_user(UserName="service-bot", Path="/bots/")
    iam.create_role(
        RoleName="SecAppRole",
        Path="/app/",
        AssumeRolePolicyDocument=TRUST_DOC,
        PermissionsBoundary=boundary_arn,
    )
    iam.attach_role_policy(RoleName="SecAppRole", PolicyArn=read_arn)
    iam.put_role_policy(RoleName="SecAppRole", PolicyName="RoleInline", PolicyDocument=POLICY_DOC)


def _seed_remote_account(sts, account_id: str, user_name: str, role_name: str) -> None:
    creds = sts.assume_role(
        RoleArn=f"arn:aws:iam::{account_id}:role/sec-iam-snapshot-read",
        RoleSessionName="seed",
    )["Credentials"]
    iam = boto3.client(
        "iam",
        region_name="us-east-1",
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
    )
    pol = iam.create_policy(PolicyName=f"{user_name}-pol", PolicyDocument=POLICY_DOC)["Policy"][
        "Arn"
    ]
    iam.create_user(UserName=user_name)
    iam.attach_user_policy(UserName=user_name, PolicyArn=pol)
    iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=TRUST_DOC)


def test_cross_account_snapshot_collects_posture_and_writes_kms_ndjson_gzip(monkeypatch):
    with mock_aws():
        bucket, key_arn, topic_arn = _create_bucket_and_topic()
        sts = boto3.client("sts", region_name="us-east-1")
        local_acct = sts.get_caller_identity()["Account"]
        iam = boto3.client("iam", region_name="us-east-1")
        _seed_security_account(iam)
        _seed_remote_account(sts, "222222222222", "mgmt-admin", "OrgAdminRole")
        _seed_remote_account(sts, "333333333333", "sandbox-dev", "sec-stratus-runner")

        monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
        monkeypatch.setenv("RAW_BUCKET", bucket)
        monkeypatch.setenv("KMS_KEY_ARN", key_arn)
        monkeypatch.setenv("DATA_ORIGIN", "live")
        monkeypatch.setenv("OPS_TOPIC_ARN", topic_arn)
        monkeypatch.setenv(
            "TARGET_ACCOUNTS_JSON",
            json.dumps(
                [
                    {
                        "account_id": "333333333333",
                        "role_arn": "arn:aws:iam::333333333333:role/sec-iam-snapshot-read",
                    },
                    {"account_id": local_acct, "role_arn": None},
                    {
                        "account_id": "222222222222",
                        "role_arn": "arn:aws:iam::222222222222:role/sec-iam-snapshot-read",
                    },
                ]
            ),
        )

        fixed_now = datetime(2026, 12, 15, 0, 15, 0, tzinfo=UTC)
        summary = handler.lambda_handler(
            {},
            _Context("req/abc:01"),
            now_fn=lambda: fixed_now,
        )

        assert summary["run_id"] == "req-abc-01"
        assert summary["snapshot_at"] == "2026-12-15T00:15:00Z"
        assert summary["ingest_date"] == "2026-12-15"
        assert summary["key"] == "iam/inventory/ingest_date=2026-12-15/req-abc-01.json.gz"
        assert summary["accounts"] == {
            local_acct: 4,
            "222222222222": 3,
            "333333333333": 3,
        }
        assert summary["total_principals"] == 10

        s3 = boto3.client("s3", region_name="us-east-1")
        obj = s3.get_object(Bucket=bucket, Key=summary["key"])
        assert obj["ServerSideEncryption"] == "aws:kms"
        assert obj["SSEKMSKeyId"] == key_arn
        assert obj["ContentEncoding"] == "gzip"
        raw_bytes = obj["Body"].read()
        records = [
            json.loads(line) for line in gzip.decompress(raw_bytes).decode("utf-8").splitlines()
        ]
        assert len(records) == 13  # 3 account_snapshot + 10 principals
        for rec in records:
            assert list(rec.keys()) == sorted(SCHEMA_COLS)

        by_key = {
            (r["account_id"], r["principal_key"]): r
            for r in records
            if r["record_type"] == "principal"
        }
        alice = by_key[(local_acct, f"arn:aws:iam::{local_acct}:user/eng/alice")]
        assert alice["principal_type"] == "IAMUser"
        assert alice["has_console"] is True
        assert alice["mfa_enabled"] is True
        assert len(alice["access_key_ids"]) == 2
        assert alice["access_key_ids"] == sorted(alice["access_key_ids"])
        assert alice["active_access_key_count"] == 1
        assert alice["groups"] == ["admins"]
        assert f"arn:aws:iam::{local_acct}:policy/SecRead" in alice["policies"]
        assert "inline:AliceInline" in alice["policies"]
        assert f"group:admins:arn:aws:iam::{local_acct}:policy/SecGrpPolicy" in alice["policies"]
        assert "group:admins:inline:GrpInline" in alice["policies"]

        bot = by_key[(local_acct, f"arn:aws:iam::{local_acct}:user/bots/service-bot")]
        assert bot["has_console"] is False
        assert bot["mfa_enabled"] is False
        assert bot["access_key_ids"] == []
        assert bot["active_access_key_count"] == 0

        role = by_key[(local_acct, f"arn:aws:iam::{local_acct}:role/app/SecAppRole")]
        assert role["principal_type"] == "IAMRole"
        assert role["has_console"] is False
        assert role["mfa_enabled"] is None
        assert "inline:RoleInline" in role["policies"]

        root = by_key[(local_acct, f"root:{local_acct}")]
        assert root["principal_type"] == "Root"
        assert root["principal_arn"] == f"arn:aws:iam::{local_acct}:root"
        assert root["has_console"] is None
        assert root["mfa_enabled"] is False

        # Re-running with identical timestamps/run_id produces byte-identical gzip output.
        handler.lambda_handler({}, _Context("req/abc:01"), now_fn=lambda: fixed_now)
        raw_bytes_2 = s3.get_object(Bucket=bucket, Key=summary["key"])["Body"].read()
        assert raw_bytes == raw_bytes_2


def test_vanished_user_mid_snapshot_is_skipped_cleanly(monkeypatch):
    with mock_aws():
        bucket, key_arn, _ = _create_bucket_and_topic()
        sts = boto3.client("sts", region_name="us-east-1")
        local_acct = sts.get_caller_identity()["Account"]
        iam = boto3.client("iam", region_name="us-east-1")
        iam.create_user(UserName="ephemeral")
        iam.create_user(UserName="steady")

        original_get_paginator = iam.get_paginator

        class _VanishedPaginator:
            def paginate(self, **kwargs):
                if kwargs.get("UserName") == "ephemeral":
                    raise iam.exceptions.NoSuchEntityException(
                        {"Error": {"Code": "NoSuchEntity", "Message": "gone"}},
                        "ListMFADevices",
                    )
                return original_get_paginator("list_mfa_devices").paginate(**kwargs)

        monkeypatch.setattr(
            iam,
            "get_paginator",
            lambda op: (
                _VanishedPaginator() if op == "list_mfa_devices" else original_get_paginator(op)
            ),
        )
        monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
        monkeypatch.setenv("RAW_BUCKET", bucket)
        monkeypatch.setenv("KMS_KEY_ARN", key_arn)
        monkeypatch.setenv("DATA_ORIGIN", "live")
        monkeypatch.setenv(
            "TARGET_ACCOUNTS_JSON",
            json.dumps([{"account_id": local_acct, "role_arn": None}]),
        )

        res = handler.lambda_handler(
            {},
            _Context("run-vanish"),
            now_fn=lambda: datetime(2026, 12, 15, 0, 15, 0, tzinfo=UTC),
            clients={"iam": iam, "sts": sts, "s3": boto3.client("s3", region_name="us-east-1")},
        )
        assert res["accounts"] == {local_acct: 2}  # root + steady only
        body = (
            boto3.client("s3", region_name="us-east-1")
            .get_object(Bucket=bucket, Key=res["key"])["Body"]
            .read()
        )
        records = [json.loads(line) for line in gzip.decompress(body).decode("utf-8").splitlines()]
        keys = {r["principal_key"] for r in records if r["record_type"] == "principal"}
        assert keys == {f"root:{local_acct}", f"arn:aws:iam::{local_acct}:user/steady"}


def test_failure_in_cross_account_writes_no_s3_object_and_alerts_ops(monkeypatch):
    with mock_aws():
        bucket, key_arn, topic_arn = _create_bucket_and_topic()
        sts = boto3.client("sts", region_name="us-east-1")
        local_acct = sts.get_caller_identity()["Account"]
        s3 = boto3.client("s3", region_name="us-east-1")
        sns = boto3.client("sns", region_name="us-east-1")
        sqs = boto3.client("sqs", region_name="us-east-1")
        q_url = sqs.create_queue(QueueName="ops-capture")["QueueUrl"]
        q_arn = sqs.get_queue_attributes(QueueUrl=q_url, AttributeNames=["QueueArn"])["Attributes"][
            "QueueArn"
        ]
        sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=q_arn)

        class _FailingSts:
            def get_caller_identity(self):
                return {"Account": local_acct}

            def assume_role(self, **kwargs):
                raise ClientError(
                    {"Error": {"Code": "AccessDenied", "Message": "Access denied"}},
                    "AssumeRole",
                )

        monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
        monkeypatch.setenv("RAW_BUCKET", bucket)
        monkeypatch.setenv("KMS_KEY_ARN", key_arn)
        monkeypatch.setenv("OPS_TOPIC_ARN", topic_arn)
        monkeypatch.setenv(
            "TARGET_ACCOUNTS_JSON",
            json.dumps(
                [
                    {"account_id": local_acct, "role_arn": None},
                    {
                        "account_id": "222222222222",
                        "role_arn": "arn:aws:iam::222222222222:role/sec-iam-snapshot-read",
                    },
                ]
            ),
        )

        with pytest.raises(ClientError):
            handler.lambda_handler(
                {},
                _Context("fail-run"),
                now_fn=lambda: datetime(2026, 12, 15, 0, 15, 0, tzinfo=UTC),
                clients={
                    "s3": s3,
                    "sts": _FailingSts(),
                    "iam": boto3.client("iam", region_name="us-east-1"),
                    "sns": sns,
                },
            )

        assert "Contents" not in s3.list_objects_v2(Bucket=bucket)
        msgs = sqs.receive_message(QueueUrl=q_url, MaxNumberOfMessages=1)["Messages"]
        payload = json.loads(json.loads(msgs[0]["Body"])["Message"])
        assert payload == {
            "account_id": "222222222222",
            "error": "AccessDenied",
            "job": "iam_snapshot",
            "run_id": "fail-run",
            "stage": "assume_or_verify_account",
        }


def test_local_account_mismatch_rejected(monkeypatch):
    with mock_aws():
        bucket, key_arn, _ = _create_bucket_and_topic()
        s3 = boto3.client("s3", region_name="us-east-1")
        monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
        monkeypatch.setenv("RAW_BUCKET", bucket)
        monkeypatch.setenv("KMS_KEY_ARN", key_arn)
        monkeypatch.setenv(
            "TARGET_ACCOUNTS_JSON",
            json.dumps([{"account_id": "999999999999", "role_arn": None}]),
        )
        with pytest.raises(ValueError, match="does not match target 999999999999"):
            handler.lambda_handler({}, _Context("bad-acct"))
        assert "Contents" not in s3.list_objects_v2(Bucket=bucket)


def test_permissions_boundary_extracted_for_users_and_roles():
    # Moto omits PermissionsBoundary from get_account_authorization_details,
    # so prove extraction explicitly against the AWS response shape.
    class _Paginator:
        def __init__(self, pages):
            self._pages = pages

        def paginate(self, **_kwargs):
            return self._pages

    class _StubIam:
        class exceptions:
            class NoSuchEntityException(Exception):
                pass

        def get_account_summary(self):
            return {"SummaryMap": {"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 0}}

        def get_login_profile(self, **_kwargs):
            raise self.exceptions.NoSuchEntityException()

        def get_paginator(self, op):
            if op == "get_account_authorization_details":
                return _Paginator(
                    [
                        {
                            "UserDetailList": [
                                {
                                    "Arn": "arn:aws:iam::111111111111:user/u1",
                                    "UserId": "AIDA1",
                                    "UserName": "u1",
                                    "Path": "/",
                                    "CreateDate": datetime(2026, 12, 1, tzinfo=UTC),
                                    "GroupList": [],
                                    "AttachedManagedPolicies": [],
                                    "UserPolicyList": [],
                                    "PermissionsBoundary": {
                                        "PermissionsBoundaryType": "Policy",
                                        "PermissionsBoundaryArn": (
                                            "arn:aws:iam::111111111111:policy/UBound"
                                        ),
                                    },
                                }
                            ],
                            "RoleDetailList": [
                                {
                                    "Arn": "arn:aws:iam::111111111111:role/r1",
                                    "RoleId": "AROA1",
                                    "RoleName": "r1",
                                    "Path": "/",
                                    "CreateDate": datetime(2026, 12, 1, tzinfo=UTC),
                                    "AttachedManagedPolicies": [],
                                    "RolePolicyList": [],
                                    "PermissionsBoundary": {
                                        "PermissionsBoundaryType": "Policy",
                                        "PermissionsBoundaryArn": (
                                            "arn:aws:iam::111111111111:policy/RBound"
                                        ),
                                    },
                                }
                            ],
                            "GroupDetailList": [],
                        }
                    ]
                )
            return _Paginator([{}])

    records = handler._collect_account_records(
        _StubIam(),
        account_id="111111111111",
        snapshot_at="2026-12-15T00:15:00Z",
        snapshot_run_id="boundary-test",
        data_origin="live",
    )
    by_key = {r["principal_key"]: r for r in records if r["record_type"] == "principal"}
    assert (
        by_key["arn:aws:iam::111111111111:user/u1"]["permissions_boundary_arn"]
        == "arn:aws:iam::111111111111:policy/UBound"
    )
    assert (
        by_key["arn:aws:iam::111111111111:role/r1"]["permissions_boundary_arn"]
        == "arn:aws:iam::111111111111:policy/RBound"
    )


def test_botocore_error_in_ops_alert_does_not_mask_original_failure(monkeypatch):
    class _BrokenSns:
        def publish(self, **_kwargs):
            raise BotoCoreError()

    with mock_aws():
        bucket, key_arn, topic_arn = _create_bucket_and_topic()
        monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
        monkeypatch.setenv("RAW_BUCKET", bucket)
        monkeypatch.setenv("KMS_KEY_ARN", key_arn)
        monkeypatch.setenv("OPS_TOPIC_ARN", topic_arn)
        monkeypatch.setenv(
            "TARGET_ACCOUNTS_JSON",
            json.dumps([{"account_id": "999999999999", "role_arn": None}]),
        )
        # Original ValueError must still propagate even if SNS raises BotoCoreError.
        with pytest.raises(ValueError, match="does not match target 999999999999"):
            handler.lambda_handler(
                {},
                _Context("alert-botocore-fail"),
                clients={
                    "s3": boto3.client("s3", region_name="us-east-1"),
                    "sts": boto3.client("sts", region_name="us-east-1"),
                    "iam": boto3.client("iam", region_name="us-east-1"),
                    "sns": _BrokenSns(),
                },
            )


def test_iam_snapshot_cli_forwards_profile_and_region():
    seen_commands = []

    class _ProcResult:
        def __init__(self, stdout: str) -> None:
            self.stdout = stdout

    def _fake_run(cmd, **_kwargs):
        seen_commands.append(cmd)
        if cmd[0] == "terraform":
            return _ProcResult("sec-live-iam-snapshot\n")
        Path(cmd[-1]).write_text('{"total_principals": 5}')
        return _ProcResult('{"StatusCode": 200}')

    rc = iam_snapshot_cli.invoke(
        "security-live", profile="sec-security-admin", region="us-east-1", run=_fake_run
    )
    assert rc == 0
    assert seen_commands[0][:3] == [
        "terraform",
        f"-chdir={ROOT / 'infra/envs/security-live'}",
        "output",
    ]
    invoke_cmd = seen_commands[1]
    assert "--region" in invoke_cmd and invoke_cmd[invoke_cmd.index("--region") + 1] == "us-east-1"
    assert "--profile" in invoke_cmd
    assert invoke_cmd[invoke_cmd.index("--profile") + 1] == "sec-security-admin"

    with pytest.raises(ValueError, match="ENV=security-live"):
        iam_snapshot_cli.invoke("security-replay", run=_fake_run)
