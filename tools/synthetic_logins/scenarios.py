"""Deterministic CloudTrail ConsoleLogin scenario builders for impossible travel & brute force."""

from __future__ import annotations

import hashlib
import ipaddress
import re
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

DEFAULT_ACCOUNT_ID = "111111111111"
DEFAULT_REGION = "us-east-1"
HIDDEN_USER = "HIDDEN_DUE_TO_SECURITY_REASONS"
USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
VALID_STAGES = frozenset({"1", "2", "all"})
VALID_PRINCIPAL_TYPES = frozenset({"IAMUser", "AssumedRole"})
SLOT_COUNT = 20
RUN_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
ACCOUNT_RE = re.compile(r"^[0-9]{12}$")


@dataclass(frozen=True)
class ScenarioSpec:
    name: str
    rule: str
    description: str
    multi_stage: bool
    builder: Callable[..., list[dict[str, Any]]]


def parse_utc(value: str | datetime) -> datetime:
    """Parse an explicit-timezone ISO-8601 string or aware datetime in UTC."""
    if isinstance(value, datetime):
        if value.tzinfo is None:
            raise ValueError("datetime must be timezone-aware")
        return value.astimezone(UTC).replace(microsecond=0)
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Timestamp must be a non-empty ISO-8601 string")
    parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError(f"Timestamp must include explicit timezone: {value!r}")
    return parsed.astimezone(UTC).replace(microsecond=0)


def _validate_ip(raw_ip: str) -> str:
    return str(ipaddress.ip_address(raw_ip))


def _principal_id(prefix: str, account_id: str, label: str) -> str:
    digest = uuid.uuid5(uuid.NAMESPACE_URL, f"{prefix}:{account_id}:{label}").hex.upper()
    return f"{prefix}{digest[:17]}"


def build_console_login(
    *,
    scenario: str,
    seq: int,
    event_time: datetime,
    source_ip: str,
    outcome: str,
    user_name: str = "synth-user",
    principal_type: str = "IAMUser",
    session_name: str | None = None,
    account_id: str = DEFAULT_ACCOUNT_ID,
    region: str = DEFAULT_REGION,
    mfa_used: str = "Yes",
    run_id: str = "synthetic",
) -> dict[str, Any]:
    """Construct one CloudTrail v1.09 ConsoleLogin event matching ingestion/normaliser."""
    if outcome not in {"Success", "Failure"}:
        raise ValueError(f"outcome must be 'Success' or 'Failure', got {outcome!r}")
    if mfa_used not in {"Yes", "No"}:
        raise ValueError(f"mfa_used must be 'Yes' or 'No', got {mfa_used!r}")
    if principal_type not in VALID_PRINCIPAL_TYPES:
        raise ValueError(f"Unsupported principal_type: {principal_type!r}")
    if not ACCOUNT_RE.fullmatch(account_id):
        raise ValueError(f"Invalid 12-digit account_id: {account_id!r}")
    if not user_name:
        raise ValueError("user_name must be non-empty")

    utc_time = parse_utc(event_time)
    canon_ip = _validate_ip(source_ip)

    if principal_type == "AssumedRole":
        if user_name == HIDDEN_USER:
            raise ValueError("AssumedRole cannot use HIDDEN_USER")
        effective_session = session_name or f"synth-{seq}"
        role_id = _principal_id("AROA", account_id, user_name)
        role_arn = f"arn:aws:iam::{account_id}:role/{user_name}"
        identity: dict[str, Any] = {
            "type": "AssumedRole",
            "principalId": f"{role_id}:{effective_session}",
            "arn": f"arn:aws:sts::{account_id}:assumed-role/{user_name}/{effective_session}",
            "accountId": account_id,
            "sessionContext": {
                "sessionIssuer": {
                    "type": "Role",
                    "principalId": role_id,
                    "arn": role_arn,
                    "accountId": account_id,
                    "userName": user_name,
                },
                "attributes": {
                    "creationDate": utc_time.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "mfaAuthenticated": "true" if mfa_used == "Yes" else "false",
                },
            },
        }
    elif user_name == HIDDEN_USER:
        identity = {
            "type": "IAMUser",
            "accountId": account_id,
            "userName": HIDDEN_USER,
        }
    else:
        identity = {
            "type": "IAMUser",
            "principalId": _principal_id("AIDA", account_id, user_name),
            "arn": f"arn:aws:iam::{account_id}:user/{user_name}",
            "accountId": account_id,
            "userName": user_name,
        }

    event_time_str = utc_time.strftime("%Y-%m-%dT%H:%M:%SZ")
    uid_key = (
        f"sec-replay:synthetic-login:{run_id}:{scenario}:{seq}:{event_time_str}:"
        f"{canon_ip}:{account_id}:{region}:{principal_type}:{user_name}:"
        f"{session_name or ''}:{outcome}:{mfa_used}"
    )
    event_id = str(uuid.uuid5(uuid.NAMESPACE_URL, uid_key))
    record: dict[str, Any] = {
        "eventVersion": "1.09",
        "userIdentity": identity,
        "eventTime": event_time_str,
        "eventSource": "signin.amazonaws.com",
        "eventName": "ConsoleLogin",
        "awsRegion": region,
        "sourceIPAddress": canon_ip,
        "userAgent": USER_AGENT,
        "requestParameters": None,
        "responseElements": {"ConsoleLogin": outcome},
        "additionalEventData": {
            "LoginTo": f"https://console.aws.amazon.com/console/home?region={region}",
            "MobileVersion": "No",
            "MFAUsed": mfa_used,
        },
        "eventID": event_id,
        "readOnly": False,
        "eventType": "AwsConsoleSignIn",
        "managementEvent": True,
        "recipientAccountId": account_id,
        "eventCategory": "Management",
    }
    if outcome == "Failure":
        record["errorMessage"] = "Failed authentication"
    return record


def _run_tag(run_id: str) -> str:
    return hashlib.sha256(run_id.encode("utf-8")).hexdigest()[:16]


def _resolve_ip_slot(run_id: str, ip_slot: int | None = None) -> int:
    if ip_slot is not None:
        if not 0 <= ip_slot < SLOT_COUNT:
            raise ValueError(f"ip_slot must be in 0..{SLOT_COUNT - 1}, got {ip_slot!r}")
        return ip_slot
    return int(hashlib.sha256(run_id.encode("utf-8")).hexdigest()[:8], 16) % SLOT_COUNT


def _bf_ip(run_id: str, offset: int, *, ip_slot: int | None = None) -> str:
    # 20 disjoint 5-IP slots in 192.0.2.0/25 (.1..100), leaving .128/25 for Ithaca midpoint.
    slot = _resolve_ip_slot(run_id, ip_slot)
    host = 1 + slot * 5 + offset
    return f"192.0.2.{host}"


def _user_burst_ips(run_id: str, *, ip_slot: int | None = None) -> list[str]:
    # 20 disjoint 10-IP slots in 198.51.100.41..240, avoiding travel endpoints (.10..40).
    slot = _resolve_ip_slot(run_id, ip_slot)
    base = 41 + slot * 10
    return [f"198.51.100.{base + idx}" for idx in range(10)]


def _travel_fires(
    *,
    base_time: datetime,
    ip_a: str | None,
    ip_b: str | None,
    ip_mid: str | None,
    account_id: str,
    region: str,
    run_id: str,
    stage: str,
    ip_slot: int | None = None,
) -> list[dict[str, Any]]:
    del ip_mid, stage, ip_slot
    user = f"synth-travel-fires-{_run_tag(run_id)}"
    return [
        build_console_login(
            scenario="impossible_travel_fires",
            seq=1,
            event_time=base_time - timedelta(minutes=30),
            source_ip=ip_a or "198.51.100.10",
            outcome="Success",
            user_name=user,
            account_id=account_id,
            region=region,
            run_id=run_id,
        ),
        build_console_login(
            scenario="impossible_travel_fires",
            seq=2,
            event_time=base_time,
            source_ip=ip_b or "203.0.113.10",
            outcome="Success",
            user_name=user,
            account_id=account_id,
            region=region,
            run_id=run_id,
        ),
    ]


def _travel_quiet(
    *,
    base_time: datetime,
    ip_a: str | None,
    ip_b: str | None,
    ip_mid: str | None,
    account_id: str,
    region: str,
    run_id: str,
    stage: str,
    ip_slot: int | None = None,
) -> list[dict[str, Any]]:
    del ip_mid, stage, ip_slot
    user = f"synth-travel-quiet-{_run_tag(run_id)}"
    return [
        build_console_login(
            scenario="impossible_travel_quiet",
            seq=1,
            event_time=base_time - timedelta(minutes=60),
            source_ip=ip_a or "198.51.100.20",
            outcome="Success",
            user_name=user,
            account_id=account_id,
            region=region,
            run_id=run_id,
        ),
        build_console_login(
            scenario="impossible_travel_quiet",
            seq=2,
            event_time=base_time,
            source_ip=ip_b or "203.0.113.20",
            outcome="Success",
            user_name=user,
            account_id=account_id,
            region=region,
            run_id=run_id,
        ),
    ]


def _travel_equal_timestamps(
    *,
    base_time: datetime,
    ip_a: str | None,
    ip_b: str | None,
    ip_mid: str | None,
    account_id: str,
    region: str,
    run_id: str,
    stage: str,
    ip_slot: int | None = None,
) -> list[dict[str, Any]]:
    del ip_mid, stage, ip_slot
    user = f"synth-travel-equal-{_run_tag(run_id)}"
    return [
        build_console_login(
            scenario="impossible_travel_equal_timestamps",
            seq=1,
            event_time=base_time,
            source_ip=ip_a or "198.51.100.30",
            outcome="Success",
            user_name=user,
            account_id=account_id,
            region=region,
            run_id=run_id,
        ),
        build_console_login(
            scenario="impossible_travel_equal_timestamps",
            seq=2,
            event_time=base_time,
            source_ip=ip_b or "203.0.113.30",
            outcome="Success",
            user_name=user,
            account_id=account_id,
            region=region,
            run_id=run_id,
        ),
    ]


def _travel_assumed_role(
    *,
    base_time: datetime,
    ip_a: str | None,
    ip_b: str | None,
    ip_mid: str | None,
    account_id: str,
    region: str,
    run_id: str,
    stage: str,
    ip_slot: int | None = None,
) -> list[dict[str, Any]]:
    del ip_mid, stage, ip_slot
    role = f"synth-travel-role-{_run_tag(run_id)}"
    return [
        build_console_login(
            scenario="impossible_travel_assumed_role",
            seq=1,
            event_time=base_time - timedelta(minutes=25),
            source_ip=ip_a or "198.51.100.35",
            outcome="Success",
            user_name=role,
            principal_type="AssumedRole",
            session_name="console-nyc",
            account_id=account_id,
            region=region,
            run_id=run_id,
        ),
        build_console_login(
            scenario="impossible_travel_assumed_role",
            seq=2,
            event_time=base_time,
            source_ip=ip_b or "203.0.113.35",
            outcome="Success",
            user_name=role,
            principal_type="AssumedRole",
            session_name="console-yyz",
            account_id=account_id,
            region=region,
            run_id=run_id,
        ),
    ]


def _travel_late_intermediate(
    *,
    base_time: datetime,
    ip_a: str | None,
    ip_b: str | None,
    ip_mid: str | None,
    account_id: str,
    region: str,
    run_id: str,
    stage: str,
    ip_slot: int | None = None,
) -> list[dict[str, Any]]:
    del ip_slot
    first_ip = ip_a or "198.51.100.40"
    second_ip = ip_b or "203.0.113.40"
    mid_ip = ip_mid or "192.0.2.200"
    user = f"synth-travel-retract-{_run_tag(run_id)}"
    stage_one = [
        build_console_login(
            scenario="impossible_travel_late_intermediate",
            seq=1,
            event_time=base_time - timedelta(minutes=30),
            source_ip=first_ip,
            outcome="Success",
            user_name=user,
            account_id=account_id,
            region=region,
            run_id=run_id,
        ),
        build_console_login(
            scenario="impossible_travel_late_intermediate",
            seq=2,
            event_time=base_time,
            source_ip=second_ip,
            outcome="Success",
            user_name=user,
            account_id=account_id,
            region=region,
            run_id=run_id,
        ),
    ]
    stage_two = [
        build_console_login(
            scenario="impossible_travel_late_intermediate",
            seq=3,
            event_time=base_time - timedelta(minutes=15),
            source_ip=mid_ip,
            outcome="Success",
            user_name=user,
            account_id=account_id,
            region=region,
            run_id=run_id,
        ),
    ]
    if stage == "1":
        return stage_one
    if stage == "2":
        return stage_two
    return [*stage_one, *stage_two]


def _travel_ipv6(
    *,
    base_time: datetime,
    ip_a: str | None,
    ip_b: str | None,
    ip_mid: str | None,
    account_id: str,
    region: str,
    run_id: str,
    stage: str,
    ip_slot: int | None = None,
) -> list[dict[str, Any]]:
    del ip_mid, stage, ip_slot
    user = f"synth-travel-ipv6-{_run_tag(run_id)}"
    return [
        build_console_login(
            scenario="impossible_travel_ipv6",
            seq=1,
            event_time=base_time - timedelta(minutes=15),
            source_ip=ip_a or "2001:db8::10",
            outcome="Success",
            user_name=user,
            account_id=account_id,
            region=region,
            run_id=run_id,
        ),
        build_console_login(
            scenario="impossible_travel_ipv6",
            seq=2,
            event_time=base_time,
            source_ip=ip_b or "203.0.113.50",
            outcome="Success",
            user_name=user,
            account_id=account_id,
            region=region,
            run_id=run_id,
        ),
    ]


def _brute_force_ip_burst(
    *,
    base_time: datetime,
    ip_a: str | None,
    ip_b: str | None,
    ip_mid: str | None,
    account_id: str,
    region: str,
    run_id: str,
    stage: str,
    ip_slot: int | None = None,
) -> list[dict[str, Any]]:
    del ip_b, ip_mid, stage
    source_ip = ip_a or _bf_ip(run_id, 0, ip_slot=ip_slot)
    user = f"synth-bf-ip-{_run_tag(run_id)}"
    start = base_time - timedelta(seconds=135)
    return [
        build_console_login(
            scenario="brute_force_ip_burst",
            seq=idx + 1,
            event_time=start + timedelta(seconds=idx * 15),
            source_ip=source_ip,
            outcome="Failure",
            user_name=user,
            account_id=account_id,
            region=region,
            mfa_used="No",
            run_id=run_id,
        )
        for idx in range(10)
    ]


def _brute_force_ip_escalation(
    *,
    base_time: datetime,
    ip_a: str | None,
    ip_b: str | None,
    ip_mid: str | None,
    account_id: str,
    region: str,
    run_id: str,
    stage: str,
    ip_slot: int | None = None,
) -> list[dict[str, Any]]:
    del ip_b, ip_mid
    source_ip = ip_a or _bf_ip(run_id, 1, ip_slot=ip_slot)
    user = f"synth-bf-escalate-{_run_tag(run_id)}"
    start = base_time - timedelta(seconds=150)
    failures = [
        build_console_login(
            scenario="brute_force_ip_escalation",
            seq=idx + 1,
            event_time=start + timedelta(seconds=idx * 10),
            source_ip=source_ip,
            outcome="Failure",
            user_name=user,
            account_id=account_id,
            region=region,
            mfa_used="No",
            run_id=run_id,
        )
        for idx in range(10)
    ]
    success = [
        build_console_login(
            scenario="brute_force_ip_escalation",
            seq=11,
            event_time=base_time,
            source_ip=source_ip,
            outcome="Success",
            user_name=user,
            account_id=account_id,
            region=region,
            mfa_used="Yes",
            run_id=run_id,
        )
    ]
    if stage == "1":
        return failures
    if stage == "2":
        return success
    return [*failures, *success]


def _brute_force_user_burst(
    *,
    base_time: datetime,
    ip_a: str | None,
    ip_b: str | None,
    ip_mid: str | None,
    account_id: str,
    region: str,
    run_id: str,
    stage: str,
    ip_slot: int | None = None,
) -> list[dict[str, Any]]:
    del ip_a, ip_b, ip_mid, stage
    user = f"synth-bf-user-{_run_tag(run_id)}"
    ips = _user_burst_ips(run_id, ip_slot=ip_slot)
    start = base_time - timedelta(seconds=135)
    return [
        build_console_login(
            scenario="brute_force_user_burst",
            seq=idx + 1,
            event_time=start + timedelta(seconds=idx * 15),
            source_ip=ips[idx],
            outcome="Failure",
            user_name=user,
            account_id=account_id,
            region=region,
            mfa_used="No",
            run_id=run_id,
        )
        for idx in range(10)
    ]


def _brute_force_hidden_users(
    *,
    base_time: datetime,
    ip_a: str | None,
    ip_b: str | None,
    ip_mid: str | None,
    account_id: str,
    region: str,
    run_id: str,
    stage: str,
    ip_slot: int | None = None,
) -> list[dict[str, Any]]:
    del ip_b, ip_mid, stage
    source_ip = ip_a or _bf_ip(run_id, 2, ip_slot=ip_slot)
    start = base_time - timedelta(seconds=135)
    return [
        build_console_login(
            scenario="brute_force_hidden_users",
            seq=idx + 1,
            event_time=start + timedelta(seconds=idx * 15),
            source_ip=source_ip,
            outcome="Failure",
            user_name=HIDDEN_USER,
            account_id=account_id,
            region=region,
            mfa_used="No",
            run_id=run_id,
        )
        for idx in range(10)
    ]


def _brute_force_shared_ip(
    *,
    base_time: datetime,
    ip_a: str | None,
    ip_b: str | None,
    ip_mid: str | None,
    account_id: str,
    region: str,
    run_id: str,
    stage: str,
    ip_slot: int | None = None,
) -> list[dict[str, Any]]:
    del ip_b, ip_mid, stage
    source_ip = ip_a or _bf_ip(run_id, 3, ip_slot=ip_slot)
    tag = _run_tag(run_id)
    start = base_time - timedelta(seconds=135)
    return [
        build_console_login(
            scenario="brute_force_shared_ip",
            seq=idx + 1,
            event_time=start + timedelta(seconds=idx * 15),
            source_ip=source_ip,
            outcome="Failure",
            user_name=f"synth-shared-{tag}-{idx + 1:02d}",
            account_id=account_id,
            region=region,
            mfa_used="No",
            run_id=run_id,
        )
        for idx in range(10)
    ]


def _brute_force_quiet(
    *,
    base_time: datetime,
    ip_a: str | None,
    ip_b: str | None,
    ip_mid: str | None,
    account_id: str,
    region: str,
    run_id: str,
    stage: str,
    ip_slot: int | None = None,
) -> list[dict[str, Any]]:
    del ip_b, ip_mid, stage
    source_ip = ip_a or _bf_ip(run_id, 4, ip_slot=ip_slot)
    user = f"synth-bf-quiet-{_run_tag(run_id)}"
    start = base_time - timedelta(seconds=120)
    return [
        build_console_login(
            scenario="brute_force_quiet",
            seq=idx + 1,
            event_time=start + timedelta(seconds=idx * 15),
            source_ip=source_ip,
            outcome="Failure",
            user_name=user,
            account_id=account_id,
            region=region,
            mfa_used="No",
            run_id=run_id,
        )
        for idx in range(9)
    ]


def _all_scenarios(
    *,
    base_time: datetime,
    ip_a: str | None,
    ip_b: str | None,
    ip_mid: str | None,
    account_id: str,
    region: str,
    run_id: str,
    stage: str,
    ip_slot: int | None = None,
) -> list[dict[str, Any]]:
    if any(val is not None for val in (ip_a, ip_b, ip_mid)):
        raise ValueError(
            "IP overrides (--ip-a, --ip-b, --ip-mid) are not allowed with scenario='all'"
        )
    records: list[dict[str, Any]] = []
    for name, spec in SCENARIOS.items():
        if name == "all":
            continue
        # Single-stage scenarios belong only to stage="1" or stage="all" for disjoint stages.
        if stage == "2" and not spec.multi_stage:
            continue
        records.extend(
            spec.builder(
                base_time=base_time,
                ip_a=None,
                ip_b=None,
                ip_mid=None,
                account_id=account_id,
                region=region,
                run_id=run_id,
                stage=stage,
                ip_slot=ip_slot,
            )
        )
    records.sort(key=lambda r: (r["eventTime"], r["eventID"]))
    return records


SCENARIOS: dict[str, ScenarioSpec] = {
    "impossible_travel_fires": ScenarioSpec(
        name="impossible_travel_fires",
        rule="impossible_travel",
        description="Two successful logins 30m apart (NYC -> Toronto, 551 km).",
        multi_stage=False,
        builder=_travel_fires,
    ),
    "impossible_travel_quiet": ScenarioSpec(
        name="impossible_travel_quiet",
        rule="impossible_travel",
        description="Two logins 60m apart (NYC -> Toronto, 551 km at 551 km/h <= 900 km/h).",
        multi_stage=False,
        builder=_travel_quiet,
    ),
    "impossible_travel_equal_timestamps": ScenarioSpec(
        name="impossible_travel_equal_timestamps",
        rule="impossible_travel",
        description="Two simultaneous successful logins from distinct IPs at exact time t.",
        multi_stage=False,
        builder=_travel_equal_timestamps,
    ),
    "impossible_travel_assumed_role": ScenarioSpec(
        name="impossible_travel_assumed_role",
        rule="impossible_travel",
        description="AssumedRole sessions resolving to one role across distant networks.",
        multi_stage=False,
        builder=_travel_assumed_role,
    ),
    "impossible_travel_late_intermediate": ScenarioSpec(
        name="impossible_travel_late_intermediate",
        rule="impossible_travel",
        description="Stage 1: t-30m & t (551 km); Stage 2: midpoint t-15m (<500 km retraction).",
        multi_stage=True,
        builder=_travel_late_intermediate,
    ),
    "impossible_travel_ipv6": ScenarioSpec(
        name="impossible_travel_ipv6",
        rule="impossible_travel",
        description="Login pair mixing RFC 3849 IPv6 (2001:db8::10) and IPv4 (D6 skip case).",
        multi_stage=False,
        builder=_travel_ipv6,
    ),
    "brute_force_ip_burst": ScenarioSpec(
        name="brute_force_ip_burst",
        rule="brute_force_burst",
        description="10 failed logins from one IP within 5 minutes (threshold exact).",
        multi_stage=False,
        builder=_brute_force_ip_burst,
    ),
    "brute_force_ip_escalation": ScenarioSpec(
        name="brute_force_ip_escalation",
        rule="brute_force_burst",
        description="Stage 1: 10 failures from one IP; Stage 2: follow-up Success within 30m.",
        multi_stage=True,
        builder=_brute_force_ip_escalation,
    ),
    "brute_force_user_burst": ScenarioSpec(
        name="brute_force_user_burst",
        rule="brute_force_burst",
        description="10 failed logins for one known user spread across 10 distinct IPs.",
        multi_stage=False,
        builder=_brute_force_user_burst,
    ),
    "brute_force_hidden_users": ScenarioSpec(
        name="brute_force_hidden_users",
        rule="brute_force_burst",
        description="10 failed logins from one IP with HIDDEN_DUE_TO_SECURITY_REASONS userName.",
        multi_stage=False,
        builder=_brute_force_hidden_users,
    ),
    "brute_force_shared_ip": ScenarioSpec(
        name="brute_force_shared_ip",
        rule="brute_force_burst",
        description="10 distinct known users each failing once from the same IP.",
        multi_stage=False,
        builder=_brute_force_shared_ip,
    ),
    "brute_force_quiet": ScenarioSpec(
        name="brute_force_quiet",
        rule="brute_force_burst",
        description="9 failed logins from one IP within 5 minutes (threshold minus 1, quiet).",
        multi_stage=False,
        builder=_brute_force_quiet,
    ),
    "all": ScenarioSpec(
        name="all",
        rule="impossible_travel+brute_force_burst",
        description="All impossible-travel and brute-force scenarios combined cleanly.",
        multi_stage=True,
        builder=_all_scenarios,
    ),
}


def generate_scenario(
    scenario: str,
    *,
    base_time: str | datetime | None = None,
    stage: str = "all",
    ip_a: str | None = None,
    ip_b: str | None = None,
    ip_mid: str | None = None,
    account_id: str = DEFAULT_ACCOUNT_ID,
    region: str = DEFAULT_REGION,
    run_id: str | None = None,
    ip_slot: int | None = None,
) -> list[dict[str, Any]]:
    """Generate CloudTrail ConsoleLogin records for a named replay scenario."""
    if scenario not in SCENARIOS:
        available = ", ".join(sorted(SCENARIOS))
        raise ValueError(f"Unknown scenario {scenario!r}; choose one of: {available}")
    spec = SCENARIOS[scenario]
    if stage not in VALID_STAGES:
        raise ValueError(f"Invalid stage {stage!r}; choose 1, 2, or all")
    if stage == "2" and not spec.multi_stage:
        raise ValueError(f"Scenario {scenario!r} has no stage 2 (single-stage scenario)")
    if stage in {"1", "2"} and base_time is None:
        raise ValueError(
            "stage '1' and '2' require explicit --base-time so stages share one event epoch"
        )
    if stage in {"1", "2"} and not run_id:
        raise ValueError(
            "stage '1' and '2' require explicit --run-id so stages share principals and IPs"
        )
    if scenario == "all" and any(val is not None for val in (ip_a, ip_b, ip_mid)):
        raise ValueError(
            "IP overrides (--ip-a, --ip-b, --ip-mid) are not allowed with scenario='all'"
        )

    resolved_run_id = run_id or uuid.uuid4().hex[:12]
    if not RUN_ID_RE.fullmatch(resolved_run_id):
        raise ValueError(f"Invalid run_id: {resolved_run_id!r}")
    _resolve_ip_slot(resolved_run_id, ip_slot)
    resolved_time = (
        parse_utc(base_time)
        if base_time is not None
        else datetime.now(UTC).replace(microsecond=0) - timedelta(minutes=10)
    )
    for override in (ip_a, ip_b, ip_mid):
        if override is not None:
            _validate_ip(override)
    return spec.builder(
        base_time=resolved_time,
        ip_a=ip_a,
        ip_b=ip_b,
        ip_mid=ip_mid,
        account_id=account_id,
        region=region,
        run_id=resolved_run_id,
        stage=stage,
        ip_slot=ip_slot,
    )
