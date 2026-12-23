"""Host-only capture CLI (`make capture`) wrapping `tools.capture.collect`.

Collects CloudTrail records for the Stratus runner role within a UTC window into
`captures/<name>/` alongside a `manifest.json` describing the technique and
expected rules for `make replay`.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

from tools.capture import collect, sanitize

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CAPTURES_ROOT = ROOT / "captures"
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
RULE_ID_RE = re.compile(r"^[a-z][a-z0-9_]{1,62}$")
ORG_RE = re.compile(r"^o-[a-z0-9]{10,32}$")
ACCOUNT_RE = re.compile(r"^[0-9]{12}$")
BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")


def validate_slug(value, label="NAME"):
    if not isinstance(value, str) or not SLUG_RE.fullmatch(value):
        raise ValueError(f"{label} must match ^[a-z0-9][a-z0-9._-]{{0,63}}$ (got {value!r})")
    return value


def parse_expected(value):
    if not value or not value.strip():
        return []
    rules = []
    for raw in value.split(","):
        rule_id = raw.strip()
        if not RULE_ID_RE.fullmatch(rule_id):
            raise ValueError(f"Invalid rule id in EXPECTED: {rule_id!r}")
        rules.append(rule_id)
    return sorted(set(rules))


def terraform_output(env, name, run=subprocess.run):
    result = run(  # noqa: S603 -- fixed executable, validated env and output name
        ["terraform", f"-chdir={ROOT / 'infra/envs' / env}", "output", "-raw", name],
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()


def discover_organization_id(bucket, run=subprocess.run):
    result = run(  # noqa: S603 -- fixed executable and structured arguments
        [
            "aws",
            "--region",
            collect.REGION,
            "--no-cli-pager",
            "s3api",
            "list-objects-v2",
            "--bucket",
            bucket,
            "--prefix",
            "cloudtrail/AWSLogs/",
            "--delimiter",
            "/",
            "--no-paginate",
            "--output",
            "json",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    payload = json.loads(result.stdout or "{}")
    orgs = []
    for entry in payload.get("CommonPrefixes", []):
        prefix = entry.get("Prefix", "").rstrip("/")
        candidate = prefix.rsplit("/", 1)[-1]
        if ORG_RE.fullmatch(candidate):
            orgs.append(candidate)
    orgs = sorted(set(orgs))
    if len(orgs) != 1:
        raise ValueError(
            "Pass --organization-id / ORG_ID (could not determine a single organization "
            f"prefix in s3://{bucket}/cloudtrail/AWSLogs/)"
        )
    return orgs[0]


def resolve_source(
    *, bucket="", organization_id="", account_id="", role_name="", run=subprocess.run
):
    resolved_bucket = bucket or terraform_output("security-live", "raw_bucket", run=run)
    if not BUCKET_RE.fullmatch(resolved_bucket):
        raise ValueError(f"Invalid raw bucket name: {resolved_bucket!r}")

    resolved_account = account_id
    arn_role = ""
    if not resolved_account:
        role_arn = terraform_output("sandbox", "stratus_runner_role_arn", run=run)
        parts = role_arn.split(":")
        resolved_account = parts[4] if len(parts) >= 6 else ""
        if ":role/" in role_arn:
            arn_role = role_arn.split(":role/", 1)[1].rsplit("/", 1)[-1]
    if not ACCOUNT_RE.fullmatch(resolved_account):
        raise ValueError(f"Invalid 12-digit account id: {resolved_account!r}")

    resolved_org = organization_id or discover_organization_id(resolved_bucket, run=run)
    if not ORG_RE.fullmatch(resolved_org):
        raise ValueError(f"Invalid organization id: {resolved_org!r}")

    resolved_role = role_name or arn_role or "sec-stratus-runner"
    return resolved_bucket, resolved_org, resolved_account, resolved_role


def capture(
    *,
    name,
    start,
    end,
    technique="",
    expected="",
    bucket="",
    organization_id="",
    account_id="",
    role_name="",
    session_prefix="stratus-",
    listing_slack_minutes=60,
    force=False,
    mapping=None,
    out=None,
    follow_assumed_roles=True,
    captures_root=DEFAULT_CAPTURES_ROOT,
    run=subprocess.run,
    collect_fn=collect.collect,
    now=None,
):
    validate_slug(name, "NAME")
    start_dt, end_dt = collect.utc_time(start), collect.utc_time(end)
    if start_dt > end_dt:
        raise ValueError("START must not be after END")
    expected_rules = parse_expected(expected)
    out_dir = (Path(out) if out else Path(captures_root) / name).resolve()
    root = DEFAULT_CAPTURES_ROOT.resolve()
    in_captures = out_dir.is_relative_to(root)
    if (
        in_captures
        and not mapping
        and not any(part.endswith("-private") for part in out_dir.relative_to(root).parts)
    ):
        raise ValueError("Use --mapping for captures/ or --out <private path> for raw records")
    if not force and any((out_dir / fname).exists() for fname in ("manifest.json", "records.json")):
        raise ValueError(
            f"Capture {name!r} already exists in {out_dir}; pass --force or FORCE=1 to overwrite"
        )
    resolved_bucket, resolved_org, resolved_account, resolved_role = resolve_source(
        bucket=bucket,
        organization_id=organization_id,
        account_id=account_id,
        role_name=role_name,
        run=run,
    )
    collect_args = SimpleNamespace(
        bucket=resolved_bucket,
        organization_id=resolved_org,
        account_id=resolved_account,
        start=start,
        end=end,
        role_name=resolved_role,
        session_prefix=session_prefix,
        listing_slack_minutes=listing_slack_minutes,
        out=out_dir,
        follow_assumed_roles=follow_assumed_roles,
    )

    def collect_manifest():
        record_count = collect_fn(collect_args)
        captured_at = (
            (now or (lambda: datetime.now(UTC)))().astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        )
        return {
            "name": name,
            "technique": technique,
            "expected_rules": expected_rules,
            "start": start,
            "end": end,
            "record_count": record_count,
            "role_name": resolved_role,
            "session_prefix": session_prefix,
            "captured_at": captured_at,
        }

    if mapping or in_captures:
        private = json.loads(Path(mapping).read_text(encoding="utf-8")) if mapping else None
        if mapping and not isinstance(private, dict):
            raise ValueError("Mapping must be a JSON object")
        out_dir.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=out_dir.parent, suffix="-private") as temp:
            collect_args.out = Path(temp)
            manifest = collect_manifest()
            records = Path(temp) / "records.json"
            if private is not None:
                original = json.loads(records.read_text(encoding="utf-8"))
                cleaned = sanitize.sanitise(original, private)
                sanitize.check_preservation(original, cleaned)
                sanitize.check_privacy(cleaned, private["replace"])
                records.write_text(json.dumps(cleaned, indent=2) + "\n", encoding="utf-8")
            sanitize.check_privacy(manifest, private["replace"] if private is not None else ())
            metadata = Path(temp) / "manifest.json"
            metadata.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
            out_dir.mkdir(parents=True, exist_ok=True)
            delivery = Path(temp) / "delivery.json"
            if private is None and delivery.exists():
                delivery.replace(out_dir / "delivery.json")
            else:
                (out_dir / "delivery.json").unlink(missing_ok=True)
            records.replace(out_dir / "records.json")
            metadata.replace(out_dir / "manifest.json")
    else:
        manifest = collect_manifest()
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "manifest.json").write_text(
            json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
        )
    print(json.dumps(manifest, sort_keys=True))
    return 0


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default=os.environ.get("OUT"), help="Exact output directory")
    parser.add_argument("--mapping", default=os.environ.get("MAPPING"))
    parser.add_argument(
        "--no-follow-assumed-roles", dest="follow_assumed_roles", action="store_false", default=True
    )
    parser.add_argument("--name", default=os.environ.get("NAME", ""))
    parser.add_argument("--start", default=os.environ.get("START", ""))
    parser.add_argument("--end", default=os.environ.get("END", ""))
    parser.add_argument("--technique", default=os.environ.get("TECHNIQUE", ""))
    parser.add_argument("--expected", default=os.environ.get("EXPECTED", ""))
    parser.add_argument("--bucket", default=os.environ.get("BUCKET", ""))
    parser.add_argument("--organization-id", default=os.environ.get("ORG_ID", ""))
    parser.add_argument("--account-id", default=os.environ.get("ACCOUNT_ID", ""))
    parser.add_argument("--role-name", default="")
    parser.add_argument("--session-prefix", default="stratus-")
    parser.add_argument("--listing-slack-minutes", type=int, default=60)
    parser.add_argument(
        "--force",
        action="store_true",
        default=os.environ.get("FORCE", "") in {"1", "true", "TRUE", "yes"},
    )
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        if not args.name or not args.start or not args.end:
            raise ValueError("NAME, START, and END are required")
        return capture(
            name=args.name,
            start=args.start,
            end=args.end,
            technique=args.technique,
            expected=args.expected,
            bucket=args.bucket,
            organization_id=args.organization_id,
            account_id=args.account_id,
            role_name=args.role_name,
            session_prefix=args.session_prefix,
            listing_slack_minutes=args.listing_slack_minutes,
            force=args.force,
            mapping=args.mapping,
            out=args.out,
            follow_assumed_roles=args.follow_assumed_roles,
        )
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        EOFError,
        RuntimeError,
        json.JSONDecodeError,
        subprocess.CalledProcessError,
    ) as exc:
        print(f"capture failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
