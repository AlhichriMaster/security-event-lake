"""Repository-wide Terraform conventions (docs/plan.md 4.2, 9.3, overview cost guardrails)."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TF_FILES = [p for p in (ROOT / "infra").rglob("*.tf") if ".terraform" not in p.parts]


def blocks(resource_type):
    """Map 'dir:name' -> body for every resource of a type (resources end at column 0)."""
    found = {}
    for path in TF_FILES:
        for name, body in re.findall(
            rf'^resource "{resource_type}" "([^"]+)" {{\n(.*?)^}}',
            path.read_text(),
            flags=re.MULTILINE | re.DOTALL,
        ):
            found[f"{path.parent.relative_to(ROOT)}:{name}"] = body
    return found


def bucket_refs(resource_type):
    """The aws_s3_bucket names referenced by a bucket sub-resource type, per directory."""
    refs = set()
    for key, body in blocks(resource_type).items():
        directory = key.split(":")[0]
        match = re.search(r"bucket\s*=\s*aws_s3_bucket\.([A-Za-z0-9_]+)\.id", body)
        assert match, f"{resource_type} {key} must reference an aws_s3_bucket in its module"
        refs.add(f"{directory}:{match[1]}")
    return refs


def test_every_bucket_is_private_encrypted_and_tls_only():
    buckets = set(blocks("aws_s3_bucket"))
    assert buckets, "expected at least one bucket"
    for sub in [
        "aws_s3_bucket_public_access_block",
        "aws_s3_bucket_server_side_encryption_configuration",
        "aws_s3_bucket_ownership_controls",
        "aws_s3_bucket_policy",
    ]:
        missing = buckets - bucket_refs(sub)
        assert not missing, f"buckets without {sub}: {sorted(missing)}"
    for key in buckets:
        directory = (ROOT / key.split(":")[0]).glob("*.tf")
        text = "\n".join(p.read_text() for p in directory)
        assert '"aws:SecureTransport"' in text, f"{key}: no TLS-only bucket policy"


def test_public_access_fully_blocked():
    for key, body in blocks("aws_s3_bucket_public_access_block").items():
        for setting in [
            "block_public_acls",
            "block_public_policy",
            "ignore_public_acls",
            "restrict_public_buckets",
        ]:
            assert re.search(rf"{setting}\s*=\s*true", body), f"{key}: {setting} not true"


def test_athena_workgroups_enforce_scan_limits_and_kms():
    workgroups = blocks("aws_athena_workgroup")
    assert workgroups
    for key, body in workgroups.items():
        assert re.search(r"enforce_workgroup_configuration\s*=\s*true", body), key
        assert "bytes_scanned_cutoff_per_query" in body, key
        assert re.search(r'encryption_option\s*=\s*"SSE_KMS"', body), key


def test_kms_keys_rotate():
    for key, body in blocks("aws_kms_key").items():
        assert re.search(r"enable_key_rotation\s*=\s*true", body), key


def test_no_email_addresses_committed():
    pattern = re.compile(r"[A-Za-z0-9._%+-]+@(?!example\.com)[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
    tracked = [*TF_FILES, *(ROOT / "infra").rglob("*.example")]
    for path in tracked:
        if ".terraform" in path.parts:
            continue
        assert not pattern.search(path.read_text()), f"real email address in {path}"


def test_iceberg_glue_schemas_use_the_api_format():
    """Glue's Iceberg input needs JSON-encoded field types and a struct schema.

    terraform validate accepts both mistakes; only CreateTable rejects them (#6).
    """
    for key, body in blocks("aws_glue_catalog_table").items():
        if "iceberg_table_input" not in body:
            continue
        assert re.search(r'schema\s*{\s*schema_id\s*=\s*\d+\s*type\s*=\s*"struct"', body), key
        types = re.findall(r"^\s+type\s*=\s*(.+)$", body, flags=re.MULTILINE)
        field_types = [t for t in types if t.strip() != '"struct"']
        assert field_types, key
        for t in field_types:
            assert t.strip().startswith("jsonencode("), f"{key}: field type {t.strip()}"
