"""Guards the repo conventions from docs/plan.md section 5 until real tests exist."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TF_ENVS = ["bootstrap-state", "management", "security-live", "security-replay", "sandbox"]


def test_expected_top_level_dirs_exist():
    for d in [
        "infra",
        "ingestion",
        "tools",
        "transform",
        "detections",
        "pipeline",
        "orchestration",
        "tests",
        "dashboards",
        "docs",
    ]:
        assert (ROOT / d).is_dir(), d


def test_every_env_pins_its_account():
    for env in TF_ENVS:
        providers = (ROOT / "infra" / "envs" / env / "providers.tf").read_text()
        assert "allowed_account_ids" in providers, env


def test_remote_envs_use_partial_s3_backend():
    for env in TF_ENVS[1:]:
        versions = (ROOT / "infra" / "envs" / env / "versions.tf").read_text()
        assert 'backend "s3" {}' in versions, env
        assert (ROOT / "infra" / "envs" / env / "backend.hcl.example").is_file(), env


def test_no_local_secrets_or_state_tracked():
    ignored = (ROOT / ".gitignore").read_text()
    for pattern in ["*.tfstate", "terraform.tfvars", "backend.hcl", "*.mmdb"]:
        assert pattern in ignored, pattern
