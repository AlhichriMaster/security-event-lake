"""Replay-only synthetic CloudTrail ConsoleLogin generator (#28, docs/plan.md 8.2)."""

from tools.synthetic_logins.generator import (
    REPLAY_ENV,
    SYNTHETIC_GEO_ZONES,
    build_synthetic_geo_datasets,
    generate_and_upload,
    main,
    replay_targets,
    seed_replay_geography,
    upload_records,
)
from tools.synthetic_logins.scenarios import (
    DEFAULT_ACCOUNT_ID,
    DEFAULT_REGION,
    SCENARIOS,
    build_console_login,
    generate_scenario,
)

__all__ = [
    "DEFAULT_ACCOUNT_ID",
    "DEFAULT_REGION",
    "REPLAY_ENV",
    "SCENARIOS",
    "SYNTHETIC_GEO_ZONES",
    "build_console_login",
    "build_synthetic_geo_datasets",
    "generate_and_upload",
    "generate_scenario",
    "main",
    "replay_targets",
    "seed_replay_geography",
    "upload_records",
]
