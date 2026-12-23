"""Shared offline test fixtures."""

import os
import shutil
import subprocess
from pathlib import Path

import pytest


@pytest.fixture(scope="session")
def tracked_capture_files():
    root = Path(__file__).resolve().parents[1]
    git = shutil.which("git")
    assert git
    paths = subprocess.check_output(  # noqa: S603 -- fixed Git arguments, no shell
        [git, "ls-files", "-z", "--", "captures/"], cwd=root
    )
    return {root / os.fsdecode(path) for path in paths.split(b"\0") if path}
