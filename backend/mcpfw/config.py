"""Where things live. Everything secret or mutable is under one data directory."""
from __future__ import annotations

import os
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_URL = "http://127.0.0.1:8765"


def data_dir() -> Path:
    return Path(os.environ.get("MCPFW_DATA_DIR") or REPO_ROOT / "data").resolve()


def daemon_url() -> str:
    return os.environ.get("MCPFW_URL") or DEFAULT_URL


def policy_path() -> Path:
    return Path(os.environ.get("MCPFW_POLICY") or REPO_ROOT / "backend" / "policies" / "default.yaml")
