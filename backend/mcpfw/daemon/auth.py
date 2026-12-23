"""Local API tokens, kept only inside the data directory."""
from __future__ import annotations

import os
import secrets
from pathlib import Path


def key_path(data_dir: Path, name: str) -> Path:
    """Path of a secret file; refuses anything that resolves outside data_dir."""
    root = data_dir.resolve()
    path = (root / "keys" / name).resolve()
    if not path.is_relative_to(root):
        raise RuntimeError(f"refusing key path outside {root}: {path}")
    return path


def load_or_create(data_dir: Path, name: str, make) -> bytes:
    path = key_path(data_dir, name)
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return path.read_bytes()
    value = make()
    with os.fdopen(fd, "wb") as fh:
        fh.write(value)
    return value


def token(data_dir: Path, role: str) -> str:
    return load_or_create(data_dir, f"{role}.token", lambda: secrets.token_urlsafe(32).encode()).decode().strip()
