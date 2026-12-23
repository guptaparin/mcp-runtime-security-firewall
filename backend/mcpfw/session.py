"""Which agent session does this shim belong to?

Taint must be shared by all servers of one agent, so the key is the MCP client
process. If it cannot be found, one shared session is used (over-taints).
"""
from __future__ import annotations

import os

import psutil

LAUNCHERS = {"cmd.exe", "conhost.exe"}


def session_id() -> str:
    if os.environ.get("MCPFW_SESSION"):
        return os.environ["MCPFW_SESSION"]
    try:
        for parent in psutil.Process().parents():
            # A Windows venv python.exe is a launcher re-running the same command line.
            if parent.name().lower() in LAUNCHERS or "mcpfw" in " ".join(parent.cmdline()):
                continue
            return f"{parent.pid}-{int(parent.create_time())}"
    except psutil.Error:
        pass
    return "shared"
