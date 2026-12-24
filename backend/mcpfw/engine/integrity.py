"""Layer 1: pin every tool definition; any change quarantines the tool."""
from __future__ import annotations

import hashlib
import json
import time
from typing import Callable

from ..audit.receipts import canonical
from ..audit.store import Store
from .secrets import redact_obj


def fingerprint(tool: dict) -> str:
    # Everything except _meta, so new or unknown fields cannot change unnoticed.
    return hashlib.sha256(canonical({k: v for k, v in tool.items() if k != "_meta"}).encode()).hexdigest()


class Pins:
    def __init__(self, store: Store):
        self.store = store

    def get(self, server_id: str, tool: str):
        return self.store.one("SELECT * FROM pins WHERE server_id=? AND tool=?", server_id, tool)

    def observe(self, server_id: str, server: str, tool: dict, scan: Callable[[dict], list[str]]) -> tuple[bool, str]:
        """Record a listed definition. Returns (may be shown, reason if not)."""
        name, digest = tool["name"], fingerprint(tool)
        stored = json.dumps(redact_obj(tool)[0])
        pin = self.get(server_id, name)
        if pin is None:
            flags = scan(tool)
            status = "pending" if flags else "approved"
            reason = "flagged on first sight: " + ", ".join(flags) if flags else ""
            self.store.run("INSERT INTO pins VALUES(?,?,?,?,?,?,?,?,?,?)", server_id, server, name,
                           digest, stored, status, digest, stored, reason, time.time())
        else:
            status, reason = pin["status"], pin["reason"]
            pinned, definition = pin["hash"], pin["definition"]
            if status == "approved" and digest != pinned:
                status, reason = "quarantined", "tool definition changed after it was pinned (rug pull)"
            elif status == "pending":
                pinned, definition = digest, stored
            self.store.run(
                "UPDATE pins SET hash=?, definition=?, status=?, current_hash=?, current_definition=?, reason=?, "
                "updated=? WHERE server_id=? AND tool=?",
                pinned, definition, status, digest, stored, reason, time.time(), server_id, name)
        return status == "approved", reason

    def refusal(self, server_id: str, tool: str) -> str:
        """Why a call may not proceed, or ''."""
        pin = self.get(server_id, tool)
        if pin is None:
            return f"tool '{tool}' was never listed and pinned"
        if pin["status"] != "approved" or pin["current_hash"] != pin["hash"]:
            return f"tool '{tool}' is {pin['status']}: {pin['reason'] or 'not approved'}"
        return ""

    def approve(self, server: str, tool: str, current_hash: str | None = None) -> int:
        return self.store.run(
            "UPDATE pins SET hash=current_hash, definition=current_definition, status='approved', reason='' "
            "WHERE (server=? OR server_id=?) AND tool=? AND current_hash=COALESCE(?, current_hash)",
            server, server, tool, current_hash)

    def revoke(self, server: str, tool: str) -> int:
        return self.store.run(
            "UPDATE pins SET status='revoked', reason='revoked by the user' "
            "WHERE (server=? OR server_id=?) AND tool=?", server, server, tool)

    def all(self) -> list[dict]:
        return [dict(r) for r in self.store.all("SELECT * FROM pins ORDER BY server, tool")]
