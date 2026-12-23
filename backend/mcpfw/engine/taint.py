"""Layer 3: sessions that read untrusted content, and one-time approvals."""
from __future__ import annotations

import secrets
import time

from ..audit.store import Store

APPROVAL_SECONDS = 600


def now() -> float:
    return time.time()


class Taint:
    def __init__(self, store: Store):
        self.store = store

    def mark(self, session: str, reason: str) -> None:
        self.store.run("INSERT OR IGNORE INTO taint VALUES(?,?,?)", session, reason, now())

    def reason(self, session: str) -> str:
        row = self.store.one("SELECT reason FROM taint WHERE session=?", session)
        return row["reason"] if row else ""

    def use_approval(self, session: str, digest: str) -> bool:
        """Consume a granted approval for exactly this call."""
        return self.store.run(
            "UPDATE approvals SET status='used' WHERE session=? AND digest=? AND status='granted' AND expires>?",
            session, digest, now()) > 0

    def request_approval(self, session: str, server: str, tool: str, digest: str) -> str:
        row = self.store.one(
            "SELECT id FROM approvals WHERE session=? AND digest=? AND status='pending'", session, digest)
        if row:
            return row["id"]
        approval = secrets.token_hex(6)
        self.store.run("INSERT INTO approvals VALUES(?,?,?,?,?,'pending',0)", approval, session, server, tool, digest)
        return approval

    def grant(self, approval: str) -> int:
        return self.store.run("UPDATE approvals SET status='granted', expires=? WHERE id=? AND status='pending'",
                              now() + APPROVAL_SECONDS, approval)

    def pending(self) -> list[dict]:
        return [dict(r) for r in self.store.all(
            "SELECT id, session, server, tool FROM approvals WHERE status='pending'")]
