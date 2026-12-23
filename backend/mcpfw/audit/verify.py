"""Verify the receipt chain, live or from a JSONL export."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .receipts import GENESIS, public_bytes, signing_key
from .store import Store


@dataclass
class Report:
    count: int
    problems: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.problems


def _signed(public: Ed25519PublicKey, signature: str, message: str) -> bool:
    try:
        public.verify(bytes.fromhex(signature), message.encode())
        return True
    except (InvalidSignature, ValueError):
        return False


def check_chain(rows: list[dict], head: dict | None, public: bytes) -> Report:
    key = Ed25519PublicKey.from_public_bytes(public)
    report = Report(count=len(rows))
    previous = GENESIS
    for expected, row in enumerate(rows, 1):
        body = json.loads(row["body"])
        if row["seq"] != expected or body.get("seq") != expected:
            report.problems.append(f"receipt {expected}: missing or out of order")
        if body.get("prev_hash") != previous:
            report.problems.append(f"receipt {expected}: chain is broken")
        if hashlib.sha256(row["body"].encode()).hexdigest() != row["hash"]:
            report.problems.append(f"receipt {expected}: content was changed")
        if not _signed(key, row["signature"], row["hash"]):
            report.problems.append(f"receipt {expected}: bad signature")
        previous = row["hash"]
    if head is None:
        if rows:
            report.problems.append("signed head is missing")
    elif not _signed(key, head["signature"], f"{head['seq']}:{head['hash']}"):
        report.problems.append("signed head has a bad signature")
    elif head["seq"] != len(rows) or head["hash"] != previous:
        report.problems.append(f"log ends at {len(rows)} but the signed head says {head['seq']} (truncated?)")
    return report


def _load(data_dir: Path) -> tuple[list[dict], dict | None]:
    head_path = data_dir / "head.json"
    with Store(data_dir).connect() as db:
        db.execute("BEGIN IMMEDIATE")  # no append can land between the two reads
        rows = [dict(r) for r in db.execute("SELECT * FROM receipts ORDER BY seq")]
        head = json.loads(head_path.read_text(encoding="utf-8")) if head_path.exists() else None
        db.execute("COMMIT")
    return rows, head


def verify(data_dir: Path) -> Report:
    rows, head = _load(data_dir)
    return check_chain(rows, head, public_bytes(signing_key(data_dir)))


def export(data_dir: Path, out: Path) -> int:
    rows, head = _load(data_dir)
    footer = {"head": head, "public_key": public_bytes(signing_key(data_dir)).hex()}
    out.write_text("".join(json.dumps(line) + "\n" for line in [*rows, footer]), encoding="utf-8")
    return len(rows)


def verify_export(path: Path) -> Report:
    *rows, footer = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    return check_chain(rows, footer["head"], bytes.fromhex(footer["public_key"]))
