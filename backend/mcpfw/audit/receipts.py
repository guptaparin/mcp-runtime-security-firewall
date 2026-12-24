"""Hash-chained, Ed25519-signed receipts with a separately stored signed head."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import time
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ..daemon import auth
from ..engine.secrets import redact_obj
from .store import Store

GENESIS = "0" * 64
MAX_PAYLOAD = 64 * 1024


def canonical(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _new_private_key() -> bytes:
    return Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())


def signing_key(data_dir: Path) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(auth.load_or_create(data_dir, "ed25519.key", _new_private_key))


def public_bytes(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


class Receipts:
    def __init__(self, data_dir: Path, store: Store):
        self.store = store
        self.head_path = data_dir / "head.json"
        self.key = signing_key(data_dir)
        self.hmac_key = auth.load_or_create(data_dir, "hmac.key", lambda: secrets.token_bytes(32))

    def mac(self, value) -> str:
        """Keyed digest, so short secrets cannot be guessed from the log."""
        return hmac.new(self.hmac_key, canonical(value).encode(), hashlib.sha256).hexdigest()

    def append(self, payload: dict, **fields) -> int:
        redacted, _ = redact_obj(payload)
        if len(canonical(redacted)) > MAX_PAYLOAD:
            redacted = {"truncated": True, "preview": canonical(redacted)[:MAX_PAYLOAD]}
        body = {"ts": time.time(), **fields, "payload_redacted": redacted, "payload_hmac": self.mac(payload)}
        with self.store.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            last = db.execute("SELECT seq, hash FROM receipts ORDER BY seq DESC LIMIT 1").fetchone()
            body["seq"] = last["seq"] + 1 if last else 1
            body["prev_hash"] = last["hash"] if last else GENESIS
            text = canonical(body)
            digest = hashlib.sha256(text.encode()).hexdigest()
            db.execute("INSERT INTO receipts VALUES(?,?,?,?)",
                       (body["seq"], text, digest, self.key.sign(digest.encode()).hex()))
            self._write_head(body["seq"], digest)
            db.execute("COMMIT")
        return body["seq"]

    def _write_head(self, seq: int, digest: str) -> None:
        head = {"seq": seq, "hash": digest, "signature": self.key.sign(f"{seq}:{digest}".encode()).hex()}
        temp = self.head_path.with_suffix(".tmp")
        temp.write_text(json.dumps(head), encoding="utf-8")
        os.replace(temp, self.head_path)
