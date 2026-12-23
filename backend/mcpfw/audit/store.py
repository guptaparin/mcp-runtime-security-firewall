"""SQLite storage for pins, approvals, taint and the receipt chain."""
from __future__ import annotations

import contextlib
import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS pins(
  server_id TEXT, server TEXT, tool TEXT, hash TEXT, definition TEXT, status TEXT,
  current_hash TEXT, current_definition TEXT, reason TEXT, updated REAL,
  PRIMARY KEY(server_id, tool));
CREATE TABLE IF NOT EXISTS stale(server_id TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS taint(session TEXT PRIMARY KEY, reason TEXT, ts REAL);
CREATE TABLE IF NOT EXISTS approvals(
  id TEXT PRIMARY KEY, session TEXT, server TEXT, tool TEXT, digest TEXT, status TEXT, expires REAL);
CREATE TABLE IF NOT EXISTS receipts(seq INTEGER PRIMARY KEY, body TEXT, hash TEXT, signature TEXT);
"""


class Store:
    def __init__(self, data_dir: Path):
        data_dir.mkdir(parents=True, exist_ok=True)
        self.path = data_dir / "firewall.db"
        with self.connect() as db:
            db.executescript(SCHEMA)

    @contextlib.contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        db.row_factory = sqlite3.Row
        try:
            yield db
        finally:
            db.close()

    def one(self, sql: str, *args):
        with self.connect() as db:
            return db.execute(sql, args).fetchone()

    def all(self, sql: str, *args):
        with self.connect() as db:
            return db.execute(sql, args).fetchall()

    def run(self, sql: str, *args) -> int:
        with self.connect() as db:
            return db.execute(sql, args).rowcount
