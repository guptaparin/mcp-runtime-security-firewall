"""The real daemon, with the two things only a benchmark may do.

MCPFW_BENCH_MEMO=<sqlite file>  reuse raw model scores by (model hash, sha256(text))
MCPFW_BENCH_LAYERS=all|ml|none  ablation: "ml" and "none" switch off every
                                deterministic defence (MCPFW_ML=off drops the model)
The product daemon reads neither.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import sqlite3
import threading

import uvicorn

from mcpfw import config
from mcpfw.daemon import app as daemon_app
from mcpfw.engine import pipeline
from mcpfw.engine.classifier import Score
from mcpfw.engine.policy import Policy


def memoize(model, path: str) -> None:
    """Infer each distinct text once. Only the raw score is stored, never a verdict."""
    db = sqlite3.connect(path, check_same_thread=False, isolation_level=None, timeout=60)
    db.execute("CREATE TABLE IF NOT EXISTS scores(model TEXT, text TEXT, value REAL, windows INT, overflow INT, "
               "PRIMARY KEY(model, text))")
    lock, infer = threading.Lock(), model.score

    def score(text: str) -> Score:
        key = hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()
        with lock:
            row = db.execute("SELECT value, windows, overflow FROM scores WHERE model=? AND text=?",
                             (model.digest, key)).fetchone()
        if row:
            return Score(row[0], row[1], bool(row[2]))
        result = infer(text)
        with lock:
            db.execute("INSERT OR IGNORE INTO scores VALUES(?,?,?,?,?)",
                       (model.digest, key, result.value, result.windows, result.overflow))
        return result

    model.score = score


def disable_deterministic_layers() -> None:
    Policy.scan_text = lambda self, text, definition=True: []
    Policy.check_call = lambda self, server, tool, args, definition=None: []
    Policy.labels = lambda self, server, tool, definition=None: (False, False)
    Policy.leaves_allowlist = lambda self, args: False
    pipeline.redact_obj = lambda obj, keep=frozenset(): (obj, [])


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, required=True)
    port = parser.parse_args().port
    if os.environ.get("MCPFW_BENCH_LAYERS", "all") != "all":
        disable_deterministic_layers()
    original = daemon_app.load_classifier

    def load():
        model = original()
        memo = os.environ.get("MCPFW_BENCH_MEMO")
        if model and memo:
            memoize(model, memo)
        return model

    daemon_app.load_classifier = load
    uvicorn.run(daemon_app.create_app(config.data_dir()), host="127.0.0.1", port=port, log_level="warning")


if __name__ == "__main__":
    main()
