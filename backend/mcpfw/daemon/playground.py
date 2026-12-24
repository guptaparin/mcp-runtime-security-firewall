"""Runs Playground scenarios in a child process and reports their progress.

The child's shims call back into this daemon, so their traffic is inspected,
receipted and shown exactly like any other agent's.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import threading
import uuid

from fastapi import FastAPI, HTTPException, Request

from .. import config
from ..engine.pipeline import Pipeline
from ..playground import SCENARIOS
from ..shim import kill_tree
from .console import shown
from .events import EventBus

TIMEOUT = 300


class Playground:
    def __init__(self, pipeline: Pipeline, bus: EventBus):
        self.pipeline = pipeline
        self.bus = bus
        self.root = pipeline.store.path.parent / "playground"
        self.lock = threading.Lock()
        self.runs: dict[str, dict] = {}
        self.busy = ""

    def purge(self, scenario: str) -> None:
        """Drop the previous run's pins, taint, approvals and files. Receipts stay."""
        folder = self.root / scenario
        ids = folder / "server_ids.json"
        with self.pipeline.lock:
            if ids.exists():
                for server_id in json.loads(ids.read_text(encoding="utf-8")):
                    for table in ("pins", "stale"):
                        self.pipeline.store.run(f"DELETE FROM {table} WHERE server_id=?", server_id)
            for table in ("taint", "approvals"):
                self.pipeline.store.run(f"DELETE FROM {table} WHERE session LIKE ?", f"pg-{scenario}-%")
        shutil.rmtree(folder, ignore_errors=True)

    def start(self, scenario: str, url: str) -> str:
        with self.lock:
            if self.busy:
                raise HTTPException(409, f"the {self.busy} scenario is still running")
            self.busy = scenario
        try:
            run = uuid.uuid4().hex[:8]
            self.purge(scenario)
            work = self.root / scenario / run
            work.mkdir(parents=True)
            after = self.bus.seq
            env = {**os.environ, "PYTHONPATH": str(config.REPO_ROOT / "backend"), "MCPFW_URL": url,
                   "MCPFW_DATA_DIR": str(self.pipeline.store.path.parent)}
            child = subprocess.Popen(
                [sys.executable, "-m", "mcpfw.playground", scenario, run, str(work)],
                env=env, cwd=config.REPO_ROOT / "backend", stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=(work / "runner.log").open("wb"))
            state = {"id": run, "scenario": scenario, "status": "running", "error": "", "sides": {},
                     "after": after, "events": None}
            self.runs = {k: v for k, v in self.runs.items() if v["scenario"] != scenario}
            self.runs[run] = state
            threading.Thread(target=self.follow, args=(state, child, work), daemon=True).start()
            return run
        except BaseException:
            self.busy = ""
            raise

    def follow(self, state: dict, child: subprocess.Popen, work) -> None:
        watchdog = threading.Timer(TIMEOUT, kill_tree, [child])
        watchdog.daemon = True
        watchdog.start()
        server_ids, done = [], False
        try:
            for line in child.stdout:
                message = json.loads(line)
                kind = message.pop("type")
                with self.lock:
                    if kind == "server_id":
                        server_ids.append(message["value"])
                        (work.parent / "server_ids.json").write_text(json.dumps(server_ids), encoding="utf-8")
                    elif kind == "side_start":
                        state["sides"][message["side"]] = {"session": message["session"], "steps": [], "result": None}
                    elif kind == "step":
                        state["sides"][message["side"]]["steps"].append(message["step"])
                    elif kind == "side_done":
                        state["sides"][message.pop("side")]["result"] = message
                    elif kind == "done":
                        done = True
            child.wait(30)
        except (ValueError, KeyError, OSError, subprocess.TimeoutExpired) as exc:
            state["error"] = f"{type(exc).__name__}: {exc}"
        finally:
            watchdog.cancel()
            kill_tree(child)
            events = self.events(state)
            with self.lock:
                state["events"] = events  # keep them after they leave the live buffer
                state["status"] = "done" if done else "failed"
                if not done and not state["error"]:
                    log = (work / "runner.log").read_text(encoding="utf-8", errors="replace")
                    state["error"] = log.strip()[-2000:] or "the runner stopped early"
                self.busy = ""

    def events(self, state: dict) -> list[dict]:
        """The daemon's inspected messages that belong to the protected side of this run."""
        side = state["sides"].get("on")
        if side is None:
            return []
        session = side["session"]
        return [shown(e) for e in self.bus.recent(state["after"])
                if e["session"] == session or e["session"].startswith(session + "-")]

    def view(self, run: str) -> dict:
        state = self.runs.get(run)
        if state is None:
            raise HTTPException(404, "no such run; the daemon may have restarted")
        events = state["events"]
        if events is None:
            events = self.events(state)
        with self.lock:
            body = {k: v for k, v in state.items() if k not in ("after", "events")}
            return json.loads(json.dumps({**body, "events": events}))


def register(app: FastAPI, pipeline: Pipeline, bus: EventBus, admin: list) -> None:
    playground = Playground(pipeline, bus)

    @app.post("/v1/playground/{scenario}", dependencies=admin)
    def start(scenario: str, request: Request):
        if scenario not in SCENARIOS:
            raise HTTPException(404, "no such scenario")
        port = request.scope["server"][1]
        return {"id": playground.start(scenario, f"http://127.0.0.1:{port}")}

    @app.get("/v1/playground/runs/{run}", dependencies=admin)
    def view(run: str):
        return playground.view(run)
