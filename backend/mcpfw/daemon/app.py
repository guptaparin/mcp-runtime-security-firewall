"""The firewall daemon's HTTP API, bound to loopback only."""
from __future__ import annotations

import asyncio
import hmac
import json
import logging
import os
import time
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse, StreamingResponse

from .. import config
from ..engine.classifier import Classifier
from ..engine.pipeline import Pipeline
from ..engine.policy import PolicyFile
from ..engine.types import InspectRequest, Verdict
from . import auth, console, playground
from .events import EventBus

LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}
log = logging.getLogger("mcpfw")


def _is_local(url: str) -> bool:
    try:
        return urlsplit(url).hostname in LOCAL_HOSTS
    except ValueError:
        return False


def load_classifier() -> Classifier | None:
    """MCPFW_ML overrides the policy's model variant; "off" disables the layer."""
    ml = PolicyFile(config.policy_path()).current().rules.ml
    variant = os.environ.get("MCPFW_ML") or ml.variant
    if variant == "off":
        log.warning("ML classifier is OFF: rules only")
        return None
    model = Classifier.load(variant, ml.threads)  # a missing model stops the daemon: fail closed
    model.score("warm up")                        # so the first real request is not the slow one
    return model


def create_app(data_dir: Path) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    pipeline = Pipeline(data_dir, load_classifier())
    bus = EventBus()
    tokens = {role: auth.token(data_dir, role) for role in ("shim", "admin")}

    @app.middleware("http")
    async def local_only(request: Request, call_next):
        # Defeats DNS rebinding and cross-site requests from a browser.
        origin = request.headers.get("origin")
        if not _is_local("//" + request.headers.get("host", "")) or (origin and not _is_local(origin)):
            return JSONResponse({"detail": "forbidden"}, status_code=403)
        return await call_next(request)

    def require(role: str):
        expected = f"Bearer {tokens[role]}".encode()

        def check(authorization: str = Header("")):
            if not hmac.compare_digest(authorization.encode("utf-8", "replace"), expected):
                raise HTTPException(401, "bad token")

        return check

    @app.get("/health")
    def health():
        return {"ok": True}

    @app.post("/v1/inspect", dependencies=[Depends(require("shim"))])
    def inspect(request: InspectRequest) -> Verdict:
        start = time.perf_counter()
        record: dict = {"seq": None, "tool": None, "decision": "block", "layers": {}, "ml_score": None, "thresholds": None}
        try:
            verdict = pipeline.inspect(request, record)
        except Exception:
            log.exception("inspection failed")
            verdict = Verdict(action="block", data={}, reason="internal firewall error")
        bus.publish({
            "ts": time.time(), "server": request.server, "session": request.session,
            "kind": request.kind, "action": verdict.action, "reason": verdict.reason, **record,
            "latency_ms": round((time.perf_counter() - start) * 1000, 3),
            "raw": request.data, "forwarded": verdict.data, "wire": request.wire,
        })
        return verdict

    admin = [Depends(require("admin"))]

    @app.get("/v1/events/recent", dependencies=admin)
    def recent(after: int = 0):
        return [console.shown(e) for e in bus.recent(after)]

    @app.get("/v1/events/stream", dependencies=admin)
    async def stream(request: Request, after: int = 0):
        async def events():
            last, quiet = (after if after <= bus.seq else 0), 0  # ids restart with the daemon
            yield "retry: 2000\n\n"
            while not await request.is_disconnected():
                fresh = bus.recent(last)
                for event in fresh:
                    last = event["id"]
                    yield f"id: {last}\ndata: {json.dumps(console.shown(event))}\n\n"
                quiet = 0 if fresh else quiet + 1
                if quiet >= 40:  # about ten seconds; lets a dead client be noticed
                    yield ": ping\n\n"
                    quiet = 0
                await asyncio.sleep(0.25)

        return StreamingResponse(events(), media_type="text/event-stream", headers={"Cache-Control": "no-store"})

    console.register(app, pipeline, admin)
    playground.register(app, pipeline, bus, admin)
    return app
