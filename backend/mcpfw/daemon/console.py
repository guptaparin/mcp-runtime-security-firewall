"""Admin endpoints behind the console: tool registry, approvals, policy, verifier."""
from __future__ import annotations

import hashlib
import json
import os

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from ..audit import verify
from ..engine.pipeline import Pipeline
from ..engine.policy import Policy
from ..engine.secrets import redact_obj

MAX_POLICY = 256 * 1024


class ToolRef(BaseModel):
    server_id: str
    tool: str
    current_hash: str | None = None


class PolicyText(BaseModel):
    text: str
    base_digest: str = ""


def shown(event: dict) -> dict:
    """An event as the console gets it: the redacted view is made here, off the request path."""
    return {**event, "redacted": redact_obj(event["wire"] if event["wire"] is not None else event["raw"])[0]}


def policy_error(text: str) -> str:
    """Why this text would not load as a policy, or ''."""
    if len(text) > MAX_POLICY:
        return "policy is too large"
    try:
        Policy(text.encode())
    except Exception as exc:
        return f"{type(exc).__name__}: {exc}"
    return ""


def register(app: FastAPI, pipeline: Pipeline, admin: list) -> None:
    path = pipeline.policy_file.path

    @app.get("/v1/status", dependencies=admin)
    def status():
        policy = pipeline.policy_file.current()
        model = pipeline.classifier
        count = pipeline.store.one("SELECT COUNT(*) AS n FROM receipts")["n"]
        return {"model": None if model is None else model.digest, "policy_digest": policy.digest,
                "receipts": count, "thresholds": policy.rules.ml.model_dump()}

    @app.get("/v1/tools", dependencies=admin)
    def tools():
        # Stored definitions are already redacted.
        return [{**pin, "definition": json.loads(pin["definition"]),
                 "current_definition": json.loads(pin["current_definition"])} for pin in pipeline.pins.all()]

    @app.post("/v1/tools/approve", dependencies=admin)
    def approve(ref: ToolRef):
        if ref.current_hash is None:
            raise HTTPException(422, "current_hash of the reviewed definition is required")
        try:
            pipeline.approve_tool(ref.server_id, ref.tool, ref.current_hash)
        except KeyError:
            raise HTTPException(409, "the definition changed since you reviewed it, or the tool is gone")
        return {"ok": True}

    @app.post("/v1/tools/revoke", dependencies=admin)
    def revoke(ref: ToolRef):
        try:
            pipeline.revoke_tool(ref.server_id, ref.tool)
        except KeyError as exc:
            raise HTTPException(404, exc.args[0])
        return {"ok": True}

    @app.get("/v1/approvals", dependencies=admin)
    def approvals():
        return pipeline.pending_approvals()

    @app.post("/v1/approvals/{approval}/grant", dependencies=admin)
    def grant(approval: str):
        try:
            pipeline.approve_call(approval)
        except KeyError as exc:
            raise HTTPException(404, exc.args[0])
        return {"ok": True}

    @app.get("/v1/verify", dependencies=admin)
    def check():
        report = verify.verify(pipeline.store.path.parent)
        return {"ok": report.ok, "count": report.count, "problems": report.problems}

    @app.get("/v1/policy", dependencies=admin)
    def read_policy():
        data = path.read_bytes()
        text = data.decode("utf-8", "replace")
        return {"text": text, "digest": hashlib.sha256(data).hexdigest(), "path": str(path),
                "active_digest": pipeline.policy_file.current().digest, "error": policy_error(text)}

    @app.post("/v1/policy/validate", dependencies=admin)
    def validate(body: PolicyText):
        error = policy_error(body.text)
        return {"ok": not error, "error": error}

    @app.put("/v1/policy", dependencies=admin)
    def save(body: PolicyText):
        error = policy_error(body.text)
        if error:
            raise HTTPException(422, error)
        with pipeline.lock:
            before = hashlib.sha256(path.read_bytes()).hexdigest()
            if body.base_digest != before:
                raise HTTPException(409, "the policy file changed since you loaded it; reload and edit again")
            temp = path.with_name(path.name + ".tmp")
            temp.write_bytes(body.text.encode())
            os.replace(temp, path)
            digest = pipeline.policy_file.current().digest
            pipeline._admin("save_policy", previous=before, digest=digest)
        return {"ok": True, "digest": digest}
