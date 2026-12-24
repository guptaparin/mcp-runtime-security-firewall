from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel

Kind = Literal[
    "tools/list", "tools/call", "tools/result", "instructions", "server_request",
    "client_response", "relist_failed", "passthrough",
]


class InspectRequest(BaseModel):
    server: str
    server_id: str
    session: str
    kind: Kind
    data: dict[str, Any]
    wire: dict[str, Any] | None = None  # the JSON-RPC message, for the live view; never stored


class Verdict(BaseModel):
    action: Literal["allow", "block"] = "allow"
    data: dict[str, Any]
    reason: str = ""
