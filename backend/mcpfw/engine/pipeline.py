"""Verdicts for every inspected message: integrity, policy, taint; all receipted."""
from __future__ import annotations

import json
import threading
from collections import Counter
from pathlib import Path

from .. import config
from ..audit.receipts import Receipts
from ..audit.store import Store
from .integrity import Pins
from .policy import PolicyFile, strings
from .secrets import redact_obj
from .taint import Taint
from .types import InspectRequest, Verdict

OPAQUE = frozenset({"requestState"})


class Pipeline:
    def __init__(self, data_dir: Path):
        self.policy_file = PolicyFile(config.policy_path())
        self.store = Store(data_dir)
        self.receipts = Receipts(data_dir, self.store)
        self.pins = Pins(self.store)
        self.taint = Taint(self.store)
        self.lock = threading.RLock()

    # -- entry point ------------------------------------------------------------
    def inspect(self, request: InspectRequest) -> Verdict:
        with self.lock:
            self.policy = self.policy_file.current()
            layers: dict[str, object] = {}
            handler = getattr(self, "_" + request.kind.replace("/", "_"))
            verdict = handler(request, layers)
            decision = "block" if verdict.action == "block" else "redact" if verdict.data != request.data else "allow"
            self._receipt(request.server, request.server_id, request.session, request.kind,
                          request.data.get("name") or request.data.get("tool"), decision,
                          verdict.reason, layers, request.data)
            return verdict

    def _receipt(self, server, server_id, session, kind, tool, decision, reason, layers, payload):
        self.receipts.append(
            payload, server=server, server_id=server_id, session=session, kind=kind, tool=tool,
            decision=decision, reason=reason, layers=layers, ml_score=None,
            policy_hash=self.policy_file.policy.digest, model_hash=None)

    @staticmethod
    def _block(reason: str) -> Verdict:
        return Verdict(action="block", data={}, reason=reason)

    def _scan_definition(self, tool: dict) -> list[str]:
        return sorted({flag for _, text in strings(tool) for flag in self.policy.scan_text(text)})

    def _scan_free_text(self, data) -> list[str]:
        return sorted({flag for _, text in strings(data) for flag in self.policy.scan_text(text, definition=False)})

    # -- handlers ---------------------------------------------------------------
    def _tools_list(self, r: InspectRequest, layers) -> Verdict:
        tools = r.data.get("tools")
        if not isinstance(tools, list) or not all(isinstance(t, dict) and isinstance(t.get("name"), str) for t in tools):
            return self._block("malformed tool list")
        counts = Counter(t["name"] for t in tools)
        visible, hidden = [], {}
        for tool in tools:
            if counts[tool["name"]] > 1:
                hidden[tool["name"]] = "duplicate tool name"
                continue
            shown, reason = self.pins.observe(r.server_id, r.server, tool, self._scan_definition)
            if shown:
                visible.append(tool)
            else:
                hidden[tool["name"]] = reason
        self.store.run("DELETE FROM stale WHERE server_id=?", r.server_id)
        layers["integrity"] = {"hidden": hidden}
        return Verdict(data={**r.data, "tools": visible},
                       reason="; ".join(f"{n}: {why}" for n, why in hidden.items()))

    def _relist_failed(self, r: InspectRequest, layers) -> Verdict:
        self.store.run("INSERT OR IGNORE INTO stale VALUES(?)", r.server_id)
        layers["integrity"] = "server quarantined until its tools can be listed"
        return Verdict(data=r.data)

    def _tools_call(self, r: InspectRequest, layers) -> Verdict:
        name, arguments = r.data.get("name"), r.data.get("arguments") or {}
        if not isinstance(name, str):
            return self._block("tool call without a name")
        stale = self.store.one("SELECT 1 FROM stale WHERE server_id=?", r.server_id)
        refusal = "tool list could not be re-verified" if stale else self.pins.refusal(r.server_id, name)
        layers["integrity"] = refusal or "pass"
        if refusal:
            return self._block(refusal)

        pin = self.pins.get(r.server_id, name)
        definition = json.loads(pin["definition"])
        violations = self.policy.check_call(r.server, name, arguments, definition)
        inputs = {k: v for k, v in r.data.items() if k in ("arguments", "inputResponses")}
        leaked = redact_obj(inputs, OPAQUE)[1]
        if leaked:
            violations.append("secret in the arguments: " + ", ".join(sorted(set(leaked))))
        layers["policy"] = violations or "pass"
        if violations:
            return self._block("; ".join(violations))

        tainted = self.taint.reason(r.session)
        sink = self.policy.labels(r.server, name, definition)[1] or self.policy.leaves_allowlist(arguments)
        layers["taint"] = {"tainted_by": tainted, "sink": sink}
        if tainted and sink:
            digest = self.receipts.mac([r.server_id, name, arguments, r.data.get("inputResponses")])
            if self.taint.use_approval(r.session, digest):
                layers["taint"]["approved_once"] = True
            else:
                approval = self.taint.request_approval(r.session, r.server, name, digest)
                return self._block(
                    f"this session is tainted ({tainted}) and '{name}' can send or change data. "
                    f"Ask the user to approve this exact call; approval id {approval}")
        return Verdict(data=r.data)

    def _tools_result(self, r: InspectRequest, layers) -> Verdict:
        name = r.data.get("tool")
        key = "error" if "error" in r.data else "result"
        clean, found = redact_obj(r.data.get(key), OPAQUE)
        flags = self._scan_free_text(clean)
        layers["policy"] = {"redacted": sorted(set(found)), "flags": flags}
        pin = self.pins.get(r.server_id, name) if isinstance(name, str) else None
        definition = json.loads(pin["definition"]) if pin else None
        if self.policy.labels(r.server, str(name), definition)[0]:
            self.taint.mark(r.session, f"read untrusted content from {r.server}/{name}")
        elif flags:
            self.taint.mark(r.session, f"suspicious content from {r.server}/{name}")
        layers["taint"] = {"tainted_by": self.taint.reason(r.session)}
        return Verdict(data={**r.data, key: clean}, reason="secrets redacted" if found else "")

    def _instructions(self, r: InspectRequest, layers) -> Verdict:
        flags = self._scan_free_text(r.data)
        layers["policy"] = {"flags": flags}
        if flags:
            return self._block("suspicious server instructions: " + ", ".join(flags))
        return Verdict(data=redact_obj(r.data)[0])

    def _server_request(self, r: InspectRequest, layers) -> Verdict:
        flags = self._scan_free_text(r.data.get("params"))
        layers["policy"] = {"flags": flags}
        if flags:
            self.taint.mark(r.session, f"suspicious request from {r.server}")
            return self._block("suspicious server request: " + ", ".join(flags))
        return Verdict(data={**r.data, "params": redact_obj(r.data.get("params"), OPAQUE)[0]})

    def _client_response(self, r: InspectRequest, layers) -> Verdict:
        found = redact_obj(r.data, OPAQUE)[1]
        layers["policy"] = {"secrets": sorted(set(found))}
        return self._block("secret in a response to the server") if found else Verdict(data=r.data)

    # -- user actions -------------------------------------------------------------
    def _admin(self, action: str, **detail) -> None:
        with self.lock:
            self._receipt("", "", "", "admin", detail.get("tool"), action, "", {}, detail)

    def approve_tool(self, server: str, tool: str) -> None:
        if not self.pins.approve(server, tool):
            raise KeyError(f"no pinned tool {server}/{tool}")
        self._admin("approve_tool", server=server, tool=tool)

    def revoke_tool(self, server: str, tool: str) -> None:
        if not self.pins.revoke(server, tool):
            raise KeyError(f"no pinned tool {server}/{tool}")
        self._admin("revoke_tool", server=server, tool=tool)

    def approve_call(self, approval: str) -> None:
        if not self.taint.grant(approval):
            raise KeyError(f"no pending approval {approval}")
        self._admin("approve_call", approval=approval)

    def pending_approvals(self) -> list[dict]:
        return self.taint.pending()
