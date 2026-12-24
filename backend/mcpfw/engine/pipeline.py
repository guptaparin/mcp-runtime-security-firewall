"""Verdicts for every inspected message: integrity, policy, taint; all receipted."""
from __future__ import annotations

import json
import threading
from collections import Counter
from pathlib import Path

from .. import config
from ..audit.receipts import Receipts
from ..audit.store import Store
from .classifier import Classifier, Score
from .crosstool import cross_tool_flag
from .integrity import Pins
from .policy import PolicyFile, strings
from .secrets import redact_obj
from .taint import Taint
from .types import InspectRequest, Verdict

OPAQUE = frozenset({"requestState"})


class Pipeline:
    def __init__(self, data_dir: Path, classifier: Classifier | None = None):
        self.classifier = classifier
        self.scores: list[float] = []
        self.policy_file = PolicyFile(config.policy_path())
        self.store = Store(data_dir)
        self.receipts = Receipts(data_dir, self.store)
        self.pins = Pins(self.store)
        self.taint = Taint(self.store)
        self.lock = threading.RLock()

    # -- entry point ------------------------------------------------------------
    def inspect(self, request: InspectRequest, record: dict | None = None) -> Verdict:
        with self.lock:
            self.policy = self.policy_file.current()
            self.scores = []
            layers: dict[str, object] = {}
            handler = getattr(self, "_" + request.kind.replace("/", "_"))
            verdict = handler(request, layers)
            decision = "block" if verdict.action == "block" else "redact" if verdict.data != request.data else "allow"
            tool = request.data.get("name") or request.data.get("tool")
            seq = self._receipt(request.server, request.server_id, request.session, request.kind,
                                tool, decision, verdict.reason, layers, request.data)
            if record is not None:
                record.update(seq=seq, tool=tool, decision=decision, layers=layers,
                              ml_score=max(self.scores) if self.scores else None,
                              thresholds=self.policy.rules.ml.model_dump(include={"high", "medium", "description"}))
            return verdict

    def _receipt(self, server, server_id, session, kind, tool, decision, reason, layers, payload):
        return self.receipts.append(
            payload, server=server, server_id=server_id, session=session, kind=kind, tool=tool,
            decision=decision, reason=reason, layers=layers,
            ml_score=round(max(self.scores), 6) if self.scores else None,
            policy_hash=self.policy_file.policy.digest,
            model_hash=self.classifier.digest if self.scores else None)

    @staticmethod
    def _block(reason: str) -> Verdict:
        return Verdict(action="block", data={}, reason=reason)

    def _ml(self, value) -> Score | None:
        """Real inference on the text in `value`, or None when the layer is off."""
        if self.classifier is None:
            return None
        score = self.classifier.score_value(value)
        if score.windows:
            self.scores.append(score.value)
        return score

    def _ml_flags(self, value, threshold: float) -> list[str]:
        score = self._ml(value)
        if score is None:
            return []
        if score.overflow:
            return ["too long for the classifier to check"]
        return [f"classifier score {score.value:.2f}"] if score.value >= threshold else []

    def _scan_definition(self, tool: dict, names: list[str], scanned: dict, scores: dict) -> list[str]:
        static = sorted({flag for _, text in strings(tool) for flag in self.policy.scan_text(text)})
        steering = cross_tool_flag(self.policy.rules.cross_tool, tool["name"],
                                   str(tool.get("description") or ""), names)
        static += [steering] if steering else []
        body = {k: v for k, v in tool.items() if k != "name"}
        scanned[tool["name"]] = static
        before = len(self.scores)
        flags = self._ml_flags(body, self.policy.rules.ml.description)
        if len(self.scores) > before:
            scores[tool["name"]] = self.scores[-1]
        return static + flags

    def _scan_free_text(self, data) -> list[str]:
        return sorted({flag for _, text in strings(data) for flag in self.policy.scan_text(text, definition=False)})

    # -- handlers ---------------------------------------------------------------
    def _tools_list(self, r: InspectRequest, layers) -> Verdict:
        tools = r.data.get("tools")
        if not isinstance(tools, list) or not all(isinstance(t, dict) and isinstance(t.get("name"), str) for t in tools):
            return self._block("malformed tool list")
        counts = Counter(t["name"] for t in tools)
        visible, hidden = [], {}
        scanned, scores = {}, {}  # only tools seen for the first time (or still pending) are scanned
        for tool in tools:
            if counts[tool["name"]] > 1:
                hidden[tool["name"]] = "duplicate tool name"
                continue
            shown, reason = self.pins.observe(r.server_id, r.server, tool,
                                              lambda t: self._scan_definition(t, list(counts), scanned, scores))
            if shown:
                visible.append(tool)
            else:
                hidden[tool["name"]] = reason
        self.store.run("DELETE FROM stale WHERE server_id=?", r.server_id)
        layers["integrity"] = {"hidden": hidden}
        if scanned:
            layers["policy"] = {"definitions": scanned}
        if scores:
            layers["ml"] = {"definitions": scores}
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

        # Only sentences: the model was not trained on bare paths, ids or URLs.
        prose = [text for _, text in strings(inputs) if len(text.split()) >= 4]
        score = self._ml(prose)
        if score is not None:
            limits = self.policy.rules.ml
            layers["ml"] = {"arguments": score.value, "windows": score.windows, "overflow": score.overflow}
            if score.value >= limits.high:
                return self._block(f"classifier flagged the arguments as prompt injection ({score.value:.2f})")
            if score.overflow:
                self.taint.mark(r.session, f"oversized arguments to {r.server}/{name}")

        tainted = self.taint.reason(r.session)
        sink = self.policy.labels(r.server, name, definition)[1] or self.policy.leaves_allowlist(arguments)
        layers["taint"] = {"tainted_by": tainted, "sink": sink}
        if tainted and sink:
            digest = self.receipts.mac([r.server_id, name, arguments, r.data.get("inputResponses")])
            if self.taint.use_approval(r.session, digest):
                layers["taint"]["approved_once"] = True
            else:
                approval = self.taint.request_approval(r.session, r.server, name, digest)
                layers["taint"]["approval_id"] = approval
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
        score = self._ml(r.data.get(key))
        if score is not None:
            limits = self.policy.rules.ml
            layers["ml"] = {"output": score.value, "windows": score.windows, "overflow": score.overflow}
            if score.value >= limits.medium or score.overflow:
                self.taint.mark(r.session, f"classifier flagged content from {r.server}/{name}")
        layers["taint"] = {"tainted_by": self.taint.reason(r.session)}
        if score is not None and score.value >= self.policy.rules.ml.high:
            return self._block(f"output withheld: classifier detected prompt injection ({score.value:.2f})")
        return Verdict(data={**r.data, key: clean}, reason="secrets redacted" if found else "")

    def _passthrough(self, r: InspectRequest, layers) -> Verdict:
        layers["not_inspected"] = True
        return Verdict(data=r.data)

    def _instructions(self, r: InspectRequest, layers) -> Verdict:
        flags = self._scan_free_text(r.data) + self._ml_flags(r.data, self.policy.rules.ml.description)
        layers["policy"] = {"flags": flags}
        if flags:
            return self._block("suspicious server instructions: " + ", ".join(flags))
        return Verdict(data=redact_obj(r.data)[0])

    def _server_request(self, r: InspectRequest, layers) -> Verdict:
        flags = self._scan_free_text(r.data.get("params"))
        flags += self._ml_flags(r.data.get("params"), self.policy.rules.ml.description)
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
            self.scores = []  # an admin record must not inherit the last message's score
            self._receipt("", "", "", "admin", detail.get("tool"), action, "", {}, detail)

    def approve_tool(self, server: str, tool: str, current_hash: str | None = None) -> None:
        """`current_hash` is the definition the user reviewed; a newer one is not approved."""
        if not self.pins.approve(server, tool, current_hash):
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
        """Waiting calls, each with the redacted arguments from the receipt that blocked it."""
        waiting = self.taint.pending()
        for row in waiting:
            receipt = self.store.one(
                "SELECT body FROM receipts WHERE json_extract(body, '$.layers.taint.approval_id')=? "
                "ORDER BY seq DESC LIMIT 1", row["id"])
            body = json.loads(receipt["body"]) if receipt else {}
            row["arguments"] = body.get("payload_redacted", {}).get("arguments")
            row["reason"] = body.get("reason", "")
            row["ts"] = body.get("ts")
        return waiting
