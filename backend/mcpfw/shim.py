"""Transparent stdio proxy: one per wrapped MCP server.

    mcpfw-proxy [--name NAME] -- <server command...>

Only parsed-then-reserialised messages are forwarded, and anything that cannot be
checked (daemon down, bad verdict) is blocked.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import threading
import urllib.request
import uuid

import psutil

from . import config, jsonrpc
from .daemon import auth
from .session import session_id

META_KEYS = (
    "io.modelcontextprotocol/protocolVersion",
    "io.modelcontextprotocol/clientCapabilities",
    "io.modelcontextprotocol/clientInfo",
)
RELIST_TIMEOUT = 10.0
CONTENT_NOT_INSPECTED = {"resources/read", "prompts/get"}
SERVER_REQUESTS_INSPECTED = {"elicitation/create", "sampling/createMessage"}
UNAVAILABLE = "firewall unavailable"


def note(message: str) -> None:
    print(f"mcpfw: {message}", file=sys.stderr, flush=True)


class Daemon:
    def __init__(self, server: str, server_id: str, session: str):
        self.url = config.daemon_url() + "/v1/inspect"
        self.identity = {"server": server, "server_id": server_id, "session": session}
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def inspect(self, kind: str, data: dict, wire: dict | None = None) -> dict:
        try:
            token = auth.key_path(config.data_dir(), "shim.token").read_text().strip()
            request = urllib.request.Request(
                self.url,
                data=json.dumps({**self.identity, "kind": kind, "data": data, "wire": wire}).encode(),
                headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
            )
            with self.opener.open(request, timeout=30) as response:
                verdict = json.load(response)
            if verdict["action"] not in ("allow", "block"):
                raise ValueError("unknown action")
            return verdict
        except Exception as exc:  # any failure to get a verdict blocks
            note(f"inspection of {kind} failed: {type(exc).__name__}")
            return {"action": "block", "data": {}, "reason": UNAVAILABLE}


def blocked_result(reason: str, modern: bool) -> dict:
    result = {"content": [{"type": "text", "text": f"Blocked by MCP firewall: {reason}"}], "isError": True}
    if modern:
        result["resultType"] = "complete"
    return result


def server_id_for(name: str, command: list[str]) -> str:
    """Tool pins are kept per wrapped command, so a different server never inherits them."""
    return name + ":" + hashlib.sha256(json.dumps(command).encode()).hexdigest()[:16]


def key_of(mid) -> tuple:
    return (type(mid).__name__, mid)


class Shim:
    def __init__(self, daemon: Daemon, child: subprocess.Popen):
        self.daemon = daemon
        self.child = child
        self.out_lock = threading.Lock()
        self.child_lock = threading.Lock()
        self.pending: dict[tuple, dict] = {}        # client request id -> request
        self.server_pending: set[tuple] = set()     # server-initiated request ids
        self.internal: set[str] = set()             # ids of our own tools/list
        self.meta: dict = {}                        # client's last-seen protocol _meta
        self.listed = threading.Event()             # clear while a re-list is in flight
        self.listed.set()
        self.relist_timer: threading.Timer | None = None
        self.changed_again = False

    # -- output -------------------------------------------------------------
    def to_client(self, msg: dict) -> None:
        with self.out_lock:
            sys.stdout.buffer.write(jsonrpc.serialize(msg))
            sys.stdout.buffer.flush()

    def to_server(self, msg: dict) -> None:
        try:
            with self.child_lock:
                self.child.stdin.write(jsonrpc.serialize(msg))
                self.child.stdin.flush()
        except OSError:
            note("server stdin is closed")

    def error(self, mid, code: int, message: str) -> None:
        self.to_client({"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": message}})

    # -- client -> server ---------------------------------------------------
    def from_client(self, line: bytes) -> None:
        try:
            msg = jsonrpc.parse(line)
        except jsonrpc.ProtocolError as exc:
            self.error(None, -32700, f"rejected by MCP firewall: {exc}")
            return
        method = msg.get("method")
        if method is None:
            self.client_response(msg)
            return
        params = msg.get("params")
        meta = params.get("_meta") if isinstance(params, dict) else None
        if isinstance(meta, dict) and META_KEYS[0] in meta:
            self.meta = {k: meta[k] for k in META_KEYS if k in meta}
        if "id" not in msg:
            if not method.startswith("notifications/"):
                note(f"dropped '{method}' sent without an id")  # it would skip inspection
                return
            if method == "notifications/cancelled" and isinstance(params, dict):
                self.pending.pop(key_of(params.get("requestId")), None)
            self.to_server(msg)
            return
        key = key_of(msg["id"])
        if key in self.pending or msg["id"] in self.internal:
            self.error(msg["id"], -32600, "rejected by MCP firewall: request id already in use")
            return
        modern = isinstance(meta, dict) and META_KEYS[0] in meta
        entry = {"method": method, "params": params if isinstance(params, dict) else {}, "modern": modern}
        if method == "tools/call":
            if not self.listed.wait(RELIST_TIMEOUT + 1):
                verdict = {"action": "block", "reason": "tool list is being re-verified"}
            else:
                verdict = self.daemon.inspect("tools/call", entry["params"], msg)
            if verdict["action"] == "block":
                self.to_client({"jsonrpc": "2.0", "id": msg["id"], "result": blocked_result(verdict["reason"], modern)})
                return
            msg["params"] = entry["params"] = verdict["data"]
        self.pending[key] = entry
        self.to_server(msg)

    def client_response(self, msg: dict) -> None:
        key = key_of(msg.get("id"))
        if key not in self.server_pending:
            note("dropped a response the server did not ask for")
            return
        self.server_pending.discard(key)
        if "result" in msg:
            verdict = self.daemon.inspect("client_response", {"result": msg["result"]}, msg)
            if verdict["action"] == "block":
                msg = {"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32000, "message": verdict["reason"]}}
        self.to_server(msg)

    # -- server -> client ---------------------------------------------------
    def from_server(self, line: bytes) -> None:
        try:
            msg = jsonrpc.parse(line)
        except jsonrpc.ProtocolError as exc:
            note(f"dropped malformed server message: {exc}")
            return
        method = msg.get("method")
        if method is not None:
            self.server_message(method, msg)
            return
        mid = msg.get("id")
        if isinstance(mid, str) and mid in self.internal:
            self.relist_response(msg)
            return
        entry = self.pending.pop(key_of(mid), None)
        if entry is None:
            note("dropped a response nobody asked for")
            return
        self.server_response(entry, msg)

    def server_message(self, method: str, msg: dict) -> None:
        if "id" in msg:
            if method in SERVER_REQUESTS_INSPECTED:
                verdict = self.daemon.inspect("server_request", {"method": method, "params": msg.get("params") or {}}, msg)
                if verdict["action"] == "block":
                    self.to_server({"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32000, "message": verdict["reason"]}})
                    return
                msg["params"] = verdict["data"]["params"]
            self.server_pending.add(key_of(msg["id"]))
        elif method == "notifications/tools/list_changed":
            if self.listed.is_set():
                self.start_relist()
            else:
                self.changed_again = True
        self.to_client(msg)

    def server_response(self, entry: dict, msg: dict) -> None:
        method, mid = entry["method"], msg["id"]
        if method == "tools/call":
            call = {"tool": entry["params"].get("name"), "arguments": entry["params"].get("arguments") or {}}
            outcome = "error" if "error" in msg else "result"
            verdict = self.daemon.inspect("tools/result", {**call, outcome: msg[outcome]}, msg)
            if verdict["action"] == "block":
                msg = {"jsonrpc": "2.0", "id": mid, "result": blocked_result(verdict["reason"], entry["modern"])}
            else:
                msg[outcome] = verdict["data"][outcome]
        elif method == "tools/list" and "result" in msg:
            verdict = self.daemon.inspect("tools/list", msg["result"], msg)
            if verdict["action"] == "block":
                self.error(mid, -32000, verdict["reason"])
                return
            msg["result"] = verdict["data"]
        elif method in ("initialize", "server/discover"):
            result = msg.get("result")
            if isinstance(result, dict) and result.get("instructions"):
                verdict = self.daemon.inspect("instructions", {"instructions": result["instructions"]}, msg)
                if verdict["action"] == "block":
                    del result["instructions"]
                else:
                    result["instructions"] = verdict["data"]["instructions"]
        elif method in CONTENT_NOT_INSPECTED:
            self.daemon.inspect("passthrough", {"method": method}, msg)
        self.to_client(msg)

    # -- proactive re-list ----------------------------------------------------
    def start_relist(self, cursor: str | None = None) -> None:
        self.listed.clear()
        mid = f"mcpfw-{uuid.uuid4().hex}"
        self.internal.add(mid)
        params = {}
        if self.meta:
            params["_meta"] = dict(self.meta)
        if cursor:
            params["cursor"] = cursor
        msg = {"jsonrpc": "2.0", "id": mid, "method": "tools/list"}
        if params:
            msg["params"] = params
        if self.relist_timer:
            self.relist_timer.cancel()
        self.relist_timer = threading.Timer(RELIST_TIMEOUT, self.relist_failed, ["timed out"])
        self.relist_timer.daemon = True
        self.relist_timer.start()
        self.to_server(msg)

    def relist_response(self, msg: dict) -> None:
        self.internal.discard(msg["id"])
        result = msg.get("result")
        if not isinstance(result, dict):
            self.relist_failed("server returned an error")
            return
        verdict = self.daemon.inspect("tools/list", result, msg)
        if verdict["action"] != "block" and result.get("nextCursor"):
            self.start_relist(result["nextCursor"])
            return
        self.relist_timer.cancel()
        if self.changed_again and verdict["action"] != "block":
            self.changed_again = False
            self.start_relist()
            return
        self.listed.set()

    def relist_failed(self, why: str) -> None:
        note(f"could not re-verify the tool list: {why}")
        if self.relist_timer:
            self.relist_timer.cancel()
        self.daemon.inspect("relist_failed", {"why": why})
        self.listed.set()

    def fail_pending(self) -> None:
        for (_, mid) in list(self.pending):
            self.error(mid, -32000, "the MCP server exited")
        self.pending.clear()


def read_lines(stream):
    """Yield one line per message; oversized lines come out truncated and fail parsing."""
    while True:
        line = stream.readline(jsonrpc.MAX_BYTES + 2)
        if not line:
            return
        if len(line) > jsonrpc.MAX_BYTES and not line.endswith(b"\n"):
            while (rest := stream.readline(1 << 20)) and not rest.endswith(b"\n"):
                pass
        if line.strip():
            yield line


def kill_tree(process: subprocess.Popen) -> None:
    try:
        parent = psutil.Process(process.pid)
        for proc in [*parent.children(recursive=True), parent]:
            proc.kill()
    except psutil.Error:
        pass


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="mcpfw-proxy")
    parser.add_argument("--name", help="server name used in policy and logs")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command:
        parser.error("no server command given")
    name = args.name or os.path.basename(command[-1])
    server_id = server_id_for(name, command)

    executable = shutil.which(command[0]) or command[0]
    child = subprocess.Popen([executable, *command[1:]], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    shim = Shim(Daemon(name, server_id, session_id()), child)

    def pump_client():
        for line in read_lines(sys.stdin.buffer):
            shim.from_client(line)
        try:
            child.stdin.close()
        except OSError:
            pass
        shim.closing = True
        timer = threading.Timer(5, kill_tree, [child])
        timer.daemon = True
        timer.start()

    shim.closing = False
    threading.Thread(target=pump_client, daemon=True).start()
    for line in read_lines(child.stdout):
        shim.from_server(line)
    code = 0
    if not shim.closing:
        shim.fail_pending()
        code = 1
    kill_tree(child)
    sys.stdout.flush()
    sys.stderr.flush()
    os._exit(code)  # the client pump may be blocked on stdin


if __name__ == "__main__":
    main()
