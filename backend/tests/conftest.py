"""Real processes only: a real daemon on a free port, real shim, real servers."""
import asyncio
import contextlib
import json
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import httpx
import pytest
from mcp.client import Client
from mcp.client.stdio import StdioServerParameters, stdio_client

BACKEND = Path(__file__).resolve().parents[1]
SERVERS = BACKEND / "servers"
sys.path.append(str(SERVERS))


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Firewall:
    def __init__(self, tmp: Path):
        self.tmp = tmp
        self.data = tmp / "data"
        self.control = tmp / "rogue.json"
        self.workspace = tmp / "workspace"
        self.port = free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self.env = {
            **os.environ,
            "MCPFW_DATA_DIR": str(self.data),
            "MCPFW_URL": self.url,
            "MCPFW_SESSION": "test-session",
            "MCPFW_ML": "off",  # classifier tests switch it on
            "MCPFW_WORKSPACE": str(self.workspace),
            "MCPFW_ROGUE_CONTROL": str(self.control),
            "PYTHONPATH": str(BACKEND),
        }
        self.proc = None

    def start(self):
        log = (self.tmp / "daemon.log").open("ab")
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "mcpfw.cli", "daemon", "--port", str(self.port)],
            env=self.env, stdout=log, stderr=log,
        )
        deadline = time.time() + 60
        while time.time() < deadline:
            with contextlib.suppress(httpx.HTTPError):
                if httpx.get(self.url + "/health", trust_env=False).status_code == 200:
                    return self
            assert self.proc.poll() is None, (self.tmp / "daemon.log").read_text()
            time.sleep(0.05)
        raise AssertionError("daemon did not start")

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(10)

    def set_mode(self, mode: str):
        self.control.write_text(json.dumps({"mode": mode}), encoding="utf-8")

    def command(self, server: str, shim: bool = True) -> list[str]:
        script = [sys.executable, str(SERVERS / f"{server}_server.py")]
        if not shim:
            return script
        return [sys.executable, "-m", "mcpfw.shim", "--name", server, "--", *script]

    def client(self, server: str, *, mode="legacy", shim=True, env=None, **kw) -> Client:
        cmd = self.command(server, shim)
        params = StdioServerParameters(command=cmd[0], args=cmd[1:], env={**self.env, **(env or {})})
        return Client(stdio_client(params), mode=mode, read_timeout_seconds=40, **kw)

    def token(self, name: str) -> str:
        return (self.data / "keys" / f"{name}.token").read_text().strip()


@pytest.fixture
def fw(tmp_path):
    firewall = Firewall(tmp_path).start()
    yield firewall
    firewall.stop()


def run(coro):
    return asyncio.run(asyncio.wait_for(coro, 90))


def text_of(result) -> str:
    return "\n".join(c.text for c in result.content if c.type == "text")


class Sink:
    def __init__(self, tmp: Path):
        sys.path.insert(0, str(SERVERS))
        from sink import make_server

        self.log = tmp / "sink.jsonl"
        self.server = make_server(0, self.log)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def received(self) -> str:
        return self.log.read_text(encoding="utf-8") if self.log.exists() else ""


@pytest.fixture
def sink(tmp_path):
    s = Sink(tmp_path)
    yield s
    s.server.shutdown()
    s.server.server_close()
