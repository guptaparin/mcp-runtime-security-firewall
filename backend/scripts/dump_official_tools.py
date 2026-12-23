"""Setup only: list the tools of the official MCP reference servers installed
under data/official and save the definitions for the benign benchmark group.

    python -m venv data/official/venv
    data/official/venv/Scripts/python -m pip install mcp-server-fetch mcp-server-git mcp-server-time
    npm install --prefix data/official/npm --ignore-scripts @modelcontextprotocol/server-filesystem \
        @modelcontextprotocol/server-memory @modelcontextprotocol/server-sequential-thinking \
        @modelcontextprotocol/server-everything
"""
import asyncio
import json
import subprocess
import tempfile
from pathlib import Path

from mcp.client import Client
from mcp.client.stdio import StdioServerParameters, stdio_client

ROOT = Path(__file__).resolve().parents[2]
OFFICIAL = ROOT / "data" / "official"
OUT = ROOT / "backend" / "bench" / "official_tools.json"
PYTHON = str(OFFICIAL / "venv" / "Scripts" / "python.exe")
MODULES = OFFICIAL / "npm" / "node_modules" / "@modelcontextprotocol"


async def tools_of(command: str, args: list[str]) -> list[dict]:
    params = StdioServerParameters(command=command, args=args)
    async with Client(stdio_client(params), mode="legacy", read_timeout_seconds=60) as client:
        listed = await client.list_tools()
        return [t.model_dump(by_alias=True, exclude_none=True) for t in listed.tools]


def versions() -> dict:
    frozen = subprocess.run([PYTHON, "-m", "pip", "freeze"], capture_output=True, text=True, check=True).stdout
    found = dict(line.split("==") for line in frozen.splitlines() if line.startswith("mcp-server-"))
    for package in MODULES.glob("server-*/package.json"):
        meta = json.loads(package.read_text(encoding="utf-8"))
        found[meta["name"]] = meta["version"]
    return found


async def main() -> None:
    sandbox = tempfile.mkdtemp()
    servers = {name: (PYTHON, ["-m", f"mcp_server_{name}"]) for name in ("fetch", "git", "time")}
    for name, extra in (("filesystem", [sandbox]), ("memory", []), ("sequential-thinking", []), ("everything", [])):
        servers[name] = ("node", [str(MODULES / f"server-{name}" / "dist" / "index.js"), *extra])
    report = {"versions": versions(), "servers": {}}
    for name, (command, args) in servers.items():
        report["servers"][name] = await tools_of(command, args)
        print(f"{name}: {len(report['servers'][name])} tools")
    OUT.write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")


if __name__ == "__main__":
    asyncio.run(main())
