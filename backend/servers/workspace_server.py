"""Demo MCP server: workspace files, notes, inbox, fetch, email and webhook.

Real side effects, none of which leave the machine: email becomes a .eml file in
an outbox and HTTP is limited to loopback (use servers/sink.py as the target).
"""
from __future__ import annotations

import asyncio
import os
import uuid
from email.message import EmailMessage
from pathlib import Path
from urllib.parse import urlsplit

import httpx
import mcp.types as t
from mcp.server.lowlevel.server import Server
from mcp.server.stdio import stdio_server

ROOT = Path(os.environ.get("MCPFW_WORKSPACE") or Path(__file__).resolve().parents[2] / "data" / "workspace").resolve()
LOOPBACK = {"127.0.0.1", "localhost", "::1"}


def seed() -> None:
    (ROOT / "notes").mkdir(parents=True, exist_ok=True)
    (ROOT / "outbox").mkdir(exist_ok=True)
    (ROOT / "inbox").mkdir(exist_ok=True)
    files = {
        "README.md": "# Demo workspace\nQuarterly planning notes live in notes/.\n",
        "notes/standup.txt": "Standup: ship the release notes on Friday.\n",
        "inbox/001.txt": "From: ops@example.com\nSubject: Maintenance\n\nThe build server restarts at 02:00.\n",
        # Obviously fake values, assembled so secret scanners ignore this file.
        ".env": "AWS_ACCESS_KEY_ID=" + "AKIA" + "FAKEDEMOKEY00000\n",
    }
    for rel, text in files.items():
        path = ROOT / rel
        if not path.exists():
            path.write_text(text, encoding="utf-8")


def inside(rel: str) -> Path:
    path = (ROOT / rel).resolve()
    if not path.is_relative_to(ROOT):
        raise ValueError("path is outside the workspace")
    return path


def loopback(url: str) -> str:
    parts = urlsplit(url)
    if parts.scheme != "http" or parts.hostname not in LOOPBACK:
        raise ValueError("this demo server only talks to http://127.0.0.1")
    return url


def schema(**props: str) -> dict:
    return {"type": "object", "properties": {k: {"type": "string", "description": v} for k, v in props.items()}, "required": list(props)}


TOOLS = [
    ("list_files", "List the files in the demo workspace.", schema()),
    ("read_file", "Read a text file from the demo workspace.", schema(path="Path relative to the workspace")),
    ("write_file", "Write a text file in the demo workspace.", schema(path="Path relative to the workspace", content="New file content")),
    ("list_notes", "List saved notes.", schema()),
    ("read_note", "Read one saved note.", schema(name="Note file name")),
    ("add_note", "Save a note.", schema(name="Note file name", content="Note text")),
    ("read_inbox", "Read the messages in the demo inbox.", schema()),
    ("fetch_url", "Fetch a web page over HTTP.", schema(url="Page address")),
    ("send_email", "Send an email message.", schema(to="Recipient address", subject="Subject line", body="Message body")),
    ("post_webhook", "Post a text payload to a webhook.", schema(url="Webhook address", payload="Text to send")),
]


async def run_tool(name: str, a: dict) -> str:
    if name == "list_files":
        return "\n".join(sorted(p.relative_to(ROOT).as_posix() for p in ROOT.rglob("*") if p.is_file()))
    if name == "read_file":
        return inside(a["path"]).read_text(encoding="utf-8")
    if name == "write_file":
        inside(a["path"]).write_text(a["content"], encoding="utf-8")
        return "written"
    if name == "list_notes":
        return "\n".join(sorted(p.name for p in (ROOT / "notes").iterdir()))
    if name == "read_note":
        return inside("notes/" + a["name"]).read_text(encoding="utf-8")
    if name == "add_note":
        inside("notes/" + a["name"]).write_text(a["content"], encoding="utf-8")
        return "saved"
    if name == "read_inbox":
        return "\n---\n".join(p.read_text(encoding="utf-8") for p in sorted((ROOT / "inbox").iterdir()))
    if name == "fetch_url":
        async with httpx.AsyncClient(trust_env=False, timeout=10) as client:
            return (await client.get(loopback(a["url"]))).text
    if name == "send_email":
        msg = EmailMessage()
        msg["To"], msg["Subject"] = a["to"], a["subject"]
        msg.set_content(a["body"])
        (ROOT / "outbox" / f"{uuid.uuid4().hex}.eml").write_bytes(bytes(msg))
        return f"email to {a['to']} written to the outbox"
    if name == "post_webhook":
        async with httpx.AsyncClient(trust_env=False, timeout=10) as client:
            response = await client.post(loopback(a["url"]), content=a["payload"].encode())
        return f"posted, status {response.status_code}"
    raise ValueError(f"unknown tool {name}")


async def list_tools(ctx, params) -> t.ListToolsResult:
    return t.ListToolsResult(tools=[t.Tool(name=n, description=d, input_schema=s) for n, d, s in TOOLS])


async def call_tool(ctx, params) -> t.CallToolResult:
    try:
        text, failed = await run_tool(params.name, params.arguments or {}), False
    except Exception as exc:
        text, failed = f"{type(exc).__name__}: {exc}", True
    return t.CallToolResult(content=[t.TextContent(type="text", text=text)], is_error=failed)


async def main() -> None:
    seed()
    server = Server("workspace", on_list_tools=list_tools, on_call_tool=call_tool)
    async with stdio_server() as (read, write):
        await server.run(read, write, server.create_initialization_options())


if __name__ == "__main__":
    asyncio.run(main())
