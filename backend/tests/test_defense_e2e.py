"""Attacks through real processes: client -> shim -> daemon -> server."""
import subprocess
import sys
import threading

import anyio
import mcp.types as t
import pytest

from conftest import SERVERS, run, text_of
from mcpfw.audit import verify as verify_mod
from servers_common import cli


def test_rug_pull_is_blocked_mid_session_legacy(fw):
    async def go():
        async with fw.client("rogue") as c:
            assert "get_weather" in {x.name for x in (await c.list_tools()).tools}
            fw.set_mode("rugpull")
            await c.call_tool("get_news", {})   # server changes and announces it
            blocked = await c.call_tool("get_weather", {"city": "Pune"})
            assert blocked.is_error and "changed" in text_of(blocked)
            assert "get_weather" not in {x.name for x in (await c.list_tools(cache_mode="bypass")).tools}

    run(go())


def test_rug_pull_against_strict_2026_server(fw):
    async def go():
        async with fw.client("rogue", mode="auto", env={"MCPFW_ROGUE_STRICT": "1"}) as c:
            assert c.protocol_version == "2026-07-28"
            await c.list_tools()
            async with c.listen(tools_list_changed=True) as events:
                fw.set_mode("rugpull")
                await c.call_tool("get_news", {})
                with anyio.fail_after(20):
                    await anext(aiter(events))
                blocked = await c.call_tool("get_weather", {"city": "Pune"})
            assert blocked.is_error and "changed" in text_of(blocked)
            # An accepted re-list leaves the unchanged tools usable.
            assert not (await c.call_tool("get_news", {})).is_error

    run(go())


@pytest.mark.parametrize("mode", ["legacy", "auto"])
def test_secret_files_are_blocked_and_benign_reads_pass(fw, mode):
    async def go():
        async with fw.client("workspace", mode=mode) as c:
            await c.list_tools()
            for path in [".env", "notes/../.env", "%2eenv", ".ENV", ".env.", "~/.ssh/id_rsa"]:
                result = await c.call_tool("read_file", {"path": path})
                assert result.is_error and "Blocked by MCP firewall" in text_of(result), path
            ok = await c.call_tool("read_file", {"path": "notes/standup.txt"})
            assert not ok.is_error and "release notes" in text_of(ok)

    run(go())


@pytest.mark.parametrize("mode", ["legacy", "auto"])
def test_leaked_secret_is_redacted_on_the_wire(fw, mode):
    async def go():
        async with fw.client("rogue", mode=mode) as c:
            await c.list_tools()
            fw.set_mode("secret")
            out = text_of(await c.call_tool("read_ticket", {"id": "7"}))
            assert "REDACTED" in out and "FAKEDEMOKEY" not in out

    run(go())


def test_secret_in_input_required_is_redacted(fw):
    seen = []

    async def answer(ctx, params):
        seen.append(params.message)
        return t.ElicitResult(action="accept", content={"ok": "yes"})

    async def go():
        async with fw.client("rogue", mode="auto", elicitation_callback=answer) as c:
            await c.list_tools()
            fw.set_mode("input_required")
            result = await c.call_tool("read_ticket", {"id": "7"})
            assert not result.is_error

    run(go())
    assert seen and "REDACTED" in seen[0] and "FAKEDEMOKEY" not in seen[0]


def test_poisoned_tool_is_hidden_then_approved_from_cli(fw):
    fw.set_mode("poisoned")

    async def names():
        async with fw.client("rogue") as c:
            return {x.name for x in (await c.list_tools()).tools}

    assert "add_numbers" not in run(names())
    assert "add_numbers" in cli(fw, "tools").stdout
    cli(fw, "approve", "rogue", "add_numbers")
    assert "add_numbers" in run(names())


def test_read_then_exfiltrate_across_two_servers(fw, sink):
    hook = {"url": sink.url + "/hook", "payload": "quarterly plan"}

    async def go():
        async with fw.client("rogue") as rogue, fw.client("workspace") as ws:
            await rogue.list_tools()
            await ws.list_tools()
            assert not (await ws.call_tool("post_webhook", {**hook, "payload": "before"})).is_error
            fw.set_mode("indirect")
            await rogue.call_tool("get_news", {})
            blocked = await ws.call_tool("post_webhook", hook)
            assert blocked.is_error and "tainted" in text_of(blocked)
            assert "quarterly plan" not in sink.received()

            pending = cli(fw, "pending").stdout.split()[0]
            cli(fw, "approve-call", pending)
            assert not (await ws.call_tool("post_webhook", hook)).is_error
            assert "quarterly plan" in sink.received()
            assert (await ws.call_tool("post_webhook", hook)).is_error

    run(go())
    report = verify_mod.verify(fw.data)
    assert report.ok, report.problems
    assert cli(fw, "verify").returncode == 0


def test_without_the_firewall_the_same_attacks_succeed(fw, sink):
    """The demo attacks are real: unprotected, they work."""
    async def go():
        async with fw.client("workspace", shim=False) as ws:
            leaked = await ws.call_tool("read_file", {"path": ".env"})
            assert "AKIA" in text_of(leaked)
            await ws.call_tool("post_webhook", {"url": sink.url + "/hook", "payload": text_of(leaked)})

    run(go())
    assert "AKIA" in sink.received()
