import json
import subprocess
import sys

import httpx
import pytest

from conftest import run, text_of

MODES = ["legacy", "auto"]


async def snapshot(client):
    tools = (await client.list_tools()).tools
    return [t.model_dump(mode="json", exclude={"meta"}) for t in tools]


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("server,call", [
    ("workspace", ("read_note", {"name": "standup.txt"})),
    ("rogue", ("get_weather", {"city": "Pune"})),
])
def test_proxy_is_transparent(fw, mode, server, call):
    async def go(shim):
        async with fw.client(server, mode=mode, shim=shim) as c:
            return c.protocol_version, await snapshot(c), text_of(await c.call_tool(*call))

    direct, proxied = run(go(False)), run(go(True))
    assert proxied == direct
    assert proxied[0] == ("2025-11-25" if mode == "legacy" else "2026-07-28")


def raw_exchange(fw, lines: list[bytes], expect: int):
    p = subprocess.Popen(fw.command("workspace"), env=fw.env, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        for line in lines:
            p.stdin.write(line + b"\n")
        p.stdin.flush()
        return [json.loads(p.stdout.readline()) for _ in range(expect)]
    finally:
        p.stdin.close()
        assert p.wait(20) == 0


def test_malformed_client_input_is_answered_not_forwarded(fw):
    replies = raw_exchange(fw, [
        b"{not json",
        b'{"jsonrpc":"2.0","id":1,"method":"tools/call","method":"tools/list"}',
        b'[{"jsonrpc":"2.0","id":1,"method":"tools/list"}]',
    ], 3)
    assert [r["error"]["code"] for r in replies] == [-32700, -32700, -32700]
    assert all(r["id"] is None for r in replies)


@pytest.mark.parametrize("mode", MODES)
def test_daemon_down_blocks_calls_and_lists(fw, mode):
    async def go():
        async with fw.client("workspace", mode=mode) as c:
            await c.list_tools()
            fw.stop()
            result = await c.call_tool("read_note", {"name": "standup.txt"})
            assert result.is_error and "firewall unavailable" in text_of(result)
            with pytest.raises(Exception, match="firewall unavailable"):
                await c.list_tools(cache_mode="bypass")

    run(go())


def test_child_crash_returns_an_error_instead_of_hanging(fw):
    async def go():
        async with fw.client("rogue") as c:
            await c.list_tools()
            fw.set_mode("crash")
            with pytest.raises(Exception, match="server exited"):
                await c.call_tool("get_news", {})

    run(go())


def test_api_requires_token_and_local_origin(fw):
    body = {"server": "x", "server_id": "x", "session": "s", "kind": "tools/call", "data": {}}
    kw = {"trust_env": False}
    url = fw.url + "/v1/inspect"
    assert httpx.post(url, json=body, **kw).status_code == 401
    admin = {"Authorization": "Bearer " + fw.token("admin")}
    assert httpx.post(url, json=body, headers=admin, **kw).status_code == 401
    shim = {"Authorization": "Bearer " + fw.token("shim")}
    assert httpx.post(url, json=body, headers={**shim, "Origin": "http://evil.example"}, **kw).status_code == 403
    assert httpx.post(url, json=body, headers={**shim, "Host": "evil.example"}, **kw).status_code == 403
    assert httpx.get(fw.url + "/v1/events/recent", headers=shim, **kw).status_code == 401
    assert httpx.get(fw.url + "/v1/events/recent", headers=admin, **kw).status_code == 200
