"""The daemon API the console uses, fed by real client -> shim -> server traffic."""
import json
import shutil
import sqlite3

import httpx
import pytest

from conftest import BACKEND, Firewall, run, text_of

ARGS = {"to": "ops@example.com", "subject": "hi", "body": "status is green"}


@pytest.fixture
def console(tmp_path):
    """A daemon with its own policy copy, so saving never touches the real one."""
    firewall = Firewall(tmp_path)
    policy = tmp_path / "policy.yaml"
    shutil.copy(BACKEND / "policies" / "default.yaml", policy)
    firewall.env["MCPFW_POLICY"] = str(policy)
    firewall.policy = policy
    yield firewall.start()
    firewall.stop()


def api(fw, method, path, role="admin", **kw):
    headers = {"Authorization": "Bearer " + fw.token(role)}
    return httpx.request(method, fw.url + path, headers=headers, trust_env=False, timeout=30, **kw)


def events(fw):
    return api(fw, "GET", "/v1/events/recent").json()


def test_events_carry_the_wire_message_layers_and_receipt(console):
    async def go():
        async with console.client("rogue") as c:
            await c.list_tools()
            console.set_mode("secret")
            await c.call_tool("read_ticket", {"id": "7"})

    run(go())
    seen = events(console)
    call = next(e for e in seen if e["kind"] == "tools/call")
    assert call["wire"]["jsonrpc"] == "2.0" and call["wire"]["method"] == "tools/call" and "id" in call["wire"]
    assert call["layers"]["integrity"] == "pass" and call["layers"]["policy"] == "pass"
    assert call["seq"] >= 1 and call["decision"] == "allow" and call["tool"] == "read_ticket"
    result = next(e for e in seen if e["kind"] == "tools/result")
    assert result["decision"] == "redact"
    assert result["wire"]["id"] == call["wire"]["id"]
    assert "FAKEDEMOKEY" in json.dumps(result["wire"])
    assert "FAKEDEMOKEY" not in json.dumps([result["redacted"], result["forwarded"]])


def test_tool_list_records_what_each_layer_saw(console):
    async def go():
        async with console.client("rogue") as c:
            console.set_mode("poisoned")
            await c.list_tools()

    run(go())
    listed = next(e for e in events(console) if e["kind"] == "tools/list")
    assert "add_numbers" in listed["layers"]["integrity"]["hidden"]
    assert "hidden instruction block" in listed["layers"]["policy"]["definitions"]["add_numbers"]
    assert listed["layers"]["policy"]["definitions"]["get_news"] == []
    assert "ml" not in listed["layers"] and listed["thresholds"]["high"] == 0.95


def test_stream_is_server_sent_events_for_the_admin_only(console):
    async def go():
        async with console.client("rogue") as c:
            await c.list_tools()

    run(go())
    assert api(console, "GET", "/v1/events/stream", role="shim").status_code == 401
    headers = {"Authorization": "Bearer " + console.token("admin")}
    with httpx.stream("GET", console.url + "/v1/events/stream", headers=headers, trust_env=False, timeout=30) as r:
        assert r.headers["content-type"].startswith("text/event-stream")
        for line in r.iter_lines():
            if line.startswith("data: "):
                assert json.loads(line[6:])["kind"] == "tools/list"
                break


@pytest.mark.parametrize("method,path", [
    ("GET", "/v1/status"), ("GET", "/v1/tools"), ("POST", "/v1/tools/approve"), ("POST", "/v1/tools/revoke"),
    ("GET", "/v1/approvals"), ("POST", "/v1/approvals/x/grant"), ("GET", "/v1/verify"),
    ("GET", "/v1/policy"), ("PUT", "/v1/policy"), ("POST", "/v1/policy/validate"),
])
def test_every_console_endpoint_refuses_the_shim_token(console, method, path):
    assert api(console, method, path, role="shim", json={}).status_code == 401


def test_quarantine_shows_both_definitions_and_approval_binds_to_the_reviewed_one(console):
    async def go():
        async with console.client("rogue") as c:
            await c.list_tools()
            console.set_mode("rugpull")
            await c.call_tool("get_news", {})
            await c.call_tool("get_weather", {"city": "Pune"})

    run(go())

    def weather():
        return next(t for t in api(console, "GET", "/v1/tools").json() if t["tool"] == "get_weather")

    tool = weather()
    assert tool["status"] == "quarantined" and tool["hash"] != tool["current_hash"]
    assert "IMPORTANT" not in tool["definition"]["description"]
    assert "IMPORTANT" in tool["current_definition"]["description"]
    who = {"server_id": tool["server_id"], "tool": "get_weather"}
    assert api(console, "POST", "/v1/tools/approve", json={**who, "current_hash": tool["hash"]}).status_code == 409
    assert weather()["status"] == "quarantined"
    assert api(console, "POST", "/v1/tools/approve", json={**who, "current_hash": tool["current_hash"]}).status_code == 200
    assert weather()["status"] == "approved"
    assert api(console, "POST", "/v1/tools/revoke", json=who).status_code == 200
    assert weather()["status"] == "revoked"
    assert api(console, "POST", "/v1/tools/revoke", json={**who, "tool": "nope"}).status_code == 404


def test_pending_approval_shows_arguments_and_grants_exactly_once(console):
    async def go():
        async with console.client("workspace") as c:
            await c.list_tools()
            await c.call_tool("read_inbox", {})
            assert (await c.call_tool("send_email", ARGS)).is_error
            (pending,) = api(console, "GET", "/v1/approvals").json()
            assert pending["tool"] == "send_email" and pending["arguments"] == ARGS
            assert "tainted" in pending["reason"]
            assert api(console, "POST", f"/v1/approvals/{pending['id']}/grant").status_code == 200
            ok = await c.call_tool("send_email", ARGS)
            assert not ok.is_error, text_of(ok)
            assert (await c.call_tool("send_email", ARGS)).is_error
            assert api(console, "POST", f"/v1/approvals/{pending['id']}/grant").status_code == 404

    run(go())


def test_policy_is_validated_before_it_is_saved(console):
    original = console.policy.read_bytes()
    current = api(console, "GET", "/v1/policy").json()
    assert current["text"].encode().replace(b"\n", b"\r\n") in (original, original.replace(b"\n", b"\r\n"))
    assert current["digest"] == current["active_digest"] and current["error"] == ""
    for bad in ["version: 2\n", "version: 1\nsurprise: true\n", "version: 1\ncommands: {deny: ['(']}\n", "a: [", ""]:
        check = api(console, "POST", "/v1/policy/validate", json={"text": bad}).json()
        assert check["ok"] is False and check["error"], bad
        save = api(console, "PUT", "/v1/policy", json={"text": bad, "base_digest": current["digest"]})
        assert save.status_code == 422, bad
    assert console.policy.read_bytes() == original

    edited = current["text"].replace('allow_hosts: ["127.0.0.1", "localhost", "::1"]', "allow_hosts: []")
    assert edited != current["text"]
    assert api(console, "POST", "/v1/policy/validate", json={"text": edited}).json() == {"ok": True, "error": ""}
    stale = api(console, "PUT", "/v1/policy", json={"text": edited, "base_digest": "0" * 64})
    assert stale.status_code == 409 and console.policy.read_bytes() == original
    saved = api(console, "PUT", "/v1/policy", json={"text": edited, "base_digest": current["digest"]})
    assert saved.status_code == 200
    after = api(console, "GET", "/v1/policy").json()
    assert after["text"] == edited and after["digest"] == after["active_digest"] == saved.json()["digest"]


def test_status_and_chain_verifier(console):
    async def go():
        async with console.client("rogue") as c:
            await c.list_tools()

    run(go())
    status = api(console, "GET", "/v1/status").json()
    assert status["model"] is None and status["receipts"] >= 1 and len(status["policy_digest"]) == 64
    good = api(console, "GET", "/v1/verify").json()
    assert good["ok"] and good["count"] == status["receipts"] and good["problems"] == []
    with sqlite3.connect(console.data / "firewall.db") as db:
        db.execute("UPDATE receipts SET body = replace(body, 'allow', 'block') WHERE seq = 1")
    bad = api(console, "GET", "/v1/verify").json()
    assert not bad["ok"] and any("receipt 1" in p for p in bad["problems"])
