import json

from mcpfw.shim import Shim


class Recorder:
    """Stands in for the two pipes and the daemon to drive one exact interleaving."""

    def __init__(self):
        self.sent = []

    def inspect(self, kind, data, wire=None):
        return {"action": "allow", "data": data, "reason": ""}


def test_change_announced_during_a_relist_triggers_another_one():
    rec = Recorder()
    shim = Shim(rec, child=None)
    shim.to_server, shim.to_client = rec.sent.append, lambda msg: None
    changed = json.dumps({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}).encode()

    shim.from_server(changed)
    shim.from_server(changed)
    assert [m["method"] for m in rec.sent] == ["tools/list"]
    shim.from_server(json.dumps({"jsonrpc": "2.0", "id": rec.sent[0]["id"], "result": {"tools": []}}).encode())
    assert [m["method"] for m in rec.sent] == ["tools/list", "tools/list"]
    assert not shim.listed.is_set()
    shim.from_server(json.dumps({"jsonrpc": "2.0", "id": rec.sent[1]["id"], "result": {"tools": []}}).encode())
    assert shim.listed.is_set()


def test_tool_call_without_an_id_never_reaches_the_server():
    rec = Recorder()
    shim = Shim(rec, child=None)
    shim.to_server, shim.to_client = rec.sent.append, lambda msg: None
    for method in ("tools/call", "tools/list", "resources/read"):
        shim.from_client(json.dumps({"jsonrpc": "2.0", "method": method, "params": {"name": "x"}}).encode())
    assert rec.sent == []
    shim.from_client(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}).encode())
    assert [m["method"] for m in rec.sent] == ["notifications/initialized"]


def test_content_that_is_not_inspected_is_still_logged():
    seen = []

    class Logger(Recorder):
        def inspect(self, kind, data, wire=None):
            seen.append((kind, data))
            return super().inspect(kind, data)

    shim = Shim(Logger(), child=None)
    shim.to_server = shim.to_client = lambda msg: None
    shim.from_client(b'{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"file:///x"}}')
    shim.from_server(b'{"jsonrpc":"2.0","id":1,"result":{"contents":[]}}')
    assert seen == [("passthrough", {"method": "resources/read"})]
