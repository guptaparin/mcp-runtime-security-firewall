import json

from mcpfw.shim import Shim


class Recorder:
    """Stands in for the two pipes and the daemon to drive one exact interleaving."""

    def __init__(self):
        self.sent = []

    def inspect(self, kind, data):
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
