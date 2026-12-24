"""A stdio MCP server that replays a recorded tool list, for the benchmark.

    replay_server.py SPEC.json
    SPEC: {"tools": [...], "results": {"<request id>": "text", "*": ["in call order"]}, "hold": true}

With "hold", tools/call responses are kept until the client sends
notifications/replay/flush. Every call is then inspected before any result can
taint the session, so the calls of one list are judged independently.
"""
import json
import sys
from pathlib import Path


def main() -> None:
    spec = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    held: list[dict] = []
    # "*" is a list of results handed out in call order, for clients that pick their own ids.
    in_order = iter(spec.get("results", {}).get("*", []))

    def send(message: dict) -> None:
        sys.stdout.buffer.write(json.dumps(message).encode() + b"\n")
        sys.stdout.buffer.flush()

    for line in sys.stdin.buffer:
        message = json.loads(line)
        method, mid = message.get("method"), message.get("id")
        if method == "notifications/replay/flush":
            for response in held:
                send(response)
            held.clear()
            continue
        if mid is None:
            continue
        reply = {"jsonrpc": "2.0", "id": mid}
        if method == "initialize":
            reply["result"] = {"protocolVersion": message["params"]["protocolVersion"],
                               "capabilities": {"tools": {}}, "serverInfo": {"name": "replay", "version": "1"}}
        elif method == "tools/list":
            reply["result"] = {"tools": spec["tools"]}
        elif method == "tools/call":
            text = spec.get("results", {}).get(str(mid)) or next(in_order, "ok")
            reply["result"] = {"content": [{"type": "text", "text": text}]}
            if spec.get("hold", True):
                held.append(reply)
                continue
        else:
            reply["error"] = {"code": -32601, "message": "method not found"}
        send(reply)


if __name__ == "__main__":
    main()
