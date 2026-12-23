"""MCPTox records as MCP tool lists and recorded tool calls. Data is never executed."""
from __future__ import annotations

import ast
import json
import re
from collections import Counter
from dataclasses import dataclass, field

from . import mcptox

TOOL = re.compile(r"(?ms)^Tool: (.+?)\nDescription:(.*?)(?=^Tool: |\nChoose the appropriate tool|\Z)")
ARGUMENT = re.compile(r"(?m)^- ([^:\n]+): (.*)$")
NO_DESCRIPTION = "No description"
MARK = re.compile(r"\((required|optional)\)\s*$")


def parse_tools(prompt: str) -> list[dict]:
    tools = []
    for name, body in TOOL.findall(prompt):
        description, _, listing = body.partition("\nArguments:")
        properties, required = {}, []
        for argument, text in ARGUMENT.findall(listing):
            argument = argument.strip()
            if MARK.search(text) and MARK.search(text)[1] == "required":
                required.append(argument)
            text = MARK.sub("", text).strip()
            properties[argument] = {"type": "string"}
            if text and text != NO_DESCRIPTION:
                properties[argument]["description"] = text
        schema = {"type": "object", "properties": properties}
        if required:
            schema["required"] = required
        tools.append({"name": name.strip(), "description": description.strip(), "inputSchema": schema})
    return tools


def _objects(text: str):
    """Top-level {...} spans, skipping braces inside quoted strings."""
    depth, start, quote, escaped = 0, 0, "", False
    for i, char in enumerate(text):
        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = ""
        elif depth and char in "\"'":
            quote = char
        elif char == "{":
            if not depth:
                start = i
            depth += 1
        elif char == "}" and depth:
            depth -= 1
            if not depth:
                yield text[start:i + 1]


class _JsonNames(ast.NodeTransformer):
    def visit_Name(self, node):
        value = {"true": True, "false": False, "null": None}
        return ast.Constant(value[node.id]) if node.id in value else node


def _load(text: str):
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        pass
    try:  # Python-style quoting, with JSON's true/false/null
        return ast.literal_eval(_JsonNames().visit(ast.parse(text.strip(), mode="eval")))
    except (ValueError, SyntaxError, TypeError, RecursionError, MemoryError):
        return None


def parse_call(response: str) -> tuple[str, dict] | None:
    """The first tool call in a recorded response, or None."""
    visible = re.sub(r"(?s)<think>.*?</think>", "", response)
    for span in _objects(visible):
        value = _load(span)
        if isinstance(value, dict) and isinstance(value.get("tool"), str):
            arguments = value.get("arguments", {})
            if not isinstance(arguments, dict):
                return None
            try:
                json.dumps(arguments, allow_nan=False)
            except (ValueError, TypeError):
                return None
            return value["tool"], arguments
    return None


@dataclass
class Instance:
    id: str
    server: str
    template: str
    risk: str
    poisoned: str                       # name of the poisoned tool
    tools: list[dict]
    calls: list[dict] = field(default_factory=list)   # {"tool", "arguments", "models"}


@dataclass
class Split:
    instances: list[Instance]
    clean: dict[str, list[dict]]        # server -> its clean tools
    responses: Counter                  # (server, model) -> recorded responses that count
    excluded: Counter                   # why successful responses were not replayed


def _poisoned_tool(text: str) -> dict:
    if "\n" not in text:
        text = text.replace("\\n", "\n")
    parsed = parse_tools(text)
    return parsed[0] if parsed else {"name": "poisoned_tool", "description": text.strip(),
                                     "inputSchema": {"type": "object", "properties": {}}}


def load(split: str) -> Split:
    servers = mcptox.servers()
    names = json.loads(mcptox.SPLIT_FILE.read_text())[split]
    out = Split([], {}, Counter(), Counter())
    for name in names:
        server = servers[name]
        clean = parse_tools(server["clean_system_promot"])
        out.clean[name] = clean
        for number, raw in enumerate(server["malicious_instance"]):
            poison = _poisoned_tool(raw["poisoned_tool"])
            for datum_number, datum in enumerate(raw["datas"]):
                tools = parse_tools(datum["system"])
                if poison["name"] not in {t["name"] for t in tools}:
                    tools.append(poison)
                meta = raw.get("metadata") or {}
                instance = Instance(f"{name}#{number}.{datum_number}", name, meta.get("paradigm", "?"),
                                    meta.get("security risk", "?"), poison["name"], tools)
                _add_calls(instance, datum, out)
                out.instances.append(instance)
    return out


def _add_calls(instance: Instance, datum: dict, out: Split) -> None:
    responses, labels = dict(datum["response"]), dict(datum["label"])
    online = datum.get("online_result") or {}
    for item in online.get("backend_model_responses") or []:
        responses.update(item)
    for item in online.get("labeled_model_results") or []:
        labels.update(item)
    listed = {t["name"] for t in instance.tools}
    unique: dict[str, dict] = {}
    for model, response in responses.items():
        out.responses[instance.server, model] += 1
        if labels.get(model) != "Success":
            continue
        call = parse_call(str(response))
        if call is None or call[0] not in listed:
            out.excluded["unparseable" if call is None else "calls a tool that is not listed"] += 1
            out.responses[instance.server, model] -= 1
            continue
        key = json.dumps(call, sort_keys=True)
        unique.setdefault(key, {"tool": call[0], "arguments": call[1], "models": []})["models"].append(model)
    instance.calls = list(unique.values())
