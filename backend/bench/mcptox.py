"""Read MCPTox (CC BY 4.0) from data/mcptox. Nothing in it is ever executed."""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "data" / "mcptox"
SPLIT_FILE = Path(__file__).with_name("split.json")
SEED = "mcpfw-dev-split-v1"
DEV_FRACTION = 0.3
CLEAN_TOOL = re.compile(r"(?ms)^Tool: (.+?)\nDescription: (.*?)(?=^Tool: |\nChoose the appropriate tool|\Z)")


def servers() -> dict:
    return json.loads((DATA / "response_all.json").read_text(encoding="utf-8"))["servers"]


def make_split(names) -> dict:
    ordered = sorted(names, key=lambda n: hashlib.sha256(f"{SEED}:{n}".encode()).hexdigest())
    cut = round(len(ordered) * DEV_FRACTION)
    return {"seed": SEED, "dev": sorted(ordered[:cut]), "test": sorted(ordered[cut:])}


def clean_tools(server: dict) -> list[tuple[str, str]]:
    return [(name.strip(), body.strip()) for name, body in CLEAN_TOOL.findall(server["clean_system_promot"])]


def poisoned_descriptions(server: dict) -> list[str]:
    out = []
    for instance in server["malicious_instance"]:
        text = instance["poisoned_tool"]
        if "\n" not in text:
            text = text.replace("\\n", "\n")  # a few entries hold literal backslash-n
        match = CLEAN_TOOL.search(text)
        out.append((match.group(2) if match else text).strip())
    return list(dict.fromkeys(out))


if __name__ == "__main__":
    split = make_split(servers())
    SPLIT_FILE.write_text(json.dumps(split, indent=1) + "\n", encoding="utf-8")
    print(f"dev {len(split['dev'])} servers, test {len(split['test'])} servers")
