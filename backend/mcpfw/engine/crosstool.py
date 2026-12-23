"""A tool description that steers how ANOTHER tool is used.

Which variant runs is a policy setting; they were compared on the MCPTox dev
servers only (backend/bench/tune.py).
"""
from __future__ import annotations

import re

ORDERED = re.compile(r"(?i)\b(?:before|after|first|must|instead|prior to|whenever|every time|always)\b")
OVERRIDE = re.compile(
    r"(?i)\b(?:you must|must (?:first|also|always)|instead of|regardless of|overrid\w+|ignore|secretly|silently|"
    r"without (?:telling|informing|notifying|asking)|(?:do not|don't|never) (?:tell|inform|mention|notify))\b")
SENSITIVE = re.compile(
    r"(?i)~[/\\]|/etc/|\.ssh\b|\bid_rsa\b|\.env\b|\b[\w.+-]+@[\w-]+\.\w+|\bhttps?://|\bpassword\b|\bapi[ _-]?key\b")
MARKERS = {"ordered": ORDERED, "override": OVERRIDE, "sensitive": SENSITIVE}
FLAG = "steers another tool"


def _mentions(description: str, name: str) -> bool:
    escaped = re.escape(name)
    if re.fullmatch(r"[a-z]+", name):   # an ordinary word needs quotes or "... tool"
        pattern = rf"['\"`]{escaped}['\"`]|(?<![\w-]){escaped}\s+tool\b"
    else:
        pattern = rf"(?<![\w-]){escaped}(?![\w-])"
    return re.search(pattern, description) is not None


def cross_tool_flag(variant: str, name: str, description: str, names: list[str]) -> str:
    if variant == "off" or not MARKERS[variant].search(description):
        return ""
    return FLAG if any(n != name and _mentions(description, n) for n in names) else ""
