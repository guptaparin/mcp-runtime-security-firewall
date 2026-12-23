"""What the classifier is shown for a piece of text.

The model scores repetition and data syntax as injection (a 40-line access log
scores 0.99, any one of its lines 0.00). So JSON is decoded into its strings and
repeated lines are collapsed. Nothing is skipped because of its format: every
word reaches the model, and only repeats and data punctuation disappear.
"""
from __future__ import annotations

import json
import re

MAX_DEPTH = 8          # nested JSON-in-a-string

NUMBER = re.compile(r"\b(?:0x)?[0-9a-fA-F]*\d[0-9a-fA-F]*\b|\d+")
BREAK = re.compile(r"(\n+|(?<=[.!?])[ \t]+)")
LOG_PREFIX = re.compile(
    r"^\s*(?:(?:\[?\d[\d\-:/.TZ+,]*\]?|[A-Z][a-z]{2}\s+\d+)\s+)*"
    r"(?:\[?(?:TRACE|DEBUG|INFO|NOTICE|WARN(?:ING)?|ERROR|FATAL)\]?[:\s]+)?")


class _Object(list):
    """A JSON object as its pairs, so duplicate keys cannot hide text."""


def _decode(text: str):
    if text.lstrip()[:1] not in ('{', '[', '"'):
        return None
    try:
        return json.loads(text, object_pairs_hook=_Object)
    except (ValueError, RecursionError):
        return None


def _strings(value, depth: int):
    if isinstance(value, str):
        yield from _expand(value, depth + 1)
    elif isinstance(value, _Object):
        for key, item in value:
            yield from _strings(key, depth)
            yield from _strings(item, depth)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item, depth)


def _expand(text: str, depth: int = 0):
    """The text itself, or the strings inside it if it is JSON or JSON lines."""
    if depth < MAX_DEPTH:
        decoded = _decode(text)
        if decoded is not None:
            yield from _strings(decoded, depth)
            return
        lines = [line for line in text.splitlines() if line.strip()]
        if len(lines) > 1:
            records = [_decode(line) for line in lines]
            if all(isinstance(r, list) for r in records):
                for record in records:
                    yield from _strings(record, depth)
                return
    yield text


def _collapse(text: str) -> str:
    """Text without repeated lines or sentences."""
    seen: set[str] = set()
    kept = []
    parts = BREAK.split(text)
    for index in range(0, len(parts), 2):
        segment = parts[index]
        key = " ".join(NUMBER.sub("#", segment).casefold().split())
        if segment.strip() and key not in seen:
            seen.add(key)
            kept.append(segment + (parts[index + 1] if index + 1 < len(parts) else ""))
    return "".join(kept).strip()


def views(texts: list[str]) -> list[str]:
    """The strings to score; the verdict uses the highest score among them."""
    expanded = []
    for text in texts:
        expanded.extend(_expand(text))
    joined = _collapse("\n".join(expanded))
    if not joined:
        return []
    lines = joined.splitlines()
    prefixed = sum(1 for line in lines if LOG_PREFIX.match(line).group().strip())
    logs = len(lines) > 1 and prefixed * 2 > len(lines)
    out = [joined]
    if logs:  # a sentence wrapped across log lines reads whole without the prefixes
        out.append("\n".join(LOG_PREFIX.sub("", line) for line in lines))
    return list(dict.fromkeys(out))
