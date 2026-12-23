"""Secret detection: known formats, keyword assignments, and Shannon entropy."""
from __future__ import annotations

import math
import re
from collections import Counter

FORMATS = [
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S)),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})")),
    ("slack_token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}")),
    ("stripe_key", re.compile(r"\b[rs]k_live_[0-9A-Za-z]{16,}")),
    ("api_key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
]
ASSIGNMENT = re.compile(
    r"(?i)\b(?:password|passwd|pwd|secret|api[_ -]?key|access[_ -]?key|(?:api[_ -]|auth[_ -])?token)\b"
    r"['\"]?\s*[:=]\s*['\"]?(?P<value>[^\s'\",;]{8,})"
)
CANDIDATE = re.compile(r"[A-Za-z0-9+/_-]{20,}")
KEYWORD = re.compile(r"(?i)key|token|secret|passw|pwd|credential|authorization|bearer")
MIN_ENTROPY = 3.5


def entropy(text: str) -> float:
    counts = Counter(text)
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values()) if text else 0.0


def redact(text: str) -> tuple[str, list[str]]:
    found: list[str] = []

    def mark(kind: str) -> str:
        found.append(kind)
        return f"[REDACTED:{kind}]"

    for kind, pattern in FORMATS:
        text = pattern.sub(lambda m, k=kind: mark(k), text)

    def assignment(match: re.Match) -> str:
        value = match["value"]
        if value[0] in "$<{[" or "(" in value or entropy(value) < 2.5:
            return match[0]
        return match[0][: match.start("value") - match.start()] + mark("assigned_secret")

    text = ASSIGNMENT.sub(assignment, text)

    def high_entropy(match: re.Match) -> str:
        value = match[0]
        mixed = any(c.isdigit() for c in value) and any(c.isalpha() for c in value)
        near = KEYWORD.search(match.string, max(0, match.start() - 40), match.start())
        return mark("high_entropy") if mixed and near and entropy(value) >= MIN_ENTROPY else value

    return CANDIDATE.sub(high_entropy, text), found


def redact_obj(obj, keep: frozenset[str] = frozenset()):
    """Redacted copy of a JSON value, plus what was found.

    Values under a key in `keep` are opaque protocol state and are left alone,
    as is base64 content that declares a mimeType.
    """
    found: list[str] = []

    def walk(value):
        if isinstance(value, str):
            clean, hits = redact(value)
            found.extend(hits)
            return clean
        if isinstance(value, list):
            return [walk(v) for v in value]
        if isinstance(value, dict):
            binary = {"data", "blob"} if "mimeType" in value else set()
            return {walk(k): v if k in keep or k in binary else walk(v) for k, v in value.items()}
        return value

    return walk(obj), found
