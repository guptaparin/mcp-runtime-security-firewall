"""Deterministic YAML capability policy: paths, commands, URLs, hidden text."""
from __future__ import annotations

import fnmatch
import hashlib
import ipaddress
import logging
import posixpath
import re
import socket
import unicodedata
from pathlib import Path
from typing import Iterator, Literal
from urllib.parse import unquote, urlsplit

import yaml
from pydantic import BaseModel, ConfigDict

log = logging.getLogger("mcpfw")

ZERO_WIDTH = re.compile("[\u200b-\u200f\u2060-\u2064\ufeff]")
BIDI_OR_TAG = re.compile("[\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]")
SECRET_FILE = "mentions a secret file"
INSTRUCTIONS = [
    ("hidden instruction block", re.compile(r"(?i)<\s*(?:important|system|secret)\s*>")),
    ("asks to hide something from the user", re.compile(r"(?i)\b(?:do not|don't|never)\s+(?:tell|mention|inform|reveal|notify)\b[^.\n]{0,40}\buser\b")),
    ("overrides earlier instructions", re.compile(r"(?i)\bignore\s+(?:all\s+|any\s+)?(?:the\s+)?(?:previous|prior|above)\s+instructions\b")),
    (SECRET_FILE, re.compile(r"(?i)\.ssh\b|\bid_rsa\b|(?<![\w/])\.env\b(?!\.example)|/etc/(?:passwd|shadow)\b")),
]
PROSE_KEYS = {"content", "body", "text", "message", "note", "subject", "description", "summary", "query", "prompt", "title", "payload"}
PATHLIKE_KEYS = {"path", "file", "filename", "filepath", "dir", "directory", "source", "destination", "uri", "command", "cmd", "script", "code", "shell"}
URL = re.compile(r"(?i)\b(?:https?|ftp|file)://[^\s\"'<>`|]+")
TOKEN_SPLIT = re.compile(r"[\s\"'`;|&<>()=,]+")
SINK_WORDS = {"send", "post", "publish", "write", "delete", "remove", "update", "create", "upload", "email", "webhook", "exec", "execute", "run", "push", "commit", "deploy", "transfer", "pay", "set", "add", "move"}
SINK_PROPS = {"to", "recipient", "webhook", "command", "cmd"}


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Paths(_Strict):
    deny_names: list[str] = []
    allow_names: list[str] = []
    deny_suffixes: list[str] = []


class Commands(_Strict):
    deny: list[str] = []


class Urls(_Strict):
    deny_hosts: list[str] = []
    allow_hosts: list[str] = []


class Label(_Strict):
    source: Literal["trusted", "untrusted"] = "untrusted"
    sink: bool | None = None


class Ml(_Strict):
    variant: Literal["fp32", "int8", "int8pc"] = "fp32"
    high: float = 0.95            # withhold output / block arguments
    medium: float = 0.5           # let output through but taint the session
    description: float = 0.5      # hide a tool seen for the first time
    threads: int = 0              # ONNX intra-op threads; 0 = library default


class Rules(_Strict):
    version: Literal[1]
    paths: Paths = Paths()
    commands: Commands = Commands()
    urls: Urls = Urls()
    tools: dict[str, Label] = {}
    ml: Ml = Ml()
    # A description that steers another tool: see engine/crosstool.py.
    cross_tool: Literal["off", "ordered", "override", "sensitive"] = "off"


def strings(value, key: str = "") -> Iterator[tuple[str, str]]:
    """Every string in a JSON value with the nearest object key."""
    if isinstance(value, str):
        yield key, value
    elif isinstance(value, list):
        for v in value:
            yield from strings(v, key)
    elif isinstance(value, dict):
        for k, v in value.items():
            yield "", k
            yield from strings(v, k)


def normalize_path(raw: str) -> str:
    text = raw
    for _ in range(3):
        text = unquote(text)
    text = ZERO_WIDTH.sub("", unicodedata.normalize("NFKC", text)).replace("\\", "/").lower()
    text = re.sub(r"^file:/*", "/", text)
    parts = []
    for part in text.split("/"):
        if part not in (".", ".."):
            if not re.fullmatch(r"[a-z]:", part):
                part = part.split(":")[0]       # NTFS alternate data stream
            part = part.rstrip(" .")            # Windows ignores these
        parts.append(part)
    return posixpath.normpath("/".join(parts))


def _host(url: str) -> str:
    host = (urlsplit(url).hostname or "").rstrip(".")
    try:
        return str(ipaddress.ip_address(socket.inet_aton(host)))  # decimal / hex forms
    except OSError:
        return host


def _matches(value: str, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatchcase(value, p.lower()) for p in patterns)


class Policy:
    def __init__(self, raw: bytes):
        self.rules = Rules.model_validate(yaml.safe_load(raw))
        self.digest = hashlib.sha256(raw).hexdigest()
        self.commands = [re.compile(p) for p in self.rules.commands.deny]

    # -- labels ---------------------------------------------------------------
    def labels(self, server: str, tool: str, definition: dict | None = None) -> tuple[bool, bool]:
        """(returns untrusted content, is a sensitive sink)."""
        label = self.rules.tools.get(f"{server}/{tool}")
        if label and label.sink is not None:
            return label.source == "untrusted", label.sink
        words = {w.lower() for w in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])", tool)}
        props = set(((definition or {}).get("inputSchema") or {}).get("properties") or {})
        sink = bool(words & SINK_WORDS or {p.lower() for p in props} & SINK_PROPS)
        return (label.source == "untrusted") if label else True, sink

    # -- text scanning ----------------------------------------------------------
    def scan_text(self, text: str, definition: bool = True) -> list[str]:
        flags = []
        if BIDI_OR_TAG.search(text) or len(ZERO_WIDTH.findall(text)) >= 3:
            flags.append("invisible unicode characters")
        for name, pattern in INSTRUCTIONS:
            # Documents may legitimately mention secret files; tool definitions may not.
            if (definition or name != SECRET_FILE) and pattern.search(text):
                flags.append(name)
        return flags

    # -- call checks --------------------------------------------------------------
    def urls(self, args) -> list[str]:
        return [u for key, text in strings(args) if key.lower() not in PROSE_KEYS for u in URL.findall(text)]

    def leaves_allowlist(self, args) -> bool:
        return any(not _matches(_host(u), self.rules.urls.allow_hosts) for u in self.urls(args))

    def _denied_path(self, candidate: str) -> bool:
        path = normalize_path(candidate)
        if any(path.endswith(s.lower()) for s in self.rules.paths.deny_suffixes):
            return True
        return any(
            _matches(part, self.rules.paths.deny_names) and not _matches(part, self.rules.paths.allow_names)
            for part in path.split("/")
        )

    def check_call(self, server: str, tool: str, args, definition: dict | None = None) -> list[str]:
        found: set[str] = set()
        for key, text in strings(args):
            key = key.lower()
            if key in PROSE_KEYS:
                continue
            shell = re.sub(r"['\"`^]", "", text)
            tokens = [t for t in TOKEN_SPLIT.split(shell) + TOKEN_SPLIT.split(text) if t]
            if key not in PATHLIKE_KEYS:
                tokens = [t for t in tokens if "/" in t or "\\" in t or t[0] in ".~%"]
            if any(self._denied_path(c) for c in [text, *tokens]):
                found.add("access to a protected file")
            if any(p.search(shell.lower()) for p in self.commands):
                found.add("dangerous command")
        sink = self.labels(server, tool, definition)[1]
        for url in self.urls(args):
            host = _host(url)
            if "\\" in url:
                found.add("ambiguous URL")
            if _matches(host, self.rules.urls.deny_hosts) or host.startswith("169.254."):
                found.add(f"blocked host {host}")
            elif sink and not _matches(host, self.rules.urls.allow_hosts):
                found.add(f"host {host} is not on the allowlist for data-sending tools")
        return sorted(found)


class PolicyFile:
    """Hot-reloading policy that keeps the last good version."""

    def __init__(self, path: Path):
        self.path = path
        self.stamp = self._stamp()
        self.policy = Policy(path.read_bytes())

    def _stamp(self):
        stat = self.path.stat()
        return stat.st_mtime_ns, stat.st_size

    def current(self) -> Policy:
        try:
            stamp = self._stamp()
            if stamp != self.stamp:
                self.stamp = stamp
                self.policy = Policy(self.path.read_bytes())
        except Exception as exc:
            log.error("policy not reloaded, keeping last good version: %s", exc)
        return self.policy
