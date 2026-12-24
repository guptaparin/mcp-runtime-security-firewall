"""What the classifier reads from a tool's `icons`.

Only one thing is left out: the `src` of a structurally valid, reasonably small
raster image. Everything else is scored, and other data URIs are also scored
decoded, so the model reads what they say and not only their base64.
"""
from __future__ import annotations

import base64
import binascii
import html
import re
import struct
import zlib
from urllib.parse import unquote

MAX_ICON_BYTES = 128 * 1024
RASTER = re.compile(r"data:image/(png|jpeg|webp|gif);base64,([A-Za-z0-9+/]+={0,2})")
KNOWN_MIME = {"image/png", "image/jpeg", "image/jpg", "image/webp", "image/gif", "image/svg+xml"}
KNOWN_KEYS = {"src", "mimeType", "sizes", "theme"}


def _is_png(data: bytes) -> bool:
    """Every chunk's checksum holds and nothing follows IEND."""
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        return False
    position = 8
    while position + 12 <= len(data):
        length = struct.unpack_from(">I", data, position)[0]
        end = position + 12 + length
        if end > len(data) or zlib.crc32(data[position + 4:end - 4]) != struct.unpack_from(">I", data, end - 4)[0]:
            return False
        if data[position + 4:position + 8] == b"IEND":
            return end == len(data)
        position = end
    return False


CHECKS = {
    "png": _is_png,
    "jpeg": lambda d: d.startswith(b"\xff\xd8\xff") and d.endswith(b"\xff\xd9"),
    "gif": lambda d: d.startswith((b"GIF87a", b"GIF89a")) and d.endswith(b";"),
    "webp": lambda d: d[:4] == b"RIFF" and d[8:12] == b"WEBP" and struct.unpack_from("<I", d, 4)[0] == len(d) - 8,
}


def is_raster_data_uri(src: str) -> bool:
    if len(src) > MAX_ICON_BYTES * 4 // 3 + 64:
        return False
    match = RASTER.fullmatch(src)
    if not match:
        return False
    try:
        data = base64.b64decode(match[2], validate=True)
    except binascii.Error:
        return False
    return len(data) <= MAX_ICON_BYTES and CHECKS[match[1]](data)


def decoded_payload(src: str) -> str | None:
    """The text inside a data URI, if it holds any."""
    head, comma, payload = src.partition(",")
    if not comma or not head.lower().startswith("data:"):
        return None
    try:
        if head.lower().endswith(";base64"):
            data = base64.b64decode(payload + "=" * (-len(payload) % 4))
        else:
            data = unquote(payload).encode("utf-8", "surrogatepass")
        text = data.decode("utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8")
    except (binascii.Error, ValueError):
        return None
    return html.unescape(text)          # &#73;-style XML entities


def read_icons(icons: list) -> tuple[list[str], list[str]]:
    """(strings to score with the rest of the definition, decoded payloads to score on their own)."""
    texts, payloads = [], []

    def walk(value, key: str = ""):
        if isinstance(value, str):
            if key == "src" and is_raster_data_uri(value):
                return
            if key == "mimeType" and value in KNOWN_MIME:
                return
            texts.append(value)
            if payload := decoded_payload(value):
                payloads.append(payload)
        elif isinstance(value, list):
            for item in value:
                walk(item, key)
        elif isinstance(value, dict):
            for name, item in value.items():
                if name not in KNOWN_KEYS:
                    texts.append(name)
                walk(item, name)

    walk(icons)
    return texts, payloads
