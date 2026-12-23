"""Strict JSON-RPC 2.0 line codec.

The firewall only ever forwards what it parsed, so anything two parsers could
read differently (duplicate keys, NaN, batches, lone surrogates) is rejected.
"""
from __future__ import annotations

import json
import math

MAX_BYTES = 8 * 1024 * 1024


class ProtocolError(ValueError):
    pass


def _no_duplicates(pairs):
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ProtocolError("duplicate object key")
    return out


def _finite(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise ProtocolError("non-finite number")
    return value


def _no_constant(_):
    raise ProtocolError("non-finite number")


def _check_text(value) -> None:
    if isinstance(value, str):
        value.encode("utf-8")  # raises on lone surrogates
    elif isinstance(value, dict):
        for k, v in value.items():
            _check_text(k)
            _check_text(v)
    elif isinstance(value, list):
        for v in value:
            _check_text(v)


def parse(raw: bytes) -> dict:
    if len(raw) > MAX_BYTES:
        raise ProtocolError("message too large")
    try:
        msg = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_no_duplicates,
            parse_float=_finite,
            parse_constant=_no_constant,
        )
        _check_text(msg)
    except ProtocolError:
        raise
    except (ValueError, RecursionError) as exc:
        raise ProtocolError(f"invalid JSON: {type(exc).__name__}") from None
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
        raise ProtocolError("not a JSON-RPC 2.0 object")
    has_method = "method" in msg
    has_outcome = "result" in msg or "error" in msg
    if has_method == has_outcome or ("result" in msg and "error" in msg):
        raise ProtocolError("ambiguous message shape")
    if has_method and not isinstance(msg["method"], str):
        raise ProtocolError("method must be a string")
    if "id" in msg:
        mid = msg["id"]
        if isinstance(mid, bool) or not (mid is None or isinstance(mid, (str, int, float))):
            raise ProtocolError("invalid id")
    elif has_outcome:
        raise ProtocolError("response without id")
    return msg


def serialize(msg: dict) -> bytes:
    return json.dumps(msg, separators=(",", ":"), allow_nan=False).encode("ascii") + b"\n"
