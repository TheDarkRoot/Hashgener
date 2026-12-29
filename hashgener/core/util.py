"""Shared low-level helpers."""
from __future__ import annotations

import hashlib

_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


def enc(x: str) -> bytes:
    return x.encode("utf-8")


def md4_bytes(data: bytes) -> bytes:
    """MD4 digest as bytes; falls back to passlib's pure-python MD4."""
    try:
        h = hashlib.new("md4")
        h.update(data)
        return h.digest()
    except Exception:
        from passlib.crypto.digest import lookup_hash
        return lookup_hash("md4").const(data).digest()


def md4_hex(data: bytes) -> str:
    return md4_bytes(data).hex()


def is_hex(s: str) -> bool:
    """True for a non-empty string of only hex digits (0-9a-fA-F).

    Correct hash-shape test: an all-digit value (e.g. an 8-char CRC32 like
    '12345678') or an all-letter one (e.g. a 32-char MD5 of only a-f) is still
    valid hex. The old ``hexish`` wrongly required a letter+digit mix, so such
    hashes were reported as 'unknown'.
    """
    return bool(s) and all(c in _HEX_DIGITS for c in s)


# Backwards-compatible alias (older name). Prefer ``is_hex``.
def hexish(s: str) -> bool:
    return is_hex(s)
