"""Shared low-level helpers."""
from __future__ import annotations

import hashlib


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


def hexish(s: str) -> bool:
    """True for a non-empty hex-looking string (mixed letters+digits, alnum)."""
    return bool(s) and not s.isdigit() and not s.isalpha() and s.isalnum()
