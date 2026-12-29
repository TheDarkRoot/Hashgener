"""NetNTLMv2 cracker (hashcat mode 5600).

Format:  user::domain:serverChallenge:ntProof:blob
"""
from __future__ import annotations

import hashlib
import hmac

from ..core.util import is_hex, md4_bytes

HTYPE = "netntlmv2"


def detect(line: str) -> bool:
    line = line.strip()
    if "::" not in line:
        return False
    parts = line.split(":")
    # user, '', domain, serverchallenge, ntproof, blob  -> 6 fields
    if len(parts) != 6:
        return False
    schal, proof, blob = parts[3], parts[4], parts[5]
    # proof is a 16-byte MD5 (32 hex); challenge and blob must be valid hex too.
    return (len(proof) == 32 and is_hex(proof) and is_hex(schal)
            and len(schal) % 2 == 0 and is_hex(blob) and len(blob) % 2 == 0)


def make_checker(line: str):
    user, _blank, domain, schal, proof, blob = line.strip().split(":")
    schal_b = bytes.fromhex(schal)
    blob_b = bytes.fromhex(blob)
    proof_b = bytes.fromhex(proof)
    ident = (user.upper() + domain).encode("utf-16le")

    def chk(cand: str) -> bool:
        nt = md4_bytes(cand.encode("utf-16le"))
        v2 = hmac.new(nt, ident, hashlib.md5).digest()
        return hmac.new(v2, schal_b + blob_b, hashlib.md5).digest() == proof_b

    return chk


def make_example(password: str, user: str = "admin", domain: str = "CORP",
                 schal_hex: str = "1122334455667788",
                 blob_hex: str = "01010000000000000011223344556677") -> str:
    nt = md4_bytes(password.encode("utf-16le"))
    ident = (user.upper() + domain).encode("utf-16le")
    v2 = hmac.new(nt, ident, hashlib.md5).digest()
    proof = hmac.new(v2, bytes.fromhex(schal_hex) + bytes.fromhex(blob_hex), hashlib.md5).digest()
    return f"{user}::{domain}:{schal_hex}:{proof.hex()}:{blob_hex}"
