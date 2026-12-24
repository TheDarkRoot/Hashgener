"""JWT (JSON Web Token) HMAC secret cracker — HS256/HS384/HS512."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json

HTYPE = "jwt"
_HF = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}


def _b64u(b: bytes) -> bytes:
    return base64.urlsafe_b64encode(b).rstrip(b"=")


def detect(line: str) -> bool:
    line = line.strip()
    return line.startswith("eyJ") and line.count(".") == 2


def make_checker(line: str):
    h, p, s = line.strip().split(".")
    signing = (h + "." + p).encode()
    try:
        alg = json.loads(base64.urlsafe_b64decode(h + "===")).get("alg", "HS256").upper()
    except Exception:
        alg = "HS256"
    hf = _HF.get(alg, hashlib.sha256)

    def chk(cand: str) -> bool:
        return _b64u(hmac.new(cand.encode(), signing, hf).digest()).decode() == s

    return chk


def make_example(secret: str, alg: str = "HS256") -> str:
    hf = _HF[alg]
    head = _b64u(json.dumps({"alg": alg, "typ": "JWT"}).encode())
    pay = _b64u(json.dumps({"sub": "1234", "user": "admin"}).encode())
    signing = head + b"." + pay
    sig = _b64u(hmac.new(secret.encode(), signing, hf).digest())
    return (signing + b"." + sig).decode()
