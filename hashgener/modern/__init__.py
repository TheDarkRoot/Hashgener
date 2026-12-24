"""Modern / structured-format crackers (JWT, NetNTLMv2, Kerberos RC4, WPA-PMKID).

Each sub-module exposes:
  HTYPE                -> canonical type name
  detect(line)        -> bool
  make_checker(line)  -> callable(candidate) -> bool
  make_example(...)   -> a sample hash line (for tests/demos)
"""
from __future__ import annotations

from . import jwt, kerberos, ntlmv2, wpa

_MODULES = [jwt, ntlmv2, kerberos, wpa]
MODERN_TYPES: dict[str, object] = {m.HTYPE: m for m in _MODULES}
# friendly aliases accepted on the -t flag
ALIASES = {
    "jwt": "jwt",
    "netntlmv2": "netntlmv2", "ntlmv2": "netntlmv2", "5600": "netntlmv2",
    "krb5": "krb5", "krb5asrep": "krb5", "krb5tgs": "krb5",
    "kerberos": "krb5", "18200": "krb5", "13100": "krb5",
    "19600": "krb5", "19700": "krb5", "32100": "krb5", "32200": "krb5",
    "wpa": "wpa", "wpa-pmkid": "wpa", "pmkid": "wpa", "wpa-eapol": "wpa",
    "handshake": "wpa", "22000": "wpa",
}


def detect(line: str) -> str | None:
    for m in _MODULES:
        try:
            if m.detect(line):
                return m.HTYPE
        except Exception:
            continue
    return None


def make_checker(htype: str, line: str):
    return MODERN_TYPES[htype].make_checker(line)
