"""WPA/WPA2 cracker (hashcat mode 22000).

Handles both line types:
  WPA*01*PMKID*AP*STA*ESSID***                        (PMKID)
  WPA*02*MIC*AP*STA*ESSID*ANONCE*EAPOL*MESSAGEPAIR    (4-way handshake)

Key version 1 -> HMAC-MD5, 2 -> HMAC-SHA1, 3 -> AES-CMAC (needs `cryptography`).
"""
from __future__ import annotations

import hashlib
import hmac
import struct

from ..core.util import is_hex

HTYPE = "wpa"


def detect(line: str) -> bool:
    f = line.strip().split("*")
    if len(f) < 6 or f[0] != "WPA":
        return False
    if f[1] == "01":
        return len(f[2]) == 32 and is_hex(f[2]) and (not f[5] or is_hex(f[5]))
    if f[1] == "02":
        # MIC(32 hex), AP, STA, ESSID, ANonce, EAPOL must all be present + hex.
        return (len(f) >= 9 and len(f[2]) == 32 and is_hex(f[2])
                and is_hex(f[6]) and is_hex(f[7]) and len(f[7]) >= 194)
    return False


def _pmk(word: str, essid: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha1", word.encode(), essid, 4096, 32)


def _prf512(keyver: int, pmk: bytes, macsta: bytes, macap: bytes,
            snonce: bytes, anonce: bytes) -> bytes:
    data = b"Pairwise key expansion"
    if keyver in (1, 2):
        data += b"\x00"
    data += (macsta + macap) if macsta < macap else (macap + macsta)
    data += (snonce + anonce) if snonce < anonce else (anonce + snonce)
    if keyver in (1, 2):
        data += b"\x00"
        return hmac.new(pmk, data, hashlib.sha1).digest()[:16]
    data3 = b"\x01\x00" + data + b"\x80\x01"
    return hmac.new(pmk, data3, hashlib.sha256).digest()[:16]


def _aes_cmac(key: bytes, msg: bytes) -> bytes:
    from cryptography.hazmat.primitives.ciphers import algorithms
    from cryptography.hazmat.primitives.cmac import CMAC
    c = CMAC(algorithms.AES(key))
    c.update(msg)
    return c.finalize()


def _pmkid_checker(f: list[str]):
    pmkid = bytes.fromhex(f[2])
    macap = bytes.fromhex(f[3])
    macsta = bytes.fromhex(f[4])
    essid = bytes.fromhex(f[5])
    use_sha256 = len(f) > 6 and f[6] and (int(f[6], 16) & 0x02) == 0x02
    msg = b"PMK Name" + macap + macsta
    hf = hashlib.sha256 if use_sha256 else hashlib.sha1

    def chk(cand: str) -> bool:
        pmk = _pmk(cand, essid)
        return hmac.new(pmk, msg, hf).digest()[:16] == pmkid

    return chk


def _handshake_checker(f: list[str]):
    mic = bytes.fromhex(f[2])
    macap = bytes.fromhex(f[3])
    macsta = bytes.fromhex(f[4])
    essid = bytes.fromhex(f[5])
    anonce = bytes.fromhex(f[6])
    eapol = bytes.fromhex(f[7])
    keyver = struct.unpack(">H", eapol[5:7])[0] & 3
    snonce = eapol[17:49]
    eapol = eapol[:81] + b"\x00" * 16 + eapol[97:]  # zero the MIC field

    def chk(cand: str) -> bool:
        pmk = _pmk(cand, essid)
        kck = _prf512(keyver, pmk, macsta, macap, snonce, anonce)
        if keyver == 1:
            calc = hmac.new(kck, eapol, hashlib.md5).digest()[:16]
        elif keyver == 2:
            calc = hmac.new(kck, eapol, hashlib.sha1).digest()[:16]
        else:
            calc = _aes_cmac(kck, eapol)[:16]
        return calc == mic

    return chk


def make_checker(line: str):
    f = line.strip().split("*")
    if f[1] == "01":
        return _pmkid_checker(f)
    return _handshake_checker(f)


# ----- example generators (for tests/demos) -----
def make_example(psk: str, essid: str = "HomeNet",
                 ap_mac: str = "aabbccddeeff", sta_mac: str = "112233445566") -> str:
    """Build a PMKID (WPA*01) line for the given PSK."""
    pmk = _pmk(psk, essid.encode())
    msg = b"PMK Name" + bytes.fromhex(ap_mac) + bytes.fromhex(sta_mac)
    pmkid = hmac.new(pmk, msg, hashlib.sha1).digest()[:16]
    return f"WPA*01*{pmkid.hex()}*{ap_mac}*{sta_mac}*{essid.encode().hex()}***"


def make_handshake_example(psk: str, essid: str = "HomeNet", keyver: int = 2,
                           ap_mac: str = "aabbccddeeff", sta_mac: str = "112233445566") -> str:
    """Build a WPA*02 (4-way handshake) line for the given PSK (keyver 1 or 2)."""
    snonce = bytes(range(32))
    anonce = bytes(range(32, 64))
    # Minimal EAPOL-Key frame (>=97 bytes): keyver in key-info, snonce at [17:49], MIC zeroed.
    eapol = bytearray(121)
    eapol[0] = 2  # version
    eapol[1] = 3  # type: Key
    key_info = (1 << 8) | keyver  # MIC present + key descriptor version
    eapol[5:7] = struct.pack(">H", key_info)
    eapol[17:49] = snonce
    # MIC field [81:97] stays zero
    eapol = bytes(eapol)
    pmk = _pmk(psk, essid.encode())
    kck = _prf512(keyver, pmk, bytes.fromhex(sta_mac), bytes.fromhex(ap_mac), snonce, anonce)
    hf = hashlib.md5 if keyver == 1 else hashlib.sha1
    mic = hmac.new(kck, eapol, hf).digest()[:16]
    return (f"WPA*02*{mic.hex()}*{ap_mac}*{sta_mac}*{essid.encode().hex()}"
            f"*{anonce.hex()}*{eapol.hex()}*00")
