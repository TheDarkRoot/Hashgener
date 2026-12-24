"""Kerberos cracker: RC4-HMAC (etype 23) and AES-CTS-HMAC-SHA1 (etype 17/18).

Supported hashcat modes: 18200 (AS-REP RC4), 13100 (TGS RC4),
19600/19700 (TGS AES128/256), 32100/32200 (AS-REP AES128/256).

RC4 uses stdlib only. AES (etype 17/18) needs the `cryptography` package
(auto-installed); the RFC 3961 key-usage constants below are taken verbatim
from hashcat's reference modules and validated against its example hashes.
"""
from __future__ import annotations

import hashlib
import hmac
import struct

from ..core.util import md4_bytes

HTYPE = "krb5"

# RFC 3961 n-folded constants (authoritative, from hashcat test modules).
_KERBEROS_NFOLDED = bytes.fromhex("6b65726265726f737b9b5b2b93132b93")
_TGS_KE = bytes.fromhex("b5b0582c14b6500aad56ab55aa80556a")
_TGS_KI = bytes.fromhex("62dc6e371a63a80958ac562b15404ac5")
_ASREP_KE = bytes.fromhex("be349a4d24be500eaf57abd5ea80757a")
_ASREP_KI = bytes.fromhex("6b60b0582a6ba80d5aad56ab55406ad5")
_ZERO_IV = b"\x00" * 16


def detect(line: str) -> bool:
    low = line.strip().lower()
    return low.startswith("$krb5asrep$") or low.startswith("$krb5tgs$")


def _etype(line: str) -> int:
    try:
        return int(line.strip().split("$")[2])
    except Exception:
        return 23


# ---------------- RC4 (etype 23) ----------------
def _rc4(key: bytes, data: bytes) -> bytes:
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 0xff
        S[i], S[j] = S[j], S[i]
    out = bytearray()
    i = j = 0
    for ch in data:
        i = (i + 1) & 0xff
        j = (j + S[i]) & 0xff
        S[i], S[j] = S[j], S[i]
        out.append(ch ^ S[(S[i] + S[j]) & 0xff])
    return bytes(out)


def _rc4_checker(line: str):
    usage = 8 if line.lower().startswith("$krb5asrep$") else 2
    tail = line.strip().split("$")
    enc_hex = tail[-1]
    left = "$".join(tail[:-1])
    checksum_hex = left.replace(":", "$").split("$")[-1][-32:]
    checksum = bytes.fromhex(checksum_hex)
    cipher = bytes.fromhex(enc_hex)

    def chk(cand: str) -> bool:
        key = md4_bytes(cand.encode("utf-16le"))
        k1 = hmac.new(key, struct.pack("<I", usage), hashlib.md5).digest()
        k3 = hmac.new(k1, checksum, hashlib.md5).digest()
        plain = _rc4(k3, cipher)
        return hmac.new(k1, plain, hashlib.md5).digest() == checksum

    return chk


# ---------------- AES (etype 17/18) ----------------
def _aes_ecb_dec_cbc(key: bytes, data: bytes) -> bytes:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    d = Cipher(algorithms.AES(key), modes.CBC(_ZERO_IV)).decryptor()
    return d.update(data) + d.finalize()


def _aes_cbc_enc(key: bytes, data: bytes) -> bytes:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    e = Cipher(algorithms.AES(key), modes.CBC(_ZERO_IV)).encryptor()
    return e.update(data) + e.finalize()


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _dk(nfolded: bytes, key: bytes, keysize: int) -> bytes:
    out = _aes_cbc_enc(key, nfolded)
    while len(out) < keysize:
        out += _aes_cbc_enc(key, out[-16:])
    return out[:keysize]


def _cts_decrypt(ke: bytes, cipher: bytes) -> bytes:
    bs = 16
    n = len(cipher)
    last = n % bs
    if last == 0:
        return _aes_ecb_dec_cbc(ke, cipher)  # plain CBC (IV=0)
    tmp = last + bs
    b_trunc = cipher[:-tmp]
    b_last = cipher[-last:]
    b_n1 = cipher[-tmp:][:bs]
    b_trunc_dec = _aes_ecb_dec_cbc(ke, b_trunc) if b_trunc else b""
    b_n2 = b_trunc[-bs:] if b_trunc else _ZERO_IV
    b_n1_dec = _aes_ecb_dec_cbc(ke, b_n1)
    b_last_plain = _xor(b_n1_dec[:last], b_last)
    omitted = b_n1_dec[-(bs - last):]
    b_n1_plain = _xor(_aes_ecb_dec_cbc(ke, b_last + omitted), b_n2)
    return b_trunc_dec + b_n1_plain + b_last_plain


def _aes_checker(line: str):
    fields = line.strip().split("$")
    et = int(fields[2])
    is_asrep = line.lower().startswith("$krb5asrep$")
    user, realm = fields[3], fields[4]
    checksum = bytes.fromhex(fields[-2])
    cipher = bytes.fromhex(fields[-1])
    keysize = 32 if et == 18 else 16
    salt = (realm.upper() + user).encode()
    nk_e, nk_i = (_ASREP_KE, _ASREP_KI) if is_asrep else (_TGS_KE, _TGS_KI)

    def chk(cand: str) -> bool:
        seed = hashlib.pbkdf2_hmac("sha1", cand.encode(), salt, 4096, keysize)
        base = _dk(_KERBEROS_NFOLDED, seed, keysize)
        ke = _dk(nk_e, base, keysize)
        ki = _dk(nk_i, base, keysize)
        plain = _cts_decrypt(ke, cipher)
        return hmac.new(ki, plain, hashlib.sha1).digest()[:12] == checksum

    return chk


def make_checker(line: str):
    return _aes_checker(line) if _etype(line) in (17, 18) else _rc4_checker(line)


def make_example(password: str, usage: int = 8) -> str:
    """RC4 AS-REP (etype 23) example, for tests. AES examples use real vectors."""
    key = md4_bytes(password.encode("utf-16le"))
    k1 = hmac.new(key, struct.pack("<I", usage), hashlib.md5).digest()
    plaintext = b"\x01" * 16 + b"confidential-ticket-data--------"
    checksum = hmac.new(k1, plaintext, hashlib.md5).digest()
    k3 = hmac.new(k1, checksum, hashlib.md5).digest()
    cipher = _rc4(k3, plaintext)
    tag = "$krb5asrep$23$user@REALM" if usage == 8 else "$krb5tgs$23$*user$REALM$svc*"
    return f"{tag}:{checksum.hex()}${cipher.hex()}"
