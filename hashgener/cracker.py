#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Hasher v3.2.0 - Advanced Hybrid Hash Cracker (Python 3) - Fully Automated Edition
# Author: TheDarkRoot - https://github.com/TheDarkRoot

from __future__ import annotations

import argparse
import binascii
import concurrent.futures
import csv
import gzip
import hashlib
import io
import itertools
import json
import multiprocessing as mp
import os
import shutil
import string
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.parse
import urllib.request
from collections.abc import Generator, Iterable

from . import modern as _modern
from .core import bootstrap as _bootstrap
from .core import colors as _colors
from .core import util as _util
from .modern import capture as _capture

__version__ = "3.2.0"
VERSION = "v" + __version__
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
RAW_WORDLIST = "https://raw.githubusercontent.com/TheDarkRoot/Hashgener/main/hashgener/data/wordlist.txt"

# Python 3.14+ Linux fork compatibility
if sys.platform != "win32":
    try:
        mp.set_start_method("fork", force=True)
    except RuntimeError:
        pass

# Full automation: ensure optional deps exist (silent; see hashgener.core.bootstrap).
_bootstrap.ensure(env_flag="HASHER_NO_BOOTSTRAP")


def _data_dir() -> str:
    base = os.environ.get("XDG_DATA_HOME") or os.path.join(os.path.expanduser("~"), ".local", "share")
    return os.path.join(base, "tdr-hasher")


def _cache_dir() -> str:
    base = os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache")
    return os.path.join(base, "tdr-hasher", "repos")


def _default_wordlist() -> str:
    # Prefer the wordlist bundled with the package, then a user-dropped file,
    # then the writable data dir (where `-u` downloads an updated copy).
    for cand in (os.path.join(SCRIPT_DIR, "data", "wordlist.txt"),
                 os.path.join(SCRIPT_DIR, "Wordlist.txt")):
        if os.path.exists(cand):
            return cand
    return os.path.join(_data_dir(), "Wordlist.txt")


DEFAULT_WORDLIST = _default_wordlist()
DEFAULT_POTFILE = os.path.join(_data_dir(), "hasher.pot")
DEFAULT_RESTORE = os.path.join(_data_dir(), "hasher.restore")

REMOTE_REPOS: dict[str, str] = {
    "seclists-shortlist": "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/Common-Credentials/10k-most-common.txt",
    "seclists-top10k": "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/Common-Credentials/xato-net-10-million-passwords-10000.txt",
    "default-creds": "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/Default-Credentials/default-passwords.txt",
    "rockyou-75": "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/Leaked-Databases/rockyou-75.txt",
    "leaks-elite": "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/Common-Credentials/2020-200_most_used_passwords.txt",
    "seclists-top100k": "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/Common-Credentials/xato-net-10-million-passwords-100000.txt",
    "leaked-000webhost": "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/Leaked-Databases/000webhost.txt",
    "seclists-top1m": "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/Common-Credentials/xato-net-10-million-passwords-1000000.txt",
    "regional-tr": "builtin://regional-tr",
}


# ---------------------------------------------------------------
# Colors
# ---------------------------------------------------------------
BB = YY = GG = WW = RR = CC = MM = B = Y = G = W = R = C = M = P = ""


def _setup_colors(enabled: bool) -> None:
    _colors.apply(globals(), enabled)


_setup_colors(False)


def _md4(data: bytes) -> bytes:
    return _util.md4_bytes(data)


try:
    from passlib.hash import lmhash as lmhash
    from passlib.hash import mssql2000 as ms20
    from passlib.hash import mssql2005 as ms25
    from passlib.hash import mysql41 as m25
    from passlib.hash import mysql323 as m20
    from passlib.hash import nthash as nthash
    from passlib.registry import get_crypt_handler
    HAVE_PASSLIB = True
except ImportError:
    HAVE_PASSLIB = False

PASSLIB_TYPES = ("mysql1323", "mysql41", "mssql2000", "mssql2005", "nthash", "lmhash")

# Salted / crypt schemes cracked via passlib handler.verify() (candidate -> bool).
# Maps our canonical htype -> passlib scheme name.
VERIFY_SCHEMES: dict[str, str] = {
    "des_crypt": "des_crypt", "bsdi_crypt": "bsdi_crypt", "bigcrypt": "bigcrypt",
    "crypt16": "crypt16", "md5_crypt": "md5_crypt", "sha1_crypt": "sha1_crypt",
    "sha256_crypt": "sha256_crypt", "sha512_crypt": "sha512_crypt",
    "sun_md5_crypt": "sun_md5_crypt", "apr_md5_crypt": "apr_md5_crypt",
    "phpass": "phpass", "cta_pbkdf2_sha1": "cta_pbkdf2_sha1",
    "dlitz_pbkdf2_sha1": "dlitz_pbkdf2_sha1", "atlassian_pbkdf2_sha1": "atlassian_pbkdf2_sha1",
    "django_pbkdf2_sha1": "django_pbkdf2_sha1", "django_pbkdf2_sha256": "django_pbkdf2_sha256",
    "grub_pbkdf2_sha512": "grub_pbkdf2_sha512", "scram": "scram", "bsd_nthash": "bsd_nthash",
    "oracle11": "oracle11", "cisco_type7": "cisco_type7", "fshp": "fshp",
    "bcrypt": "bcrypt", "argon2": "argon2", "scrypt": "scrypt",
}

# Deterministic digests Hasher can compute directly (no salt)
RAW_TYPES = ("md4", "md5", "sha1", "sha224", "sha256", "sha384", "sha512",
             "sha3_256", "sha3_512", "blake2b", "blake2s", "ripemd160",
             "crc32", "adler32", "ntlm")

LEN = {
    "mysql1323": 16, "mysql41": 41, "mssql2000": 94, "mssql2005": 52,
    "md": 32, "sha1": 40, "sha224": 56, "sha256": 64, "sha384": 96, "sha512": 128,
}

TYPE_ALIASES = {
    "md4": "md4", "md5": "md5", "sha1": "sha1", "sha224": "sha224",
    "sha256": "sha256", "sha384": "sha384", "sha512": "sha512",
    "ripemd160": "ripemd160",
    "sha3-256": "sha3_256", "sha3_256": "sha3_256",
    "sha3-512": "sha3_512", "sha3_512": "sha3_512",
    "blake2b": "blake2b", "blake2s": "blake2s",
    "crc32": "crc32", "adler32": "adler32",
    "mysql323": "mysql1323", "mysql1323": "mysql1323", "mysql41": "mysql41",
    "mssql2000": "mssql2000", "mssql2005": "mssql2005",
    "nthash": "nthash", "lmhash": "lmhash", "ntlm": "ntlm",
}
# Register all verify schemes (+ friendly spellings) as aliases
for _sc in VERIFY_SCHEMES:
    TYPE_ALIASES[_sc] = _sc
    TYPE_ALIASES[_sc.replace("_", "-")] = _sc
# Modern structured formats (JWT, NetNTLMv2, Kerberos RC4, WPA-PMKID)
for _alias, _canon in _modern.ALIASES.items():
    TYPE_ALIASES[_alias] = _canon

# Canonical type names used to disambiguate potfile lines (see _parse_pot_line).
_KNOWN_TYPES = set(TYPE_ALIASES.values())


def require_backends(htype: str) -> None:
    """Only used as a last resort; bootstrap normally makes this a no-op."""
    needs = htype in PASSLIB_TYPES or htype in VERIFY_SCHEMES
    if needs and not HAVE_PASSLIB:
        print(RR + "\n[" + WW + "!" + RR + "] " + GG
              + "Backend unavailable for '" + htype + "' (offline install failed).\n" + W)
        sys.exit(1)


# ---------------------------------------------------------------
# Hash computation (deterministic types)
# ---------------------------------------------------------------
def digest_line(htype: str, line: str) -> str:
    data = line.encode("utf-8", "ignore")
    if htype == "mysql1323":
        return m20.hash(line)
    if htype == "mysql41":
        return m25.hash(line).upper()
    if htype == "mssql2000":
        return ms20.hash(line).upper()
    if htype == "mssql2005":
        return ms25.hash(line).upper()
    if htype == "nthash":
        return nthash.hash(line).upper()
    if htype == "lmhash":
        return lmhash.hash(line).upper()
    if htype == "ntlm":
        return binascii.hexlify(_md4(line.encode("utf-16le"))).decode()
    if htype == "md4":
        return binascii.hexlify(_md4(data)).decode()
    if htype == "crc32":
        import zlib
        return "%08x" % (zlib.crc32(data) & 0xffffffff)
    if htype == "adler32":
        import zlib
        return "%08x" % (zlib.adler32(data) & 0xffffffff)
    h = hashlib.new(htype)
    h.update(data)
    return h.hexdigest()


def _norm(htype: str, hash_str: str) -> str:
    if htype in VERIFY_SCHEMES or htype in _modern.MODERN_TYPES:
        return hash_str.strip()  # salted/structured hashes keep case (verify-based)
    if htype in ("mysql1323", "ntlm"):
        return hash_str.lower()
    if htype in ("mysql41", "mssql2000", "mssql2005", "nthash", "lmhash"):
        return hash_str.upper()
    return hash_str.lower()


# ---------------------------------------------------------------
# Potfile & Checkpoint / Restore
# ---------------------------------------------------------------
def _parse_pot_line(line: str) -> tuple[str, str, str] | None:
    """Parse a potfile line into (htype, hash, password).

    Robust to hashes that themselves contain ':' (NetNTLMv2, Kerberos AS-REP):
    the type is taken before the first ':' only when it is a known type name,
    and the password is taken after the last ':'. htype is '' for legacy
    two-field (hash:password) lines.
    """
    line = line.rstrip("\r\n")
    if not line or ":" not in line:
        return None
    head, _, rest = line.partition(":")
    if head in _KNOWN_TYPES and ":" in rest:
        p_hash, _, p_pass = rest.rpartition(":")
        return head, p_hash, p_pass
    p_hash, _, p_pass = line.rpartition(":")
    return "", p_hash, p_pass


def pot_lookup(htype: str, hash_str: str, pot_path: str = DEFAULT_POTFILE) -> str | None:
    if not pot_path or not os.path.exists(pot_path):
        return None
    target = _norm(htype, hash_str.strip())
    try:
        with open(pot_path, encoding="utf-8", errors="ignore") as f:
            for line in f:
                parsed = _parse_pot_line(line)
                if not parsed:
                    continue
                p_type, p_hash, p_pass = parsed
                if p_type and p_type != htype:
                    continue
                if _norm(htype, p_hash) == target:
                    return p_pass
    except OSError:
        pass
    return None


def pot_save(htype: str, hash_str: str, password: str, pot_path: str = DEFAULT_POTFILE) -> None:
    if not pot_path:
        return
    try:
        if pot_lookup(htype, hash_str, pot_path) is not None:
            return
        os.makedirs(os.path.dirname(pot_path) or ".", exist_ok=True)
        with open(pot_path, "a", encoding="utf-8") as f:
            f.write(f"{htype}:{_norm(htype, hash_str.strip())}:{password}\n")
    except OSError:
        pass


def show_potfile(pot_path: str, quiet: bool) -> None:
    if not os.path.exists(pot_path):
        if not quiet:
            print(RR + "[" + WW + "!" + RR + "] " + GG + "No potfile at " + WW + pot_path + "\n" + W)
        return
    try:
        with open(pot_path, encoding="utf-8", errors="ignore") as f:
            lines = [ln.rstrip("\r\n") for ln in f if ln.strip()]
    except OSError:
        return
    if not quiet:
        print(GG + "[" + WW + "i" + GG + "] " + str(len(lines)) + " cracked entr"
              + ("y" if len(lines) == 1 else "ies") + " in potfile:\n" + W)
    for ln in lines:
        parsed = _parse_pot_line(ln)
        if not parsed:
            print(ln)
            continue
        htype, h, pw = parsed
        print((h + ":" + pw) if quiet else (CC + (htype or "?") + W + "  " + WW + h + GG + " : " + WW + pw + W))
    if not quiet:
        print()


def _iter_pot_entries(pot_path: str) -> Generator[tuple[str, str, str], None, None]:
    """Yield (htype, hash, password) from a potfile; htype '' when absent."""
    if not os.path.exists(pot_path):
        return
    try:
        with open(pot_path, encoding="utf-8", errors="ignore") as f:
            for ln in f:
                parsed = _parse_pot_line(ln)
                if parsed:
                    yield parsed
    except OSError:
        return


def export_pot(pot_path: str, out_path: str, fmt: str, quiet: bool) -> None:
    """Export the potfile to hashcat (hash:pass), john (hash:pass), plain or csv."""
    rows = list(_iter_pot_entries(pot_path))
    try:
        with open(out_path, "w", encoding="utf-8", newline="") as f:
            if fmt == "csv":
                w = csv.writer(f)
                w.writerow(["type", "hash", "password"])
                for ht, h, pw in rows:
                    w.writerow([ht, h, pw])
            elif fmt == "plain":
                for _, _, pw in rows:
                    f.write(pw + "\n")
            else:  # hashcat / john both use hash:password
                for _, h, pw in rows:
                    f.write(h + ":" + pw + "\n")
    except OSError as e:
        print(RR + "[" + WW + "!" + RR + "] Export error: " + str(e) + W)
        return
    if not quiet:
        print(GG + "[" + WW + "+" + GG + "] Exported " + WW + str(len(rows)) + GG
              + " entries (" + fmt + ") to " + WW + out_path + W)


def import_pot(in_path: str, pot_path: str, quiet: bool) -> None:
    """Merge an external potfile (hash:pass or type:hash:pass) into our potfile."""
    added = 0
    try:
        os.makedirs(os.path.dirname(pot_path) or ".", exist_ok=True)
        existing = {(h, pw) for _, h, pw in _iter_pot_entries(pot_path)}
        with open(pot_path, "a", encoding="utf-8") as out:
            for ht, h, pw in _iter_pot_entries(in_path):
                if (h, pw) in existing:
                    continue
                existing.add((h, pw))
                # keep type when known, else store 2-field (hash:pass), still looked up
                out.write((f"{ht}:{h}:{pw}\n") if ht else (f"{h}:{pw}\n"))
                added += 1
    except OSError as e:
        print(RR + "[" + WW + "!" + RR + "] Import error: " + str(e) + W)
        return
    if not quiet:
        print(GG + "[" + WW + "+" + GG + "] Imported " + WW + str(added) + GG
              + " new entries into " + WW + pot_path + W)


# Mapping of our htype -> hashcat -m mode number (for handoff to GPU cracking)
HASHCAT_MODES: dict[str, int] = {
    "md5": 0, "sha1": 100, "sha224": 1300, "sha256": 1400, "sha384": 10800,
    "sha512": 1700, "sha3_256": 17400, "sha3_512": 17600, "ripemd160": 6000,
    "ntlm": 1000, "nthash": 1000, "lmhash": 3000, "mysql1323": 200, "mysql41": 300,
    "md5_crypt": 500, "sha256_crypt": 7400, "sha512_crypt": 1800, "apr_md5_crypt": 1600,
    "phpass": 400, "bcrypt": 3200, "scrypt": 8900, "django_pbkdf2_sha256": 10000,
    "oracle11": 112, "bsd_nthash": 1000,
    # modern structured formats
    "jwt": 16500, "netntlmv2": 5600, "wpa": 22000,
}


def hashcat_mode(htype: str, hash_str: str = "") -> int | None:
    """Resolve the hashcat -m mode, including Kerberos (etype + AS-REP/TGS)."""
    if htype == "krb5":
        low = hash_str.strip().lower()
        et = 23
        try:
            et = int(hash_str.strip().split("$")[2])
        except Exception:
            pass
        asrep = low.startswith("$krb5asrep$")
        return {(23, True): 18200, (23, False): 13100,
                (17, True): 32100, (17, False): 19600,
                (18, True): 32200, (18, False): 19700}.get((et, asrep))
    return HASHCAT_MODES.get(htype)


def emit_hashcat(htype: str, hash_str: str, wordlist: str | None, quiet: bool) -> None:
    """Print the equivalent hashcat command for GPU/offload cracking."""
    mode = hashcat_mode(htype, hash_str)
    wl = wordlist or "wordlist.txt"
    if mode is None:
        print(RR + "[" + WW + "!" + RR + "] " + GG + "No known hashcat mode for '" + htype
              + "'.\n" + W)
        return
    cmd = f"hashcat -m {mode} -a 0 '{hash_str}' {wl}"
    john_fmt = {0: "raw-md5", 100: "raw-sha1", 1400: "raw-sha256", 1700: "raw-sha512",
                1000: "nt", 3200: "bcrypt", 500: "md5crypt", 1800: "sha512crypt"}.get(mode, htype)
    if quiet:
        print(cmd)
        return
    print(GG + "[" + WW + "i" + GG + "] hashcat mode (-m): " + WW + str(mode) + W)
    print(CC + "  hashcat:  " + WW + cmd + W)
    print(CC + "  john:     " + WW + f"john --format={john_fmt} hash.txt --wordlist={wl}" + W)
    print()


def run_hashcat(htype: str, hashes: list[str], wordlist: str | None,
                potfile: str, quiet: bool, extra: list[str] | None = None) -> int:
    """Hand off to a locally installed hashcat (GPU). Returns hashcat's exit code,
    or -1 if hashcat is not installed / no mode mapping."""
    hc = shutil.which("hashcat")
    if not hc:
        print(RR + "[" + WW + "!" + RR + "] " + GG + "hashcat not found on PATH. Install it, "
              "or drop --hashcat to use the built-in cracker.\n" + W)
        return -1
    mode = hashcat_mode(htype, hashes[0] if hashes else "")
    if mode is None:
        print(RR + "[" + WW + "!" + RR + "] " + GG + f"No hashcat mode for '{htype}'.\n" + W)
        return -1
    wl = wordlist if (wordlist and os.path.exists(wordlist)) else DEFAULT_WORDLIST
    tf = tempfile.NamedTemporaryFile("w", suffix=".hash", delete=False, encoding="utf-8")
    try:
        tf.write("\n".join(hashes) + "\n")
        tf.close()
        cmd = [hc, "-m", str(mode), "-a", "0", tf.name, wl, "--potfile-path", potfile]
        if extra:
            cmd += extra
        if not quiet:
            print(GG + "[" + WW + "+" + GG + "] Handing off to hashcat: " + WW
                  + " ".join(cmd) + "\n" + W)
        return subprocess.run(cmd).returncode
    finally:
        try:
            os.unlink(tf.name)
        except OSError:
            pass


def estimate_time(htype: str, total: int, quiet: bool) -> None:
    """Micro-benchmark the htype and print an estimated time for `total` candidates."""
    if quiet or total <= 0:
        return
    is_verify = htype in VERIFY_SCHEMES
    n = 30 if is_verify else 20000
    try:
        if is_verify:
            handler = get_crypt_handler(VERIFY_SCHEMES[htype])
            ref = handler.hash("benchmark-x")
            t0 = time.time()
            for i in range(n):
                handler.verify("cand%d" % i, ref)
        else:
            t0 = time.time()
            for i in range(n):
                digest_line(htype, "cand%d" % i)
    except Exception:
        return
    elapsed = max(1e-6, time.time() - t0)
    rate = n / elapsed
    secs = total / rate if rate > 0 else 0
    if secs < 1:
        est = "<1s"
    elif secs < 90:
        est = f"{secs:.0f}s"
    elif secs < 5400:
        est = f"{secs/60:.1f} min"
    elif secs < 129600:
        est = f"{secs/3600:.1f} h"
    else:
        est = f"{secs/86400:.1f} days"
    r = (f"{rate/1_000_000:.2f} MH/s" if rate >= 1_000_000
         else f"{rate/1_000:.1f} kH/s" if rate >= 1_000 else f"{rate:.0f} H/s")
    print(YY + "[" + WW + "~" + YY + "] " + GG + "Estimated: " + WW + est + GG
          + " at ~" + CC + r + GG + " (single-thread sample)" + W)


def save_checkpoint(state: dict, restore_path: str = DEFAULT_RESTORE) -> None:
    try:
        os.makedirs(os.path.dirname(restore_path) or ".", exist_ok=True)
        with open(restore_path, "w", encoding="utf-8") as f:
            json.dump(state, f, indent=2)
    except OSError:
        pass


def load_checkpoint(restore_path: str = DEFAULT_RESTORE) -> dict | None:
    if not os.path.exists(restore_path):
        return None
    try:
        with open(restore_path, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def clear_checkpoint(restore_path: str = DEFAULT_RESTORE) -> None:
    try:
        if os.path.exists(restore_path):
            os.remove(restore_path)
    except OSError:
        pass


# ---------------------------------------------------------------
# Regional Turkish wordlist generator (regional-tr)
# ---------------------------------------------------------------
def generate_regional_tr_words() -> list[str]:
    bases = [
        "turkiye", "istanbul", "ankara", "izmir", "bursa", "antalya", "adana", "konya",
        "galatasaray", "fenerbahce", "besiktas", "trabzonspor", "cimbom", "kanarya", "kartal",
        "sifre", "parola", "merhaba", "selam", "canim", "askim", "hayatim", "bitanem",
        "kral", "reis", "patron", "admin", "yonetici", "sistem", "teknik", "bilgisayar",
        "mehmet", "mustafa", "ahmet", "ali", "hasan", "huseyin", "murat", "emre", "burak",
        "ayse", "fatma", "zeynep", "elif", "merve", "esra", "selin", "deniz", "can",
        "qwerty", "asdfgh", "zxcvbn", "1q2w3e4r", "1qaz2wsx", "qwe123", "asd123",
        "sanane", "banane", "unuttum", "bilmiyorum", "deneme", "test", "kullanici",
        "ataturk", "cumhuriyet", "vatan", "bayrak", "ayyildiz", "bozkurt", "gokturk",
    ]
    suffixes = ["", "1", "12", "123", "1234", "12345", "1903", "1905", "1907", "1923",
                "2023", "2024", "2025", "2026", "34", "06", "35", "16", "01", "61", "!", "."]
    words: list[str] = []
    seen: set[str] = set()
    for num in ["123456", "123456789", "12345678", "12345", "1234", "111111", "000000",
                "14531453", "19051905", "19071907", "19031903", "19231923", "123321", "112233"]:
        seen.add(num)
        words.append(num)
    for b in bases:
        for variant in (b, b.capitalize(), b.upper()):
            for suf in suffixes:
                cand = variant + suf
                if cand not in seen:
                    seen.add(cand)
                    words.append(cand)
    return words


# ---------------------------------------------------------------
# Rule engine: named levels + hashcat-style rule files
# ---------------------------------------------------------------
_LEET_SOFT = str.maketrans({"a": "@", "e": "3", "i": "1", "o": "0"})
_LEET_MAP = str.maketrans({"a": "@", "e": "3", "i": "1", "o": "0", "s": "$", "t": "7"})
_LEET_NUM = str.maketrans({"a": "4", "e": "3", "i": "1", "o": "0", "s": "5"})


def apply_rules(word: str, level: str = "standard") -> list[str]:
    if not word:
        return []
    out: list[str] = [word]
    cap, up, low = word.capitalize(), word.upper(), word.lower()
    for v in (cap, up, low):
        if v not in out:
            out.append(v)
    for base in (word, cap):
        for s in ("1", "123", "1234", "!", "2024", "2025", "2026"):
            out.append(base + s)
    if level == "light":
        return list(dict.fromkeys(out))
    for base in (word, cap, up):
        for s in ("01", "12", "12345", "!", "@", ".", "*", "1903", "1905", "1907",
                  "1923", "2025!", "2026!", "@123"):
            out.append(base + s)
    out.append(word[::-1])
    out.append(word + word)
    if level == "standard":
        return list(dict.fromkeys(out))
    leet0, leet1, leet2 = low.translate(_LEET_SOFT), low.translate(_LEET_MAP), low.translate(_LEET_NUM)
    for lv in (leet0, leet0.capitalize(), leet1, leet1.capitalize(), leet2, leet2.capitalize()):
        out.append(lv)
        for s in ("1", "123", "!", "2025", "2026", "@123"):
            out.append(lv + s)
    return list(dict.fromkeys(out))


_HC_DIGITS = string.digits + string.ascii_uppercase  # hashcat position base (0-9A-Z)


def _hc_pos(ch: str) -> int:
    i = _HC_DIGITS.find(ch.upper())
    return i if i >= 0 else 0


def parse_rule_line(line: str) -> list[tuple]:
    """Parse one hashcat-style rule line into a list of (op, args) tuples. Unknown ops are skipped."""
    ops: list[tuple] = []
    i, n = 0, len(line)
    while i < n:
        c = line[i]
        if c in " \t":
            i += 1
            continue
        if c in ":lucCtrdf{}[]":
            ops.append((c, ()))
            i += 1
        elif c in "T":                       # TN toggle at pos
            if i + 1 < n:
                ops.append(("T", (_hc_pos(line[i + 1]),)))
                i += 2
            else:
                i += 1
        elif c in "$^":                      # $X append / ^X prepend
            if i + 1 < n:
                ops.append((c, (line[i + 1],)))
                i += 2
            else:
                i += 1
        elif c == "@":                       # @X purge char
            if i + 1 < n:
                ops.append(("@", (line[i + 1],)))
                i += 2
            else:
                i += 1
        elif c == "s":                       # sXY substitute
            if i + 2 < n:
                ops.append(("s", (line[i + 1], line[i + 2])))
                i += 3
            else:
                i += 1
        elif c in "zZ":                      # zN/ZN duplicate first/last N times
            if i + 1 < n:
                ops.append((c, (_hc_pos(line[i + 1]),)))
                i += 2
            else:
                i += 1
        elif c in "D'":                      # DN delete at N ; 'N truncate to N
            if i + 1 < n:
                ops.append((c, (_hc_pos(line[i + 1]),)))
                i += 2
            else:
                i += 1
        else:
            i += 1  # unknown op: skip
    return ops


def apply_rule_ops(word: str, ops: list[tuple]) -> str:
    w = word
    for op, a in ops:
        try:
            if op == ":":
                pass
            elif op == "l":
                w = w.lower()
            elif op == "u":
                w = w.upper()
            elif op == "c":
                w = w.capitalize()
            elif op == "C":
                w = w[:1].lower() + w[1:].upper() if w else w
            elif op == "t":
                w = w.swapcase()
            elif op == "T":
                p = a[0]
                if p < len(w):
                    w = w[:p] + w[p].swapcase() + w[p + 1:]
            elif op == "r":
                w = w[::-1]
            elif op == "d":
                w = w + w
            elif op == "f":
                w = w + w[::-1]
            elif op == "{":
                w = w[1:] + w[:1] if w else w
            elif op == "}":
                w = w[-1:] + w[:-1] if w else w
            elif op == "$":
                w = w + a[0]
            elif op == "^":
                w = a[0] + w
            elif op == "@":
                w = w.replace(a[0], "")
            elif op == "s":
                w = w.replace(a[0], a[1])
            elif op == "z":
                w = (w[:1] * a[0]) + w if w else w
            elif op == "Z":
                w = w + (w[-1:] * a[0]) if w else w
            elif op == "D":
                p = a[0]
                if p < len(w):
                    w = w[:p] + w[p + 1:]
            elif op == "'":
                w = w[:a[0]]
        except Exception:
            continue
    return w


def load_rules_file(path: str) -> list[list[tuple]]:
    rules: list[list[tuple]] = []
    try:
        with open(path, encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.rstrip("\r\n")
                if not line or line.lstrip().startswith("#"):
                    continue
                ops = parse_rule_line(line)
                if ops:
                    rules.append(ops)
    except OSError:
        return []
    return rules


# ---------------------------------------------------------------
# Mask / Hybrid / Combinator
# ---------------------------------------------------------------
MASK_CHARSETS: dict[str, str] = {
    "?l": string.ascii_lowercase, "?u": string.ascii_uppercase, "?d": string.digits,
    "?s": string.punctuation, "?a": string.ascii_letters + string.digits + string.punctuation,
    "?h": "0123456789abcdef", "?H": "0123456789ABCDEF",
}


def parse_mask(mask: str) -> list[str]:
    pools: list[str] = []
    i = 0
    while i < len(mask):
        if mask[i] == "?" and i + 1 < len(mask):
            token = mask[i:i + 2]
            if token == "??":
                pools.append("?")
                i += 2
                continue
            if token in MASK_CHARSETS:
                pools.append(MASK_CHARSETS[token])
                i += 2
                continue
        pools.append(mask[i])
        i += 1
    return pools


def iter_mask(mask: str) -> Generator[str, None, None]:
    pools = parse_mask(mask)
    if not pools:
        return
    for combo in itertools.product(*pools):
        yield "".join(combo)


def mask_total_combos(mask: str) -> int:
    pools = parse_mask(mask)
    if not pools:
        return 0
    total = 1
    for p in pools:
        total *= len(p)
    return total


CHARSETS = {
    "digits": string.digits, "lower": string.ascii_lowercase,
    "upper": string.ascii_uppercase, "alpha": string.ascii_letters,
    "alnum": string.ascii_letters + string.digits,
    "all": string.ascii_letters + string.digits + string.punctuation,
}
BRUTE_UNSUPPORTED = {"mssql2000", "mssql2005"}


def resolve_charset(spec: str) -> str:
    return CHARSETS.get(spec, spec)


# ---------------------------------------------------------------
# Streaming wordlist readers
# ---------------------------------------------------------------
def iter_words_from_file(path: str, skip_lines: int = 0) -> Generator[str, None, None]:
    idx = 0
    if path.endswith(".tar.gz") or path.endswith(".tgz"):
        with tarfile.open(path, "r:gz") as tf:
            for member in tf.getmembers():
                if not member.isfile():
                    continue
                fobj = tf.extractfile(member)
                if fobj is None:
                    continue
                for raw in fobj:
                    w = raw.decode("utf-8", errors="ignore").strip()
                    if not w:
                        continue
                    if idx < skip_lines:
                        idx += 1
                        continue
                    idx += 1
                    yield w
        return
    if path.endswith(".gz"):
        with gzip.open(path, "rt", encoding="utf-8", errors="ignore") as f:
            for line in f:
                w = line.strip()
                if not w:
                    continue
                if idx < skip_lines:
                    idx += 1
                    continue
                idx += 1
                yield w
        return
    with open(path, encoding="utf-8", errors="ignore") as f:
        for line in f:
            w = line.strip()
            if not w:
                continue
            if idx < skip_lines:
                idx += 1
                continue
            idx += 1
            yield w


def iter_words_from_paths(paths: list[str], skip_lines: int = 0) -> Generator[str, None, None]:
    """Stream over several files; a directory expands to all files inside it."""
    first = True
    for p in paths:
        files = []
        if os.path.isdir(p):
            for name in sorted(os.listdir(p)):
                full = os.path.join(p, name)
                if os.path.isfile(full):
                    files.append(full)
        elif os.path.isfile(p):
            files.append(p)
        for fp in files:
            sk = skip_lines if first else 0
            yield from iter_words_from_file(fp, skip_lines=sk)
            first = False


def expand_wordlist_paths(paths: list[str]) -> list[str]:
    out = []
    for p in paths:
        if os.path.isdir(p):
            out.extend(sorted(os.path.join(p, n) for n in os.listdir(p)
                              if os.path.isfile(os.path.join(p, n))))
        elif os.path.exists(p):
            out.append(p)
    return out


def load_words(path: str) -> list[str] | None:
    try:
        return list(iter_words_from_file(path))
    except OSError:
        return None


def _expand_stream(
    base_iter: Iterable[str],
    rule_level: str | None = None,
    rule_lines: list[list[tuple]] | None = None,
    hybrid_mask: str | None = None,
) -> Generator[str, None, None]:
    hybrid_suffixes = list(iter_mask(hybrid_mask)) if hybrid_mask else None
    for word in base_iter:
        if rule_lines:
            variants = [apply_rule_ops(word, ops) for ops in rule_lines]
        elif rule_level:
            variants = apply_rules(word, rule_level)
        else:
            variants = [word]
        for v in variants:
            if hybrid_suffixes is not None:
                for suf in hybrid_suffixes:
                    yield v + suf
            else:
                yield v


def _batch_iter(it: Iterable[str], batch_size: int = 8000) -> Generator[list[str], None, None]:
    batch: list[str] = []
    for item in it:
        batch.append(item)
        if len(batch) >= batch_size:
            yield batch
            batch = []
    if batch:
        yield batch


# ---------------------------------------------------------------
# Candidate checkers (unified digest + verify)
# ---------------------------------------------------------------
def _chunk_worker(args: tuple) -> tuple[str | None, int]:
    htype, target, chunk, is_verify, scheme = args
    tested = 0
    try:
        if is_verify:
            handler = get_crypt_handler(scheme)
            for line in chunk:
                tested += 1
                try:
                    if handler.verify(line, target):
                        return line, tested
                except Exception:
                    continue
            return None, tested
        for line in chunk:
            tested += 1
            if digest_line(htype, line) == target:
                return line, tested
    except Exception:
        return "__ERR__", tested
    return None, tested


def _print_progress(tested: int, start_time: float, quiet: bool, total: int | None = None) -> None:
    if quiet or not sys.stdout.isatty():
        return
    elapsed = max(0.001, time.time() - start_time)
    rate = tested / elapsed
    if rate >= 1_000_000:
        r_str = f"{rate / 1_000_000:.2f} MH/s"
    elif rate >= 1_000:
        r_str = f"{rate / 1_000:.1f} kH/s"
    else:
        r_str = f"{rate:.0f} H/s"
    extra = ""
    if total and total > 0:
        pct = min(100.0, tested / total * 100)
        remaining = max(0, total - tested)
        eta = remaining / rate if rate > 0 else 0
        extra = f" {GG}| {WW}{pct:5.1f}% {GG}| ETA {CC}{int(eta // 60):02d}:{int(eta % 60):02d}"
    sys.stdout.write(
        f"\r{BB}[{WW}~{BB}] {GG}Tested: {WW}{tested:,} {GG}| Speed: {CC}{r_str}{extra} "
        f"{GG}| {WW}{elapsed:.1f}s{W}   "
    )
    sys.stdout.flush()


def crack_stream(
    htype: str,
    hash_str: str,
    candidates: Iterable[str],
    workers: int = 1,
    quiet: bool = False,
    label: str = "wordlist",
    checkpoint_meta: dict | None = None,
    restore_path: str = DEFAULT_RESTORE,
    total: int | None = None,
) -> tuple[str | None, int]:
    require_backends(htype)
    is_verify = htype in VERIFY_SCHEMES
    is_modern = htype in _modern.MODERN_TYPES
    single_only = is_verify or is_modern  # closures/handlers: stay single-process
    scheme = VERIFY_SCHEMES.get(htype, "")
    target = _norm(htype, hash_str)
    handler = get_crypt_handler(scheme) if is_verify else None
    checker = None
    if is_modern:
        try:
            checker = _modern.make_checker(htype, hash_str.strip())
        except Exception:
            if not quiet:
                print(RR + "\n[" + WW + "!" + RR + "] " + GG + "Malformed '" + htype
                      + "' hash line; skipping.\n" + W)
            return None, 0

    start = time.time()
    tested = 0
    last_ui = start
    last_cp = start

    if not quiet:
        wmsg = f" ({workers} workers)" if workers > 1 and not single_only else ""
        print(BB + "[" + WW + "*" + BB + "] " + GG + f"Cracking ({htype}) via {label}" + wmsg + "..." + W)

    try:
        # Salted/verify and structured (modern) types run single-process.
        if workers > 1 and not single_only:
            batches = _batch_iter(candidates, batch_size=5000)
            task_gen = ((htype, target, b, False, "") for b in batches)
            with mp.Pool(workers) as pool:
                for res, count in pool.imap_unordered(_chunk_worker, task_gen, chunksize=1):
                    tested += count
                    now = time.time()
                    if now - last_ui >= 0.25:
                        _print_progress(tested, start, quiet, total)
                        last_ui = now
                    if checkpoint_meta is not None and now - last_cp >= 30:
                        cp = dict(checkpoint_meta)
                        cp["offset"] = cp.get("offset", 0) + tested
                        save_checkpoint(cp, restore_path)
                        last_cp = now
                    if res == "__ERR__":
                        pool.terminate()
                        if not quiet:
                            print(RR + "\n[" + WW + "!" + RR + "] " + GG + "Algorithm '" + htype + "' not available.\n" + W)
                        sys.exit(1)
                    if res:
                        pool.terminate()
                        _print_progress(tested, start, quiet, total)
                        if not quiet:
                            print()
                        return res, tested
        else:
            for cand in candidates:
                tested += 1
                if tested % 500 == 0:
                    now = time.time()
                    if now - last_ui >= 0.25:
                        _print_progress(tested, start, quiet, total)
                        last_ui = now
                    if checkpoint_meta is not None and now - last_cp >= 30:
                        cp = dict(checkpoint_meta)
                        cp["offset"] = cp.get("offset", 0) + tested
                        save_checkpoint(cp, restore_path)
                        last_cp = now
                try:
                    if is_modern:
                        hit = checker(cand)
                    elif is_verify:
                        hit = handler.verify(cand, target)
                    else:
                        hit = digest_line(htype, cand) == target
                    if hit:
                        _print_progress(tested, start, quiet, total)
                        if not quiet:
                            print()
                        return cand, tested
                except Exception as e:
                    if is_verify or is_modern:
                        continue  # bad candidate for this scheme, keep going
                    if not quiet:
                        print(RR + "\n[" + WW + "!" + RR + "] " + GG + "Algorithm '" + htype + "' not available: " + str(e) + "\n" + W)
                    sys.exit(1)

        _print_progress(tested, start, quiet, total)
        if not quiet and tested > 0:
            print()
        return None, tested
    except KeyboardInterrupt:
        if checkpoint_meta is not None:
            cp = dict(checkpoint_meta)
            cp["offset"] = cp.get("offset", 0) + tested
            save_checkpoint(cp, restore_path)
            if not quiet:
                print(YY + f"\n[i] Checkpoint saved at offset {cp['offset']:,}. Resume with: --restore" + W)
        if not quiet:
            print(RR + "\n[" + WW + "!" + RR + "] " + GG + "Stopped by user.\n" + W)
        return None, tested


def crack_wordlist(htype: str, hash_str: str, words: list[str], workers: int = 1, quiet: bool = False) -> str | None:
    """Backwards-compatible helper."""
    if not quiet:
        print(BB + "[" + RR + "=" + BB + "] " + GG + "Loaded " + WW + str(len(words)) + GG + " words" + W)
    found, _ = crack_stream(htype, hash_str, words, workers=workers, quiet=quiet, label="wordlist")
    return found


def brute_force(htype: str, hash_str: str, charset: str, min_len: int, max_len: int, quiet: bool = False) -> str | None:
    require_backends(htype)
    is_verify = htype in VERIFY_SCHEMES
    is_modern = htype in _modern.MODERN_TYPES
    scheme = VERIFY_SCHEMES.get(htype, "")
    handler = get_crypt_handler(scheme) if is_verify else None
    checker = None
    if is_modern:
        try:
            checker = _modern.make_checker(htype, hash_str.strip())
        except Exception:
            if not quiet:
                print(RR + "[" + WW + "!" + RR + "] " + GG + "Malformed '" + htype
                      + "' hash line; skipping.\n" + W)
            return None
    target = _norm(htype, hash_str)
    for length in range(min_len, max_len + 1):
        total = len(charset) ** length
        if not quiet:
            print(BB + "[" + WW + "*" + BB + "] " + GG + "Length " + WW + str(length)
                  + GG + " (" + f"{total:,}" + " combos)..." + W)
        start = time.time()
        tested = 0
        last_ui = start
        for combo in itertools.product(charset, repeat=length):
            cand = "".join(combo)
            tested += 1
            if tested % 500 == 0:
                now = time.time()
                if now - last_ui >= 0.25:
                    _print_progress(tested, start, quiet, total)
                    last_ui = now
            try:
                if is_modern:
                    hit = checker(cand)
                elif is_verify:
                    hit = handler.verify(cand, target)
                else:
                    hit = digest_line(htype, cand) == target
                if hit:
                    if not quiet:
                        print()
                    return cand
            except Exception as e:
                if is_verify or is_modern:
                    continue
                if not quiet:
                    print(RR + "[" + WW + "!" + RR + "] " + GG + "Algorithm '" + htype
                          + "' not available: " + str(e) + "\n" + W)
                sys.exit(1)
        if not quiet:
            print()
    return None


# ---------------------------------------------------------------
# Online databases & cached remote repos
# ---------------------------------------------------------------
def _http_get(url: str, timeout: int = 8) -> str | None:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "Mozilla/5.0 (compatible; Tdr-Hasher/" + __version__ + ")",
                 "Accept": "text/plain,application/json,*/*"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read().decode("utf-8", "ignore").strip()
    except Exception:
        return None


def _verify_online_candidate(htype: str, target_norm: str, candidate: str | None) -> str | None:
    if not candidate or len(candidate) > 512:
        return None
    try:
        if digest_line(htype, candidate) == target_norm:
            return candidate
    except Exception:
        pass
    return None


def online_lookup(htype: str, hash_str: str, api_key: str = "") -> str | None:
    h_low = hash_str.strip().lower()
    h_up = hash_str.strip().upper()
    target = _norm(htype, hash_str)
    key = api_key or os.environ.get("HASHES_API_KEY", "")

    def q_nitrxgen() -> str | None:
        if htype != "md5":
            return None
        return _verify_online_candidate(htype, target, _http_get("https://www.nitrxgen.net/md5db/" + h_low, timeout=7))

    def q_hashtoolkit() -> str | None:
        if htype not in ("md5", "sha1", "sha256", "sha384", "sha512"):
            return None
        raw = _http_get("https://hashtoolkit.com/reverse-hash/?hash=" + urllib.parse.quote(h_low), timeout=7)
        if raw and 'title="decrypted ' in raw:
            try:
                val = raw.split('title="decrypted ')[1].split('">')[1].split("</span>")[0].strip()
                return _verify_online_candidate(htype, target, val)
            except Exception:
                pass
        return None

    def q_hashes_com() -> str | None:
        if htype not in ("md5", "sha1", "sha256", "sha512", "ntlm", "nthash", "mysql41"):
            return None
        qval = h_up if htype in ("ntlm", "nthash", "mysql41") else h_low
        url = "https://hashes.com/en/api/search?hashes=" + urllib.parse.quote(qval)
        if key:
            url += "&key=" + urllib.parse.quote(key)
        raw_json = _http_get(url, timeout=7)
        if raw_json and raw_json.startswith("{"):
            try:
                data = json.loads(raw_json)
                if data.get("success") and isinstance(data.get("result"), dict):
                    found = data["result"].get(qval) or data["result"].get(h_low) or data["result"].get(h_up)
                    if isinstance(found, str):
                        return _verify_online_candidate(htype, target, found)
            except Exception:
                pass
        return None

    def q_md5decrypt() -> str | None:
        if htype not in ("md5", "sha1", "sha256", "sha384", "sha512"):
            return None
        email = os.environ.get("MD5DECRYPT_EMAIL", "")
        code = os.environ.get("MD5DECRYPT_CODE", "")
        if not (email and code):
            return None
        url = (f"https://md5decrypt.net/en/Api/api.php?hash={urllib.parse.quote(h_low)}"
               f"&hash_type={htype}&email={urllib.parse.quote(email)}&code={urllib.parse.quote(code)}")
        res = _http_get(url, timeout=7)
        if res and not res.startswith("CODE ERREUR"):
            return _verify_online_candidate(htype, target, res)
        return None

    tasks = [q_nitrxgen, q_hashtoolkit, q_hashes_com, q_md5decrypt]
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(tasks)) as ex:
        futures = [ex.submit(fn) for fn in tasks]
        for fut in concurrent.futures.as_completed(futures):
            try:
                hit = fut.result()
                if hit:
                    return hit
            except Exception:
                continue
    return None


def resolve_remote_targets(spec: str | None) -> list[tuple[str, str]]:
    if not spec:
        return list(REMOTE_REPOS.items())
    key = spec.strip().lower()
    if key == "all":
        return list(REMOTE_REPOS.items())
    if key in REMOTE_REPOS:
        return [(key, REMOTE_REPOS[key])]
    return [("custom-url", spec.strip())]


def fetch_or_cache_repo(repo_name: str, url: str, refresh_cache: bool = False, quiet: bool = False) -> list[str] | None:
    if url == "builtin://regional-tr":
        return generate_regional_tr_words()
    cache_root = _cache_dir()
    safe_name = "".join(c if c.isalnum() or c in ("-", "_") else "_" for c in repo_name) + ".txt"
    cache_file = os.path.join(cache_root, safe_name)
    if not refresh_cache and os.path.exists(cache_file) and os.path.getsize(cache_file) > 0:
        if not quiet:
            print(BB + "\n[" + WW + "*" + BB + "] " + GG + "Remote repo [" + CC + repo_name + GG + "] (cached)" + W)
        return load_words(cache_file)
    if not quiet:
        print(BB + "\n[" + WW + "*" + BB + "] " + GG + "Downloading repo [" + CC + repo_name + GG + "]: " + WW + url + W)
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (compatible; Tdr-Hasher/" + __version__ + ")"})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw_bytes = resp.read()
    except Exception as e:
        if not quiet:
            print(RR + "[" + WW + "!" + RR + "] " + GG + "Remote repo error (" + repo_name + "): " + str(e) + W)
        return None
    if url.endswith(".gz"):
        raw_text = gzip.decompress(raw_bytes).decode("utf-8", "ignore")
    else:
        raw_text = raw_bytes.decode("utf-8", "ignore")
    words = [w.strip() for w in raw_text.splitlines() if w.strip() and not w.startswith("#")]
    if words:
        try:
            os.makedirs(cache_root, exist_ok=True)
            with open(cache_file, "w", encoding="utf-8") as f:
                f.write("\n".join(words) + "\n")
        except OSError:
            pass
    return words


def _append_to_local_wordlist(new_words: list[str], quiet: bool = False) -> None:
    try:
        existing = set(load_words(DEFAULT_WORDLIST) or [])
        to_add = [w for w in new_words if w not in existing]
        if not to_add:
            return
        os.makedirs(os.path.dirname(DEFAULT_WORDLIST) or ".", exist_ok=True)
        with open(DEFAULT_WORDLIST, "a", encoding="utf-8") as f:
            for w in to_add:
                f.write(w + "\n")
        if not quiet:
            print(GG + "[" + WW + "+" + GG + "] Saved " + WW + str(len(to_add))
                  + GG + " new words to " + WW + DEFAULT_WORDLIST + W)
    except OSError:
        pass


# ---------------------------------------------------------------
# Banner / Info
# ---------------------------------------------------------------
def banner() -> None:
    print(CC + "\n              Hash Cracker" + GG + " " + VERSION)
    print(P + "  #      #" + WW + " ##################################")
    print(P + "  #      #   ##    ####  #    # ###### #####  ")
    print(P + "  #      #  #  #  #      #    # #      #    # ")
    print(P + "  ######## #    #  ####  ###### #####  #    # ")
    print(P + "  #      # ######      # #    # #      #####  ")
    print(P + "  #      # #    # #    # #    # #      #   #  ")
    print(P + "  #      # #    #  ####  #    # ###### #    # ")
    print(WW + "  ##############[" + CC + " TheDarkRoot" + WW + " ]############## ")
    print(P + "            python3 " + os.path.basename(sys.argv[0]) + " --info\n" + W)


def info() -> None:
    print(GG + "\n 0{======================" + WW + " INFO " + GG + "=======================}0")
    print(GG + " |" + YY + " [" + CC + "=" + YY + "] " + WW + "Name     " + CC + ":" + WW + " Hasher" + GG + "                               |")
    print(GG + " |" + YY + " [" + CC + "=" + YY + "] " + WW + "Version  " + CC + ":" + WW + " " + VERSION + GG + "                               |")
    print(GG + " |" + YY + " [" + CC + "=" + YY + "] " + WW + "Author   " + CC + ":" + WW + " TheDarkRoot" + GG + "                          |")
    print(GG + " |" + YY + " [" + CC + "=" + YY + "] " + WW + "Github   " + CC + ":" + WW + " https://github.com/TheDarkRoot" + GG + "       |")
    print(GG + " 0{===================================================}0\n")
    print(CC + " Raw digests (-t):" + W)
    print(WW + "   md4 md5 sha1 sha224 sha256 sha384 sha512 sha3-256 sha3-512")
    print(WW + "   blake2b blake2s ripemd160 crc32 adler32 ntlm")
    print(CC + "\n Database hashes (-t):" + W)
    print(WW + "   mysql323 mysql41 mssql2000 mssql2005 nthash lmhash oracle11 cisco_type7")
    print(CC + "\n Crypt / password hashes (-t, cracked via verify):" + W)
    print(WW + "   des_crypt bsdi_crypt bigcrypt crypt16 md5_crypt sha1_crypt")
    print(WW + "   sha256_crypt sha512_crypt sun_md5_crypt apr_md5_crypt phpass")
    print(WW + "   cta_pbkdf2_sha1 dlitz_pbkdf2_sha1 atlassian_pbkdf2_sha1")
    print(WW + "   django_pbkdf2_sha1 django_pbkdf2_sha256 grub_pbkdf2_sha512")
    print(WW + "   scram bsd_nthash fshp bcrypt argon2 scrypt")
    print(YY + "\n Built-in remote & regional repos (--remote-wl):" + W)
    for idx, key in enumerate(REMOTE_REPOS, start=1):
        print(CC + f"   {idx}. " + WW + key + W)
    print(YY + "\n Attack modes:" + W)
    print(CC + "   --rules [light|standard|full]  " + WW + "Rule-based mangling & leetspeak")
    print(CC + "   --rules-file <file>            " + WW + "Hashcat-style rule file")
    print(CC + "   --mask <pattern>               " + WW + "Mask attack (?u?l?l?l?d?d?d?d)")
    print(CC + "   --hybrid <mask>                " + WW + "Wordlist + mask suffix")
    print(CC + "   --combinator <wordlist2>       " + WW + "Combine two wordlists")
    print(CC + "   --stdin                        " + WW + "Feed candidates from stdin")
    print(CC + "   --session <name>               " + WW + "Named resume point")
    print(CC + "   --restore                      " + WW + "Resume interrupted session")
    print(CC + "   --show                         " + WW + "List cracked hashes from potfile\n" + W)
    print(YY + " Note:" + WW + " salted schemes (bcrypt/argon2/...) are verify-based;")
    print(WW + "       use wordlist/rules, not brute-force (deliberately slow).\n" + W)


def update_wordlist() -> None:
    print(YY + "\n[" + WW + "~" + YY + "]" + GG + " Updating bundled wordlist...\n" + W)
    try:
        with urllib.request.urlopen(RAW_WORDLIST, timeout=20) as resp:
            data = resp.read()
        os.makedirs(os.path.dirname(DEFAULT_WORDLIST) or ".", exist_ok=True)
        with open(DEFAULT_WORDLIST, "wb") as f:
            f.write(data)
        print(GG + "[" + WW + "*" + GG + "] Download finished.\n" + W)
    except Exception as e:
        print(RR + "[" + WW + "!" + RR + "] " + GG + "Download failed: " + str(e) + "\n" + W)
    sys.exit()


# ---------------------------------------------------------------
# Detection
# ---------------------------------------------------------------
def _hexish(s: str) -> bool:
    # Correct hex-shape test (see hashgener.core.util.is_hex). All-digit and
    # all-letter hex strings are valid hashes too.
    return _util.is_hex(s)


def _detect_prefix(h: str) -> str | None:
    low = h.lower()
    if low.startswith(("$2a$", "$2b$", "$2y$")):
        return "bcrypt"
    if low.startswith("$argon2"):
        return "argon2"
    if low.startswith("$scrypt$") or h.startswith("$7$"):
        return "scrypt"
    if h.startswith("$6$"):
        return "sha512_crypt"
    if h.startswith("$5$"):
        return "sha256_crypt"
    if h.startswith("$1$"):
        return "md5_crypt"
    if h.startswith("$apr1$"):
        return "apr_md5_crypt"
    if h.startswith("$md5"):
        return "sun_md5_crypt"
    if h.startswith("$sha1$"):
        return "sha1_crypt"
    if h.startswith(("$P$", "$H$")):
        return "phpass"
    if h.startswith("$pbkdf2-sha256$"):
        return "django_pbkdf2_sha256"
    if h.startswith("$pbkdf2$"):
        return "dlitz_pbkdf2_sha1"
    if h.startswith("{PKCS5S2}"):
        return "atlassian_pbkdf2_sha1"
    if h.startswith("pbkdf2_sha256$"):
        return "django_pbkdf2_sha256"
    if h.startswith("pbkdf2_sha1$"):
        return "django_pbkdf2_sha1"
    if h.startswith("grub.pbkdf2.sha512."):
        return "grub_pbkdf2_sha512"
    if h.startswith("$scram$"):
        return "scram"
    if h.startswith("$p5k2$"):
        return "cta_pbkdf2_sha1"
    if h.startswith("$3$$"):
        return "bsd_nthash"
    if h.startswith("{FSHP"):
        return "fshp"
    if h.startswith("S:") and len(h) == 62:
        return "oracle11"
    if h.startswith("_") and len(h) == 20:
        return "bsdi_crypt"
    return None


def identify(hash_str: str) -> list[str]:
    h = hash_str.strip()
    modern = _modern.detect(h)
    if modern:
        return [modern]
    pref = _detect_prefix(h)
    if pref:
        return [pref]
    n = len(h)
    if n == LEN["mysql1323"] and _hexish(h):
        return ["mysql1323"]
    if n == LEN["mysql41"] and "*" in h:
        return ["mysql41"]
    if n == LEN["mssql2000"] and "0x0" in h:
        return ["mssql2000"]
    if n == LEN["mssql2005"] and "0x0" in h:
        return ["mssql2005"]
    if n == LEN["sha224"] and _hexish(h):
        return ["sha224"]
    if n == LEN["sha256"] and _hexish(h):
        return ["sha256", "sha3_256", "blake2s"]
    if n == LEN["sha384"] and _hexish(h):
        return ["sha384"]
    if n == LEN["sha512"] and _hexish(h):
        return ["sha512", "sha3_512", "blake2b"]
    if n == LEN["md"] and _hexish(h):
        return ["md4", "md5", "nthash", "lmhash", "ntlm"]
    if n == LEN["sha1"] and _hexish(h):
        return ["sha1", "ripemd160"]
    if n == 8 and _hexish(h):
        return ["crc32", "adler32"]
    return []


def detect_type(hash_str: str, interactive: bool) -> str | None:
    h = hash_str.strip()
    modern = _modern.detect(h)
    if modern:
        return modern
    pref = _detect_prefix(h)
    if pref:
        return pref
    cands = identify(h)
    if len(cands) == 1:
        return cands[0]
    if len(cands) > 1:
        if not interactive:
            return None
        for i, c in enumerate(cands, start=1):
            print(YY + "   [" + WW + "%02d" % i + YY + "] " + CC + c + W)
        sel = input(BB + "[" + WW + "?" + BB + "] " + GG + "Choose hash " + YY + ">>> " + W).strip().lower()
        if sel.isdigit() and 1 <= int(sel) <= len(cands):
            return cands[int(sel) - 1]
        if sel in cands:
            return sel
        print(RR + "[" + WW + "!" + RR + "] " + GG + "Invalid choice.\n" + W)
        sys.exit(1)
    return None


def print_identify(hash_str: str, quiet: bool) -> None:
    h = hash_str.strip()
    cands = identify(h)
    if quiet:
        print(h + ":" + (",".join(cands) if cands else "UNKNOWN"))
        return
    if not cands:
        print(RR + "[" + WW + "!" + RR + "] " + WW + h + GG + " -> unknown" + W)
    elif len(cands) == 1:
        print(BB + "[" + GG + "=" + BB + "] " + WW + h + GG + " -> " + WW + cands[0] + W)
    else:
        print(BB + "[" + YY + "?" + BB + "] " + WW + h + GG + " -> " + YY + " / ".join(cands) + GG + "  (ambiguous)" + W)


def _validate_shape(htype: str, hash_str: str, quiet: bool) -> None:
    """Non-fatal sanity check: warn if a raw hash's length looks wrong for its type."""
    if quiet or htype in VERIFY_SCHEMES:
        return
    expect = {"md4": 32, "md5": 32, "ntlm": 32, "nthash": 32, "lmhash": 32,
              "sha1": 40, "ripemd160": 40, "sha224": 56, "sha256": 64,
              "sha3_256": 64, "blake2s": 64, "sha384": 96, "sha512": 128,
              "sha3_512": 128, "blake2b": 128, "crc32": 8, "adler32": 8,
              "mysql1323": 16}.get(htype)
    if expect and len(hash_str.strip().lstrip("*")) != expect:
        print(YY + "[" + WW + "i" + YY + "] " + GG + "Warning: length "
              + str(len(hash_str.strip())) + " unusual for '" + htype + "' (expected "
              + str(expect) + "). Continuing anyway." + W)


# ---------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------
def _report_found(hash_str: str, password: str, source: str, elapsed: float, quiet: bool, user: str = "") -> None:
    label = (user + ":" if user else "") + hash_str
    if quiet:
        print(label + ":" + password)
    else:
        print(GG + "\n[" + WW + "=" + GG + "] Password found (" + source + "):")
        print(BB + "[" + GG + "*" + BB + "] " + WW + label + GG + " }==> " + WW + password + W)
        print(GG + "[" + WW + "i" + GG + "] in %.2fs\n" % elapsed + W)


def crack(
    hash_str: str,
    htype: str | None,
    words: list[str] | None,
    workers: int,
    quiet: bool,
    interactive: bool,
    use_online: bool = True,
    remote_targets: list[tuple[str, str]] | None = None,
    save_remote: bool = False,
    refresh_cache: bool = False,
    rule_level: str | None = None,
    rule_lines: list[list[tuple]] | None = None,
    hybrid_mask: str | None = None,
    combinator_words: list[str] | None = None,
    comb_sep: str = "",
    wordlist_paths: list[str] | None = None,
    skip_offset: int = 0,
    pot_path: str = DEFAULT_POTFILE,
    use_pot: bool = True,
    api_key: str = "",
    restore_path: str = DEFAULT_RESTORE,
    username: str = "",
    sink: list | None = None,
    emit: bool = True,
) -> str | None:
    hash_str = hash_str.strip()
    # In structured-output mode we stay fully silent and only fill the sink.
    if not emit:
        quiet = True
    ht = htype
    if ht is None:
        ht = detect_type(hash_str, interactive)
        if ht is None:
            if emit:
                if quiet:
                    print((username + ":" if username else "") + hash_str + ":UNKNOWN_TYPE")
                else:
                    print(RR + "[" + WW + "!" + RR + "] " + GG + "Hash type unknown; use -t.\n" + W)
            if sink is not None:
                sink.append({"hash": hash_str, "user": username, "type": None, "password": None, "source": None})
            return None

    if not quiet:
        print(BB + "[" + RR + "=" + BB + "] " + GG + "Hash type: " + WW + ht + W)
    _validate_shape(ht, hash_str, quiet)

    def _done(found, source):
        if sink is not None:
            sink.append({"hash": hash_str, "user": username, "type": ht,
                         "password": found, "source": source})

    # STAGE 0: potfile
    if use_pot:
        pot_hit = pot_lookup(ht, hash_str, pot_path)
        if pot_hit is not None:
            if emit:
                _report_found(hash_str, pot_hit, "Potfile Cache", 0.0, quiet, username)
            _done(pot_hit, "potfile")
            return pot_hit

    # STAGE 1: online (unsalted only)
    if use_online and ht in ("md5", "sha1", "sha256", "sha384", "sha512", "ntlm", "nthash", "mysql41"):
        if not quiet:
            print(BB + "[" + RR + "=" + BB + "] " + GG + "Querying online databases in parallel..." + W)
        t0 = time.time()
        res = online_lookup(ht, hash_str, api_key=api_key)
        if res:
            if use_pot:
                pot_save(ht, hash_str, res, pot_path)
            if emit:
                _report_found(hash_str, res, "Online DB", time.time() - t0, quiet, username)
            _done(res, "online")
            return res
        if not quiet:
            print(BB + "[" + WW + "i" + BB + "]" + RR + " Not found online, moving to repositories & wordlists." + W)

    # STAGE 2: remote & regional repos
    if remote_targets:
        for repo_name, repo_url in remote_targets:
            t_rem = time.time()
            repo_words = fetch_or_cache_repo(repo_name, repo_url, refresh_cache=refresh_cache, quiet=quiet)
            if not repo_words:
                continue
            if save_remote:
                _append_to_local_wordlist(repo_words, quiet)
            stream = _expand_stream(repo_words, rule_level=rule_level, rule_lines=rule_lines, hybrid_mask=hybrid_mask)
            found_rem, _ = crack_stream(ht, hash_str, stream, workers=workers, quiet=quiet,
                                        label=f"repo:{repo_name}", restore_path=restore_path)
            if found_rem:
                if use_pot:
                    pot_save(ht, hash_str, found_rem, pot_path)
                if emit:
                    _report_found(hash_str, found_rem, f"Repo: {repo_name}", time.time() - t_rem, quiet, username)
                _done(found_rem, f"repo:{repo_name}")
                return found_rem
        if not quiet:
            print(BB + "\n[" + WW + "i" + BB + "]" + RR + " Not found in remote repos, checking local wordlist.\n" + W)

    # STAGE 3: local wordlist / stdin / combinator
    t_loc = time.time()
    base_iter: Iterable[str]
    if words is not None:
        base_iter = words[skip_offset:] if skip_offset > 0 else words
    elif wordlist_paths:
        base_iter = iter_words_from_paths(wordlist_paths, skip_lines=skip_offset)
    else:
        if emit:
            if quiet:
                print((username + ":" if username else "") + hash_str + ":NOT_FOUND")
            else:
                print(RR + "[" + WW + "!" + RR + "] " + GG + "No local words available and no online match.\n" + W)
        _done(None, None)
        return None

    if combinator_words is not None:
        def _comb_gen() -> Generator[str, None, None]:
            for w1 in base_iter:
                for w2 in combinator_words:
                    yield w1 + comb_sep + w2
        stream_local = _expand_stream(_comb_gen(), rule_level=rule_level, rule_lines=rule_lines, hybrid_mask=hybrid_mask)
        lbl = "combinator"
    else:
        stream_local = _expand_stream(base_iter, rule_level=rule_level, rule_lines=rule_lines, hybrid_mask=hybrid_mask)
        lbl = "local-wordlist"

    cp_meta = {"hash": hash_str, "htype": ht,
               "wordlist": (wordlist_paths or [DEFAULT_WORDLIST]),
               "offset": skip_offset, "rule_level": rule_level, "hybrid_mask": hybrid_mask}
    found, tested = crack_stream(ht, hash_str, stream_local, workers=workers, quiet=quiet,
                                 label=lbl, checkpoint_meta=cp_meta, restore_path=restore_path)
    elapsed = time.time() - t_loc

    if found:
        clear_checkpoint(restore_path)
        if use_pot:
            pot_save(ht, hash_str, found, pot_path)
        if emit:
            _report_found(hash_str, found, lbl, elapsed, quiet, username)
        _done(found, lbl)
    else:
        if emit:
            if quiet:
                print((username + ":" if username else "") + hash_str + ":NOT_FOUND")
            else:
                print(RR + "\n[" + WW + "!" + RR + "] " + GG + "Password not found. (%d candidates in %.2fs)\n" % (tested, elapsed) + W)
        _done(None, None)
    return found


# ---------------------------------------------------------------
# Output renderers for results
# ---------------------------------------------------------------
def render_results(results: list[dict], fmt: str) -> str:
    if fmt == "json":
        return json.dumps(results, indent=2, ensure_ascii=False)
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["user", "hash", "type", "password", "status", "source"])
    for r in results:
        status = "cracked" if r["password"] else ("unknown_type" if r["type"] is None else "not_found")
        w.writerow([r.get("user", ""), r["hash"], r["type"] or "", r["password"] or "", status, r.get("source") or ""])
    return out.getvalue()


def _parse_hash_line(line: str, split_user: bool) -> tuple[str, str]:
    """Return (username, hash). With split_user, left of first ':' is the username."""
    line = line.strip()
    if split_user and ":" in line:
        user, h = line.split(":", 1)
        return user, h.strip()
    return "", line


# ---------------------------------------------------------------
# Main
# ---------------------------------------------------------------
def main() -> None:
    parser = argparse.ArgumentParser(description="Hasher - advanced hybrid hash cracker.")
    parser.add_argument("-H", "--hash", help="Hash to crack (non-interactive).")
    parser.add_argument("-f", "--file", help="File with one hash per line.")
    parser.add_argument("--cap", metavar="FILE", help="Extract WPA handshakes from a capture (.pcap/.pcapng/.hccapx) and crack them.")
    parser.add_argument("--extract", metavar="FILE", help="Extract WPA 22000 lines from a capture and print them (no cracking).")
    parser.add_argument("--hashcat", action="store_true", help="Hand off to a locally installed hashcat (GPU) instead of the built-in cracker.")
    parser.add_argument("--username", action="store_true", help="Parse 'user:hash' lines (keep username in output).")
    parser.add_argument("-t", "--type", help="Hash type (see --info). Auto-detected if omitted.")
    parser.add_argument("-w", "--wordlist", nargs="+", default=[DEFAULT_WORDLIST],
                        help="One or more wordlist files or directories (.txt/.gz/.tar.gz).")
    parser.add_argument("--stdin", action="store_true", help="Read candidate passwords from stdin.")
    parser.add_argument("--remote-wl", default="all", help="Remote repo preset or raw URL (see --info).")
    parser.add_argument("--no-remote", action="store_true", help="Disable remote repository lookups.")
    parser.add_argument("--refresh-cache", action="store_true", help="Force re-download of cached remote repos.")
    parser.add_argument("--save-remote", action="store_true", help="Append remote words into local Wordlist.txt.")
    parser.add_argument("--no-online", action="store_true", help="Disable online database API lookups.")
    parser.add_argument("--api-key", default="", help="Optional API key for hashes.com.")
    parser.add_argument("--potfile", default=DEFAULT_POTFILE, help="Path to potfile.")
    parser.add_argument("--no-pot", action="store_true", help="Disable potfile lookup and saving.")
    parser.add_argument("--show", action="store_true", help="List cracked hashes from the potfile and exit.")
    parser.add_argument("--export-pot", metavar="FILE", help="Export potfile and exit.")
    parser.add_argument("--export-format", default="hashcat", choices=["hashcat", "john", "plain", "csv"],
                        help="Format for --export-pot (default: hashcat).")
    parser.add_argument("--import-pot", metavar="FILE", help="Merge an external potfile into ours and exit.")
    parser.add_argument("--emit-hashcat", action="store_true", help="Print the equivalent hashcat/john command and exit.")
    parser.add_argument("--rules", nargs="?", const="standard", choices=["light", "standard", "full"],
                        help="Enable rule-based mangling (light, standard, full).")
    parser.add_argument("--rules-file", help="Hashcat-style rule file (overrides --rules).")
    parser.add_argument("--mask", help="Mask attack (e.g. ?u?l?l?l?d?d?d?d).")
    parser.add_argument("--hybrid", help="Hybrid wordlist + mask suffix (e.g. ?d?d?d?d).")
    parser.add_argument("--combinator", help="Second wordlist for combinator attack.")
    parser.add_argument("--comb-sep", default="", help="Separator between combinator words.")
    parser.add_argument("--session", help="Named session for checkpoints (separate restore point).")
    parser.add_argument("--restore", action="store_true", help="Resume last interrupted session.")
    parser.add_argument("-T", "--threads", type=int, default=max(1, os.cpu_count() or 1),
                        help="Worker processes (default: CPU count).")
    parser.add_argument("-q", "--quiet", action="store_true", help="Only print 'hash:password' lines.")
    parser.add_argument("--json", action="store_true", help="Write results as JSON (use with -o).")
    parser.add_argument("--csv", action="store_true", help="Write results as CSV (use with -o).")
    parser.add_argument("-o", "--output", help="Write cracked results to this file.")
    parser.add_argument("-I", "--identify", action="store_true", help="Only identify hash type(s).")
    parser.add_argument("-b", "--brute", action="store_true", help="Brute-force instead of a wordlist.")
    parser.add_argument("--charset", default="lower", help="Brute-force charset preset or literal chars.")
    parser.add_argument("--min-len", type=int, default=1, help="Brute-force minimum length.")
    parser.add_argument("--max-len", type=int, default=4, help="Brute-force maximum length.")
    parser.add_argument("-i", "--info", action="store_true", help="Show info, types, and repos.")
    parser.add_argument("-u", "--update", action="store_true", help="Update the bundled wordlist.")
    parser.add_argument("--no-color", action="store_true", help="Disable colored output.")
    parser.add_argument("--version", action="version", version="Hasher " + VERSION)
    args = parser.parse_args()

    _setup_colors(enabled=_colors.should_color(args.no_color, args.quiet))

    if args.update:
        update_wordlist()
    if args.info:
        banner()
        info()
        return
    if args.show:
        if not args.quiet:
            banner()
        show_potfile(args.potfile, args.quiet)
        return
    if args.export_pot:
        export_pot(args.potfile, args.export_pot, args.export_format, args.quiet)
        return
    if args.import_pot:
        import_pot(args.import_pot, args.potfile, args.quiet)
        return
    if args.emit_hashcat:
        hv = (args.hash or "").strip()
        if not hv:
            print(RR + "[" + WW + "!" + RR + "] " + GG + "--emit-hashcat needs -H <hash>.\n" + W)
            sys.exit(1)
        ht = (TYPE_ALIASES.get((args.type or "").strip().lower())
              or detect_type(hv, interactive=False))
        if not ht:
            print(RR + "[" + WW + "!" + RR + "] " + GG + "Hash type unknown; use -t.\n" + W)
            sys.exit(1)
        wl = args.wordlist[0] if isinstance(args.wordlist, list) and args.wordlist else None
        emit_hashcat(ht, hv, wl, args.quiet)
        return

    # Extract WPA handshakes from a capture and print the 22000 lines.
    if args.extract:
        try:
            lines = _capture.parse_file(args.extract)
        except OSError as e:
            print(RR + "[" + WW + "!" + RR + "] " + GG + "Can't read capture: " + str(e) + "\n" + W)
            sys.exit(1)
        if not lines and not args.quiet:
            print(RR + "[" + WW + "!" + RR + "] " + GG + "No handshakes found in " + args.extract + "\n" + W)
        for ln in lines:
            print(ln)
        return

    restore_path = DEFAULT_RESTORE
    if args.session:
        safe = "".join(c if c.isalnum() or c in ("-", "_") else "_" for c in args.session)
        restore_path = DEFAULT_RESTORE + "." + safe

    # Restore
    skip_offset = 0
    if args.restore:
        cp = load_checkpoint(restore_path)
        if not cp:
            print(RR + "[" + WW + "!" + RR + "] " + GG + "No checkpoint found to restore.\n" + W)
            sys.exit(1)
        args.hash = cp.get("hash")
        args.type = cp.get("htype")
        wl = cp.get("wordlist", args.wordlist)
        args.wordlist = wl if isinstance(wl, list) else [wl]
        args.rules = cp.get("rule_level", args.rules)
        args.hybrid = cp.get("hybrid_mask", args.hybrid)
        skip_offset = int(cp.get("offset", 0))
        if not args.quiet:
            print(GG + f"[+] Restoring session for {args.hash} from offset {skip_offset:,}..." + W)

    # Identify only
    if args.identify:
        if not args.quiet:
            banner()
        if args.file:
            try:
                with open(args.file, encoding="utf-8", errors="ignore") as f:
                    targets = [h.strip() for h in f if h.strip()]
            except OSError:
                print(RR + "[" + WW + "!" + RR + "] " + GG + "Can't read file: " + args.file + "\n" + W)
                sys.exit(1)
        elif args.hash:
            targets = [args.hash.strip()]
        else:
            try:
                targets = [input(YY + "[" + WW + "?" + YY + "]" + GG + " Hash: " + W).strip()]
            except (EOFError, KeyboardInterrupt):
                print(RR + "\n[" + WW + "!" + RR + "] " + GG + "Exiting...\n" + W)
                return
        for h in targets:
            if h:
                _, hv = _parse_hash_line(h, args.username)
                print_identify(hv, args.quiet)
        if not args.quiet:
            print()
        return

    htype = None
    if args.type:
        key = args.type.strip().lower()
        if key not in TYPE_ALIASES:
            print(RR + "[" + WW + "!" + RR + "] " + GG + "Unknown type '" + args.type + "'. See --info.\n" + W)
            sys.exit(1)
        htype = TYPE_ALIASES[key]

    workers = max(1, args.threads)
    use_online = not args.no_online
    use_pot = not args.no_pot
    remote_targets = [] if args.no_remote else resolve_remote_targets(args.remote_wl)

    rule_lines = load_rules_file(args.rules_file) if args.rules_file else None
    if args.rules_file and not rule_lines:
        print(RR + "[" + WW + "!" + RR + "] " + GG + "No usable rules in: " + args.rules_file + "\n" + W)
        sys.exit(1)

    # Mask attack
    if args.mask:
        if not args.quiet:
            banner()
        hv = args.hash.strip() if args.hash else input(YY + "[" + WW + "?" + YY + "]" + GG + " Hash: " + W).strip()
        ht = htype or detect_type(hv, interactive=True)
        if not ht:
            print(RR + "[" + WW + "!" + RR + "] " + GG + "Hash type unknown; use -t.\n" + W)
            sys.exit(1)
        combos = mask_total_combos(args.mask)
        if not args.quiet:
            print(BB + "[" + RR + "=" + BB + "] " + GG + f"Mask: {WW}{args.mask} {GG}({combos:,} combos)" + W)
            estimate_time(ht, combos, args.quiet)
        t0 = time.time()
        found, tested = crack_stream(ht, hv, iter_mask(args.mask), workers=workers, quiet=args.quiet,
                                     label="mask", total=combos or None)
        if found:
            if use_pot:
                pot_save(ht, hv, found, args.potfile)
            _report_found(hv, found, "Mask Attack", time.time() - t0, args.quiet)
        else:
            print(RR + f"\n[!] Not found in mask ({tested:,} combos in {time.time() - t0:.2f}s)\n" + W)
        return

    # Brute force
    if args.brute:
        if not args.quiet:
            banner()
        charset = resolve_charset(args.charset)
        if not charset:
            print(RR + "[" + WW + "!" + RR + "] " + GG + "Empty charset.\n" + W)
            sys.exit(1)
        if args.min_len < 1 or args.max_len < args.min_len:
            print(RR + "[" + WW + "!" + RR + "] " + GG + "Invalid length range.\n" + W)
            sys.exit(1)
        if args.file:
            try:
                with open(args.file, encoding="utf-8", errors="ignore") as f:
                    targets = [h.strip() for h in f if h.strip()]
            except OSError:
                print(RR + "[" + WW + "!" + RR + "] " + GG + "Can't read file: " + args.file + "\n" + W)
                sys.exit(1)
        elif args.hash:
            targets = [args.hash.strip()]
        else:
            try:
                targets = [input(YY + "[" + WW + "?" + YY + "]" + GG + " Hash: " + W).strip()]
            except (EOFError, KeyboardInterrupt):
                print(RR + "\n[" + WW + "!" + RR + "] " + GG + "Exiting...\n" + W)
                return
        for hv in targets:
            if not hv:
                continue
            user, hv = _parse_hash_line(hv, args.username)
            ht = htype or detect_type(hv, interactive=False)
            if ht is None:
                print((hv + ":UNKNOWN_TYPE") if args.quiet else
                      (RR + "[" + WW + "!" + RR + "] " + GG + "Can't detect type for " + WW + hv + GG + "; use -t.\n" + W))
                continue
            if ht in BRUTE_UNSUPPORTED:
                print((hv + ":UNSUPPORTED") if args.quiet else
                      (RR + "[" + WW + "!" + RR + "] " + GG + "Brute-force not supported for '" + ht + "'.\n" + W))
                continue
            if ht in VERIFY_SCHEMES and not args.quiet:
                print(YY + "[" + WW + "i" + YY + "] " + GG + "'" + ht + "' is slow; wordlist is recommended over brute-force." + W)
            if not args.quiet:
                print(BB + "[" + RR + "=" + BB + "] " + GG + "Hash type: " + WW + ht + W)
                print(BB + "[" + WW + "*" + BB + "] " + GG + "Brute-force charset=" + WW + str(len(charset))
                      + GG + " len=" + WW + str(args.min_len) + "-" + str(args.max_len) + GG + "...\n" + W)
                total_bf = sum(len(charset) ** L for L in range(args.min_len, args.max_len + 1))
                estimate_time(ht, total_bf, args.quiet)
            start = time.time()
            found = brute_force(ht, hv, charset, args.min_len, args.max_len, args.quiet)
            elapsed = time.time() - start
            if found:
                if use_pot:
                    pot_save(ht, hv, found, args.potfile)
                _report_found(hv, found, "Brute-Force", elapsed, args.quiet, user)
            elif args.quiet:
                print(hv + ":NOT_FOUND")
            else:
                print(RR + "\n[" + WW + "!" + RR + "] " + GG + "Not found (len %d-%d) in %.2fs\n"
                      % (args.min_len, args.max_len, elapsed) + W)
        return

    structured = args.json or args.csv
    if not args.quiet and not structured:
        banner()

    # stdin candidates
    stdin_words = None
    if args.stdin:
        stdin_words = [ln.strip() for ln in sys.stdin.read().splitlines() if ln.strip()]

    wl_paths = expand_wordlist_paths(args.wordlist)
    has_local = bool(wl_paths)
    if not stdin_words and not has_local and not use_online and not remote_targets:
        print(RR + "[" + WW + "!" + RR + "] " + GG + "No wordlist available: " + WW + ", ".join(args.wordlist) + W)
        print(GG + "    Run '" + WW + os.path.basename(sys.argv[0]) + " -u" + GG + "' to download it, or use '-w <file>'.\n" + W)
        sys.exit(1)

    comb_words = load_words(args.combinator) if args.combinator else None
    results: list[dict] = []

    # Extract handshakes from a capture file (.pcap/.pcapng/.hccapx).
    cap_lines: list[str] | None = None
    if args.cap:
        try:
            cap_lines = _capture.parse_file(args.cap)
        except OSError as e:
            print(RR + "[" + WW + "!" + RR + "] " + GG + "Can't read capture: " + str(e) + "\n" + W)
            sys.exit(1)
        if not cap_lines:
            print(RR + "[" + WW + "!" + RR + "] " + GG + "No handshakes found in " + args.cap + "\n" + W)
            sys.exit(1)
        if not args.quiet:
            print(GG + "[" + WW + "+" + GG + "] Extracted " + WW + str(len(cap_lines))
                  + GG + " handshake(s) from " + WW + args.cap + W)

    # GPU hand-off to a locally installed hashcat.
    if args.hashcat:
        if cap_lines:
            targets = cap_lines
        elif args.file:
            with open(args.file, encoding="utf-8", errors="ignore") as f:
                targets = [h.strip() for h in f if h.strip()]
        elif args.hash:
            targets = [args.hash.strip()]
        else:
            targets = [input(YY + "[" + WW + "?" + YY + "]" + GG + " Hash: " + W).strip()]
        ht_hc = htype or detect_type(targets[0], interactive=False) if targets else None
        if not ht_hc:
            print(RR + "[" + WW + "!" + RR + "] " + GG + "Hash type unknown; use -t.\n" + W)
            sys.exit(1)
        wl0 = next((p for p in wl_paths if os.path.exists(p)), None)
        rc = run_hashcat(ht_hc, targets, wl0, args.potfile, args.quiet)
        sys.exit(rc if rc >= 0 else 1)

    common_kwargs = dict(
        words=stdin_words, workers=workers, quiet=args.quiet, use_online=use_online,
        remote_targets=remote_targets, save_remote=args.save_remote, refresh_cache=args.refresh_cache,
        rule_level=args.rules, rule_lines=rule_lines, hybrid_mask=args.hybrid,
        combinator_words=comb_words, comb_sep=args.comb_sep,
        wordlist_paths=wl_paths if (has_local and not stdin_words) else None,
        skip_offset=skip_offset, pot_path=args.potfile, use_pot=use_pot,
        api_key=args.api_key, restore_path=restore_path,
        sink=results if (structured or args.output or args.file or args.cap) else None,
        emit=not structured,
    )

    if cap_lines:
        for line in cap_lines:
            crack(line, htype, interactive=False, username="", **common_kwargs)
        _finish(results, args)
        return

    if args.file:
        try:
            with open(args.file, encoding="utf-8", errors="ignore") as f:
                raw_lines = [h.strip() for h in f if h.strip()]
        except OSError:
            print(RR + "[" + WW + "!" + RR + "] " + GG + "Can't read file: " + args.file + "\n" + W)
            sys.exit(1)
        for line in raw_lines:
            user, hv = _parse_hash_line(line, args.username)
            crack(hv, htype, interactive=False, username=user, **common_kwargs)
        _finish(results, args)
        return

    if args.hash:
        user, hv = _parse_hash_line(args.hash, args.username)
        crack(hv, htype, interactive=False, username=user, **common_kwargs)
        _finish(results, args)
        return

    try:
        hash_str = input(YY + "[" + WW + "?" + YY + "]" + GG + " Hash: " + W)
    except (EOFError, KeyboardInterrupt):
        print(RR + "\n[" + WW + "!" + RR + "] " + GG + "Exiting...\n" + W)
        return
    user, hv = _parse_hash_line(hash_str, args.username)
    crack(hv, htype, interactive=True, username=user, **common_kwargs)
    _finish(results, args)


def _finish(results: list[dict], args) -> None:
    # Summary for multi-hash runs
    if (args.file or args.cap) and results and not args.quiet and not (args.json or args.csv):
        cracked = sum(1 for r in results if r["password"])
        print(GG + "[" + WW + "i" + GG + "] Summary: " + WW + str(cracked) + GG + " / "
              + WW + str(len(results)) + GG + " cracked." + W)
    # Structured output
    if args.json or args.csv:
        blob = render_results(results, "json" if args.json else "csv")
        if args.output:
            try:
                with open(args.output, "w", encoding="utf-8") as f:
                    f.write(blob)
                if not args.quiet:
                    print(GG + "[" + WW + "+" + GG + "] Results written to " + WW + args.output + W)
            except OSError as e:
                print(RR + "[" + WW + "!" + RR + "] Save error: " + str(e) + W)
        else:
            print(blob)
    elif args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as f:
                for r in results:
                    if r["password"]:
                        f.write(((r["user"] + ":") if r.get("user") else "") + r["hash"] + ":" + r["password"] + "\n")
            if not args.quiet:
                print(GG + "[" + WW + "+" + GG + "] Cracked results written to " + WW + args.output + W)
        except OSError as e:
            print(RR + "[" + WW + "!" + RR + "] Save error: " + str(e) + W)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(RR + "\n[" + WW + "!" + RR + "] " + GG + "Interrupted.\n" + W)
        sys.exit(1)
