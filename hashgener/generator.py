#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Hashgen v2.4.0 - Hash Generator (Python 3) - Fully Automated Edition
# Author: TheDarkRoot - https://github.com/TheDarkRoot

from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import hmac
import io
import json
import os
import struct
import sys
import zlib

from .core import bootstrap as _bootstrap
from .core import colors as _colors
from .core import util as _util
from .modern import jwt as _jwt

__version__ = "2.4.0"
VERSION = "v" + __version__
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
RAW_SELF = "https://raw.githubusercontent.com/TheDarkRoot/Tdr-Tool/main/Hashgen/Hashgen.py"
RAW_SELF_SHA = RAW_SELF + ".sha256"

# Full automation: ensure optional deps exist (silent; see hashgener.core.bootstrap).
_bootstrap.ensure(env_flag="HASHGEN_NO_BOOTSTRAP")

# Colors: module-level globals populated by the shared color system.
BB = YY = GG = WW = RR = CC = MM = B = Y = G = W = R = C = M = P = ""


def _setup_colors(enabled: bool) -> None:
    _colors.apply(globals(), enabled)


def _md4(data: bytes) -> str:
    return _util.md4_hex(data)


# passlib is ensured by the bootstrap, but we still guard the import.
try:
    from passlib.registry import get_crypt_handler
    HAVE_PASSLIB = True
except ImportError:
    HAVE_PASSLIB = False


# ---------------------------------------------------------------
# Built-in (stdlib) digests operate on raw bytes (no external deps)
# ---------------------------------------------------------------
BUILTIN = {
    "MD4": lambda b: _md4(b),
    "MD5": lambda b: hashlib.md5(b).hexdigest(),
    "SHA1": lambda b: hashlib.sha1(b).hexdigest(),
    "SHA224": lambda b: hashlib.sha224(b).hexdigest(),
    "SHA256": lambda b: hashlib.sha256(b).hexdigest(),
    "SHA384": lambda b: hashlib.sha384(b).hexdigest(),
    "SHA512": lambda b: hashlib.sha512(b).hexdigest(),
    "SHA3-256": lambda b: hashlib.sha3_256(b).hexdigest(),
    "SHA3-512": lambda b: hashlib.sha3_512(b).hexdigest(),
    "BLAKE2b": lambda b: hashlib.blake2b(b).hexdigest(),
    "BLAKE2s": lambda b: hashlib.blake2s(b).hexdigest(),
    "RIPEMD160": lambda b: hashlib.new("ripemd160", b).hexdigest(),
    "CRC32": lambda b: "%08x" % (zlib.crc32(b) & 0xffffffff),
    "ADLER32": lambda b: "%08x" % (zlib.adler32(b) & 0xffffffff),
}

# passlib schemes: (display name -> passlib scheme name)
PASSLIB = {
    "MySQL 3.2.3": "mysql323",
    "MySQL 4.1": "mysql41",
    "MSSQL 2000": "mssql2000",
    "MSSQL 2005": "mssql2005",
    "LanManager Hash": "lmhash",
    "Windows NT-Hash": "nthash",
    "Oracle11": "oracle11",
    "Cisco Type 7": "cisco_type7",
    "DES Crypt": "des_crypt",
    "BSDi Crypt": "bsdi_crypt",
    "BIGCrypt": "bigcrypt",
    "Crypt16": "crypt16",
    "MD5 Crypt": "md5_crypt",
    "SHA1 Crypt": "sha1_crypt",
    "SHA256 Crypt": "sha256_crypt",
    "SHA512 Crypt": "sha512_crypt",
    "Sun MD5 Crypt": "sun_md5_crypt",
    "Apr MD5 Crypt": "apr_md5_crypt",
    "PHPASS": "phpass",
    "CTA PBKDF2 SHA1": "cta_pbkdf2_sha1",
    "Dlitz PBKDF2 SHA1": "dlitz_pbkdf2_sha1",
    "Atlassian PBKDF2": "atlassian_pbkdf2_sha1",
    "Django PBKDF2 SHA1": "django_pbkdf2_sha1",
    "Django PBKDF2 SHA256": "django_pbkdf2_sha256",
    "Grub PBKDF2": "grub_pbkdf2_sha512",
    "SCRAM Hash": "scram",
    "BSD nthash": "bsd_nthash",
    "FSHP": "fshp",
    # Modern password hashes
    "bcrypt": "bcrypt",
    "Argon2": "argon2",
    "scrypt": "scrypt",
}

# ---------------------------------------------------------------
# Categorized order (used for numbering AND grouped display)
# ---------------------------------------------------------------
RAW_ORDER = [
    "MD4", "MD5", "SHA1", "SHA224", "SHA256", "SHA384", "SHA512",
    "SHA3-256", "SHA3-512", "BLAKE2b", "BLAKE2s", "RIPEMD160", "CRC32", "ADLER32",
]
DB_ORDER = [
    "MySQL 3.2.3", "MySQL 4.1", "MSSQL 2000", "MSSQL 2005",
    "LanManager Hash", "Windows NT-Hash", "Oracle11", "Cisco Type 7",
]
CRYPT_ORDER = [
    "DES Crypt", "BSDi Crypt", "BIGCrypt", "Crypt16", "MD5 Crypt", "SHA1 Crypt",
    "SHA256 Crypt", "SHA512 Crypt", "Sun MD5 Crypt", "Apr MD5 Crypt", "PHPASS",
    "CTA PBKDF2 SHA1", "Dlitz PBKDF2 SHA1", "Atlassian PBKDF2", "Django PBKDF2 SHA1",
    "Django PBKDF2 SHA256", "Grub PBKDF2", "SCRAM Hash", "BSD nthash", "FSHP",
    "bcrypt", "Argon2", "scrypt",
]

CATEGORIES = [
    ("Raw Digests", RAW_ORDER),
    ("Database Hashes", DB_ORDER),
    ("Crypt / Password Hashes", CRYPT_ORDER),
]

ORDER = RAW_ORDER + DB_ORDER + CRYPT_ORDER
CATEGORY_OF = {lbl: name for name, lst in CATEGORIES for lbl in lst}


def _build_alias_map() -> dict[str, str]:
    """Map user-typed names (labels, schemes, spaced/dashed/underscored) -> canonical label."""
    m: dict[str, str] = {}
    for lbl in ORDER:
        low = lbl.lower()
        for key in (low, low.replace(" ", ""), low.replace(" ", "-"), low.replace(" ", "_")):
            m[key] = lbl
    for lbl, scheme in PASSLIB.items():
        m[scheme.lower()] = lbl
    return m


ALIASES = _build_alias_map()


def _hexish(s: str) -> bool:
    # Correct hex-shape test (see hashgener.core.util.is_hex). All-digit and
    # all-letter hex strings are valid hashes too.
    return _util.is_hex(s)


def guess_type(h: str) -> list[str]:
    """Guess a hash's possible type(s) from shape/length."""
    h = h.strip()
    low = h.lower()
    if low.startswith(("$2a$", "$2b$", "$2y$")):
        return ["bcrypt"]
    if low.startswith("$argon2"):
        return ["Argon2"]
    if low.startswith("$scrypt$") or h.startswith("$7$"):
        return ["scrypt"]
    if h.startswith("$6$"):
        return ["SHA512 Crypt"]
    if h.startswith("$5$"):
        return ["SHA256 Crypt"]
    if h.startswith("$1$"):
        return ["MD5 Crypt"]
    if h.startswith("$apr1$"):
        return ["Apr MD5 Crypt"]
    if h.startswith(("$P$", "$H$")):
        return ["PHPASS"]
    if h.startswith("*") and len(h) == 41 and _hexish(h[1:]):
        return ["MySQL 4.1"]
    if _hexish(h):
        return {
            8: ["CRC32", "ADLER32"],
            16: ["MySQL 3.2.3"],
            32: ["MD5", "MD4", "Windows NT-Hash"],
            40: ["SHA1", "RIPEMD160"],
            56: ["SHA224"],
            64: ["SHA256", "SHA3-256", "BLAKE2s"],
            96: ["SHA384"],
            128: ["SHA512", "SHA3-512", "BLAKE2b"],
        }.get(len(h), [])
    return []


# hashlib algorithm names for raw digests that support HMAC / streaming
HASHLIB_NAME = {
    "MD5": "md5", "SHA1": "sha1", "SHA224": "sha224", "SHA256": "sha256",
    "SHA384": "sha384", "SHA512": "sha512", "SHA3-256": "sha3_256",
    "SHA3-512": "sha3_512", "BLAKE2b": "blake2b", "BLAKE2s": "blake2s",
    "RIPEMD160": "ripemd160",
}


def _raw_digest(label: str, data: bytes) -> bytes | None:
    """Raw digest bytes for a built-in algorithm, or None if not a raw digest."""
    name = HASHLIB_NAME.get(label)
    if name:
        return hashlib.new(name, data).digest()
    if label == "MD4":
        return _util.md4_bytes(data)
    if label == "CRC32":
        return struct.pack(">I", zlib.crc32(data) & 0xffffffff)
    if label == "ADLER32":
        return struct.pack(">I", zlib.adler32(data) & 0xffffffff)
    return None


def _encode(raw: bytes, b64: bool) -> str:
    return base64.b64encode(raw).decode() if b64 else raw.hex()


def _digest_value(label: str, data: bytes, iterations: int, b64: bool) -> str | None:
    raw = _raw_digest(label, data)
    if raw is None:
        return None
    for _ in range(max(1, iterations) - 1):  # chain on hex, e.g. md5(md5(x))
        raw = _raw_digest(label, raw.hex().encode())
    return _encode(raw, b64)


def _hmac_value(label: str, data: bytes, key: str, iterations: int, b64: bool) -> str | None:
    name = HASHLIB_NAME.get(label)
    if not name:
        return None
    k = key.encode()
    raw = hmac.new(k, data, name).digest()
    for _ in range(max(1, iterations) - 1):
        raw = hmac.new(k, raw, name).digest()
    return _encode(raw, b64)


# ---------------------------------------------------------------
# Core compute (operates on raw bytes so file & string share one path)
# ---------------------------------------------------------------
def compute(label: str, data: bytes, *, hmac_key: str | None = None,
            rounds: int | None = None, salt: str | None = None,
            iterations: int = 1, b64: bool = False) -> tuple[str, bool]:
    """Return (value, supported). On unsupported/unavailable returns (note, False)."""
    try:
        if label in BUILTIN:
            if hmac_key is not None:
                v = _hmac_value(label, data, hmac_key, iterations, b64)
                return (v, True) if v is not None else ("n/a (no HMAC for this type)", False)
            v = _digest_value(label, data, iterations, b64)
            return (v, True) if v is not None else ("n/a", False)
        # passlib schemes
        scheme = PASSLIB[label]
        if not HAVE_PASSLIB:
            return "n/a (passlib unavailable)", False
        if hmac_key is not None or b64:
            return "n/a (not applicable)", False
        text = data.decode("utf-8", "ignore")
        handler = get_crypt_handler(scheme)
        if rounds is not None or salt is not None:
            kw = {}
            if rounds is not None:
                kw["rounds"] = rounds
            if salt is not None:
                kw["salt"] = salt
            handler = handler.using(**kw)
        return handler.hash(text), True
    except Exception as e:
        return "n/a (" + str(e).split("\n")[0][:36] + ")", False


def resolve_labels(spec: str | None) -> list[str]:
    """Resolve a comma-separated --algo spec into canonical labels, preserving ORDER."""
    if not spec:
        return list(ORDER)
    wanted: set[str] = set()
    unknown: list[str] = []
    for raw in spec.split(","):
        key = raw.strip().lower()
        if not key:
            continue
        if key in ("raw", "digest", "digests"):
            wanted.update(RAW_ORDER)
        elif key in ("db", "database"):
            wanted.update(DB_ORDER)
        elif key in ("crypt", "password", "pw"):
            wanted.update(CRYPT_ORDER)
        elif key in ("all", "*"):
            wanted.update(ORDER)
        elif key in ALIASES:
            wanted.add(ALIASES[key])
        else:
            unknown.append(raw.strip())
    if unknown:
        print(RR + "[" + WW + "!" + RR + "] " + GG + "Unknown algorithm(s): " + WW
              + ", ".join(unknown) + GG + "  (see --info)\n" + W)
        sys.exit(1)
    return [lbl for lbl in ORDER if lbl in wanted]


# ---------------------------------------------------------------
# Generation
# ---------------------------------------------------------------
def generate(data: bytes, labels: list[str] | None = None, **opts) -> list[dict]:
    """Produce results for the requested labels. Each item is a dict.
    Extra keyword options (hmac_key, rounds, salt, iterations, b64) pass to compute()."""
    labels = labels or ORDER
    results: list[dict] = []
    for label in labels:
        idx = ORDER.index(label) + 1
        value, ok = compute(label, data, **opts)
        results.append({
            "index": idx,
            "algorithm": label,
            "category": CATEGORY_OF.get(label, ""),
            "value": value,
            "supported": ok,
        })
    return results


# ---------------------------------------------------------------
# File / directory hashing (streaming, memory-friendly) & checksum verify
# ---------------------------------------------------------------
_CHUNK = 1 << 20  # 1 MiB
_LEN_TO_LABEL = {32: "MD5", 40: "SHA1", 56: "SHA224", 64: "SHA256",
                 96: "SHA384", 128: "SHA512", 8: "CRC32"}


def hash_file(path: str, label: str, iterations: int = 1, b64: bool = False,
              hmac_key: str | None = None) -> str | None:
    """Stream a file through a raw-digest algorithm (handles very large files).
    Returns None for algorithms that can't hash a file (passlib schemes)."""
    name = HASHLIB_NAME.get(label) or ("md4" if label == "MD4" else None)
    try:
        if hmac_key is not None:
            if not name:
                return None
            h = hmac.new(hmac_key.encode(), b"", name)
            with open(path, "rb") as f:
                for chunk in iter(lambda: f.read(_CHUNK), b""):
                    h.update(chunk)
            raw = h.digest()
        elif name:
            h = hashlib.new(name)
            with open(path, "rb") as f:
                for chunk in iter(lambda: f.read(_CHUNK), b""):
                    h.update(chunk)
            raw = h.digest()
        elif label in ("CRC32", "ADLER32"):
            fn = zlib.crc32 if label == "CRC32" else zlib.adler32
            acc = 0
            with open(path, "rb") as f:
                for chunk in iter(lambda: f.read(_CHUNK), b""):
                    acc = fn(chunk, acc)
            raw = struct.pack(">I", acc & 0xffffffff)
        else:
            return None  # passlib scheme — not meaningful for a file
    except OSError:
        return None
    if hmac_key is None:
        for _ in range(max(1, iterations) - 1):
            raw = _raw_digest(label, raw.hex().encode())
    return _encode(raw, b64)


def expand_files(paths: list[str], recursive: bool) -> list[str]:
    out: list[str] = []
    for p in paths:
        if os.path.isdir(p):
            if recursive:
                for root, _dirs, files in os.walk(p):
                    out.extend(os.path.join(root, fn) for fn in sorted(files))
            else:
                out.extend(os.path.join(p, fn) for fn in sorted(os.listdir(p))
                           if os.path.isfile(os.path.join(p, fn)))
        elif os.path.isfile(p):
            out.append(p)
        else:
            print(RR + "[" + WW + "!" + RR + "] " + GG + "No such file/dir: " + p + W)
    return out


def check_files(check_path: str, forced_label: str | None, quiet: bool) -> int:
    """Verify files against a checksum file (sha256sum-style 'hash  path' lines).
    Returns a process exit code (0 = all OK)."""
    try:
        with open(check_path, encoding="utf-8", errors="ignore") as f:
            lines = [ln.rstrip("\r\n") for ln in f if ln.strip()]
    except OSError:
        print(RR + "[" + WW + "!" + RR + "] " + GG + "Can't read checkfile: " + check_path + "\n" + W)
        return 1
    ok = bad = miss = 0
    for ln in lines:
        parts = ln.split(None, 1)
        if len(parts) != 2:
            continue
        exp, name = parts[0].strip().lower(), parts[1].lstrip("*").strip()
        label = forced_label or _LEN_TO_LABEL.get(len(exp))
        if not label:
            print((name + ": UNKNOWN-ALGO") if quiet else
                  (YY + name + GG + ": can't guess algorithm (use -a)" + W))
            bad += 1
            continue
        got = hash_file(name, label)
        if got is None:
            miss += 1
            print((name + ": MISSING") if quiet else (RR + name + ": MISSING" + W))
        elif got.lower() == exp:
            ok += 1
            if not quiet:
                print(GG + name + ": OK" + W)
            else:
                print(name + ": OK")
        else:
            bad += 1
            print((name + ": FAILED") if quiet else (RR + name + ": FAILED" + W))
    if not quiet:
        print(GG + "[" + WW + "i" + GG + "] " + str(ok) + " OK, " + str(bad)
              + " failed, " + str(miss) + " missing." + W)
    return 0 if (bad == 0 and miss == 0) else 1


# ---------------------------------------------------------------
# Renderers
# ---------------------------------------------------------------
def render_text(results: list[dict], grouped: bool = True) -> str:
    width = max((len(r["algorithm"]) for r in results), default=4)
    out = io.StringIO()
    if grouped:
        shown = {r["algorithm"]: r for r in results}
        for cat_name, labels in CATEGORIES:
            cat_items = [shown[lbl] for lbl in labels if lbl in shown]
            if not cat_items:
                continue
            out.write(CC + "\n  " + cat_name + GG + "\n" + W)
            out.write(P + "  " + "-" * (len(cat_name) + 2) + W + "\n")
            for r in cat_items:
                color = W if r["supported"] else RR
                out.write(YY + "  [" + WW + "%02d" % r["index"] + YY + "]> " + GG
                          + r["algorithm"].ljust(width) + " : " + color + r["value"] + W + "\n")
    else:
        for r in results:
            color = W if r["supported"] else RR
            out.write(YY + "[" + WW + "%02d" % r["index"] + YY + "]> " + GG
                      + r["algorithm"].ljust(width) + " : " + color + r["value"] + W + "\n")
    return out.getvalue()


def render_json(source: str, results: list[dict]) -> str:
    return json.dumps({"input": source, "count": len(results), "results": results},
                      indent=2, ensure_ascii=False)


def render_csv(source: str, results: list[dict]) -> str:
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["input", "index", "algorithm", "category", "value", "supported"])
    for r in results:
        w.writerow([source, r["index"], r["algorithm"], r["category"], r["value"], r["supported"]])
    return out.getvalue()


def render_quiet(results: list[dict]) -> str:
    if len(results) == 1:
        return results[0]["value"]
    return "\n".join(r["algorithm"] + ":" + r["value"] for r in results)


# ---------------------------------------------------------------
# Verify mode
# ---------------------------------------------------------------
def verify(data: bytes, target: str) -> list[str]:
    """Return the list of algorithms under which `data` matches `target`."""
    target = target.strip()
    matches: list[str] = []
    tlow = target.lower()
    # Raw digests: direct comparison (case-insensitive hex)
    for label in RAW_ORDER:
        try:
            if BUILTIN[label](data).lower() == tlow:
                matches.append(label)
        except Exception:
            continue
    # passlib schemes: cryptographic verify (handles salts/rounds)
    if HAVE_PASSLIB:
        text = data.decode("utf-8", "ignore")
        for label in DB_ORDER + CRYPT_ORDER:
            scheme = PASSLIB[label]
            try:
                handler = get_crypt_handler(scheme)
                if handler.verify(text, target):
                    matches.append(label)
            except Exception:
                continue
    return matches


# ---------------------------------------------------------------
# Banner / Info
# ---------------------------------------------------------------
def banner() -> None:
    print(CC + "\n              Hash Generator" + GG + " " + VERSION)
    print(P + "  #      #" + WW + " #########################################")
    print(P + "  #      #   ##    ####  #    #  ####  ###### #    # ")
    print(P + "  #      #  #  #  #      #    # #    # #      ##   # ")
    print(P + "  ######## #    #  ####  ###### #      #####  # #  # ")
    print(P + "  #      # ######      # #    # #  ### #      #  # # ")
    print(P + "  #      # #    # #    # #    # #    # #      #   ## ")
    print(P + "  #      # #    #  ####  #    #  ####  ###### #    # ")
    print(WW + "  #################[" + CC + " TheDarkRoot" + WW + " ]################## ")
    print(P + "              python3 " + os.path.basename(sys.argv[0]) + " --info\n" + W)


def info() -> None:
    print(GG + "\n 0{======================" + WW + " INFO " + GG + "=======================}0")
    print(GG + " |" + BB + " [" + RR + "=" + BB + "] " + WW + "Name     " + CC + ":" + WW + " Hashgen" + GG + "                              |")
    print(GG + " |" + BB + " [" + RR + "=" + BB + "] " + WW + "Code     " + CC + ":" + WW + " Python3" + GG + "                              |")
    print(GG + " |" + BB + " [" + RR + "=" + BB + "] " + WW + "Version  " + CC + ":" + WW + " " + VERSION + GG + "                               |")
    print(GG + " |" + BB + " [" + RR + "=" + BB + "] " + WW + "Author   " + CC + ":" + WW + " TheDarkRoot" + GG + "                          |")
    print(GG + " |" + BB + " [" + RR + "=" + BB + "] " + WW + "Github   " + CC + ":" + WW + " https://github.com/TheDarkRoot" + GG + "       |")
    print(GG + " 0{===================================================}0\n")
    print(BB + " [" + RR + "=" + BB + "] " + WW + str(len(ORDER)) + " supported hashes (grouped):\n")
    for cat_name, labels in CATEGORIES:
        print(CC + "   " + cat_name + W)
        for label in labels:
            idx = ORDER.index(label) + 1
            print(YY + "     [" + WW + "%02d" % idx + YY + "] " + CC + label + W)
        print()
    print(YY + " Algorithm selection examples (-a):" + W)
    print(CC + "   -a md5,sha256,bcrypt     " + WW + "specific algorithms")
    print(CC + "   -a raw | db | crypt      " + WW + "whole category")
    print(CC + "   -a all                   " + WW + "everything (default)\n" + W)
    print(YY + " Extra modes:" + W)
    print(CC + "   --hmac --key <k>         " + WW + "keyed HMAC (raw digests)")
    print(CC + "   --rounds N / --salt S    " + WW + "crypt scheme cost & salt")
    print(CC + "   --iterations N           " + WW + "nested digest, e.g. md5(md5(x))")
    print(CC + "   --base64                 " + WW + "base64 output instead of hex")
    print(CC + "   -f PATH -r               " + WW + "hash files/folders (streaming)")
    print(CC + "   --check sums.sha256      " + WW + "verify files (sha256sum style)")
    print(CC + "   --jwt --key <k>          " + WW + "sign a JWT (--payload/--alg)\n" + W)


# ---------------------------------------------------------------
# Hardened self-update (integrity-checked, atomic)
# ---------------------------------------------------------------
def update_self() -> None:
    # Hashgen now ships inside the `hashgener` package, so self-overwriting a
    # single file is no longer correct. Point users at the proper update paths.
    print(GG + "[" + WW + "i" + GG + "] Hashgen is part of the Hashgener package. Update with:\n" + W)
    print(CC + "   git pull" + WW + "                 # if you cloned the repo")
    print(CC + "   pip install -U hashgener" + WW + "  # if you installed with pip\n" + W)
    sys.exit()


# ---------------------------------------------------------------
# Input collection
# ---------------------------------------------------------------
def _read_inputs(args) -> list[tuple[str, bytes]]:
    """Return a list of (source_label, data_bytes)."""
    items: list[tuple[str, bytes]] = []

    if args.file:
        for path in args.file:
            try:
                with open(path, "rb") as f:
                    items.append((path, f.read()))
            except OSError as e:
                print(RR + "[" + WW + "!" + RR + "] " + GG + "Can't read file: " + path
                      + " (" + str(e) + ")\n" + W)
        return items

    if args.batch:
        try:
            with open(args.batch, encoding="utf-8", errors="ignore") as f:
                for line in f:
                    s = line.rstrip("\r\n")
                    if s:
                        items.append((s, s.encode("utf-8")))
        except OSError:
            print(RR + "[" + WW + "!" + RR + "] " + GG + "Can't read batch file: " + args.batch + "\n" + W)
            sys.exit(1)
        return items

    if args.string is not None:
        items.append((args.string, args.string.encode("utf-8")))
        return items

    # Piped stdin (non-interactive)
    if not sys.stdin.isatty():
        raw = sys.stdin.read()
        lines = [ln for ln in raw.splitlines() if ln != ""]
        if len(lines) <= 1:
            s = raw.rstrip("\n")
            items.append((s, s.encode("utf-8")))
        else:
            for s in lines:
                items.append((s, s.encode("utf-8")))
        return items

    return items  # empty -> caller prompts interactively


def save_results(source: str, text_blob: str, out_path: str) -> None:
    try:
        with open(out_path, "w", encoding="utf-8") as f:
            f.write(text_blob)
        print(GG + "\n[" + WW + "+" + GG + "] Results saved as \"" + WW + out_path + GG + "\"" + W)
    except Exception as e:
        print(RR + "\n[" + WW + "!" + RR + "] Error saving file: " + str(e) + W)


# ---------------------------------------------------------------
# File-mode runner (streaming)
# ---------------------------------------------------------------
def _run_file_mode(args, labels: list[str], opts: dict) -> int:
    files = expand_files(args.file, args.recursive)
    if not files:
        return 1
    hmac_key = opts.get("hmac_key")
    iters = opts.get("iterations", 1)
    b64 = opts.get("b64", False)
    structured = args.json or args.csv or args.quiet
    json_payload: list[dict] = []
    csv_blocks: list[str] = []
    text_blocks: list[str] = []
    quiet_lines: list[str] = []
    for path in files:
        results = []
        for label in labels:
            val = hash_file(path, label, iterations=iters, b64=b64, hmac_key=hmac_key)
            ok = val is not None
            if not ok:
                val = "n/a (not a file digest)"
            elif args.upper and not b64:
                val = val.upper()
            results.append({"index": ORDER.index(label) + 1, "algorithm": label,
                            "category": CATEGORY_OF.get(label, ""), "value": val, "supported": ok})
        if args.json:
            json_payload.append({"input": path, "count": len(results), "results": results})
        elif args.csv:
            csv_blocks.append(render_csv(path, results))
        elif args.quiet:
            if len(labels) == 1:
                quiet_lines.append(results[0]["value"] + "  " + path)
            else:
                quiet_lines.extend(r["value"] + "  " + path + "  (" + r["algorithm"] + ")" for r in results)
        else:
            header = YY + "[" + WW + "!" + YY + "] " + GG + "Hashes for " + CC + repr(path) + W
            text_blocks.append(header + "\n" + render_text(results, grouped=len(labels) > 1))

    if args.json:
        blob = json.dumps(json_payload if len(json_payload) > 1 else json_payload[0],
                          indent=2, ensure_ascii=False)
    elif args.csv:
        if csv_blocks:
            first = csv_blocks[0].splitlines()
            rest = ["\n".join(b.splitlines()[1:]) for b in csv_blocks]
            blob = first[0] + "\n" + "\n".join(r for r in rest if r)
        else:
            blob = ""
    elif args.quiet:
        blob = "\n".join(quiet_lines)
    else:
        blob = "\n".join(text_blocks)
    print(blob)
    if not structured:
        print(YY + "\n[" + GG + "*" + YY + "] " + GG + "Done.\n" + W)
    if args.output:
        save_results(files[0], blob, args.output)
    return 0


# ---------------------------------------------------------------
# Main
# ---------------------------------------------------------------
def main() -> None:
    parser = argparse.ArgumentParser(
        description="Hashgen - generate/verify %d types of hashes." % len(ORDER),
        add_help=True,
    )
    parser.add_argument("-s", "--string", help="String to hash (non-interactive).")
    parser.add_argument("-f", "--file", nargs="+", metavar="PATH",
                        help="Hash the contents of one or more files (checksums).")
    parser.add_argument("--batch", metavar="LIST",
                        help="Hash every line of a text file (one input per line).")
    parser.add_argument("-a", "--algo", metavar="LIST",
                        help="Comma-separated algorithms or categories (raw/db/crypt/all). Default: all.")
    parser.add_argument("--verify", metavar="HASH",
                        help="Verify the input against this hash; report matching algorithm(s).")
    parser.add_argument("-r", "--recursive", action="store_true", help="Recurse into directories given to -f.")
    parser.add_argument("--check", metavar="FILE", help="Verify files against a checksum file (sha256sum style).")
    parser.add_argument("--hmac", action="store_true", help="Compute keyed HMAC (needs --key); raw digests only.")
    parser.add_argument("--key", help="Secret key for --hmac or --jwt.")
    parser.add_argument("--rounds", "--cost", type=int, dest="rounds",
                        help="Rounds/cost for crypt schemes (bcrypt cost, sha*_crypt rounds, argon2 time).")
    parser.add_argument("--salt", help="Explicit salt for crypt schemes (best-effort per scheme).")
    parser.add_argument("--iterations", type=int, default=1,
                        help="Iterate a raw digest N times, e.g. md5(md5(x)) (default 1).")
    parser.add_argument("--base64", action="store_true", help="Output raw digests in base64 instead of hex.")
    parser.add_argument("--jwt", action="store_true", help="Sign a JWT (needs --key; optional --payload/--alg).")
    parser.add_argument("--payload", help="JSON payload for --jwt (default: a sample payload).")
    parser.add_argument("--alg", default="HS256", help="JWT algorithm: HS256/HS384/HS512 (default HS256).")
    parser.add_argument("-o", "--output", help="Save results to this file.")
    parser.add_argument("--json", action="store_true", help="Output in JSON.")
    parser.add_argument("--csv", action="store_true", help="Output in CSV.")
    parser.add_argument("-q", "--quiet", action="store_true", help="Print only the hash value(s).")
    parser.add_argument("--upper", action="store_true", help="Uppercase hex digests.")
    parser.add_argument("-I", "--identify", metavar="HASH", help="Guess the type of a given hash.")
    parser.add_argument("-i", "--info", action="store_true", help="Show info and grouped hash list.")
    parser.add_argument("-u", "--update", action="store_true", help="Update Hashgen (integrity-checked).")
    parser.add_argument("--no-color", action="store_true", help="Disable colored output.")
    parser.add_argument("--version", action="version", version="Hashgen " + VERSION)
    args = parser.parse_args()

    structured = args.json or args.csv or args.quiet
    _setup_colors(enabled=(not args.no_color) and (not structured)
                  and sys.stdout.isatty() and sys.platform != "win32")

    if args.update:
        update_self()
    if args.info:
        banner()
        info()
        return

    if args.identify is not None:
        if not structured:
            banner()
        h = args.identify.strip()
        cands = guess_type(h)
        if args.quiet:
            print(h + ":" + (",".join(cands) if cands else "UNKNOWN"))
        elif not cands:
            print(RR + "[" + WW + "!" + RR + "] " + WW + h + GG + " -> unknown\n" + W)
        elif len(cands) == 1:
            print(BB + "[" + GG + "=" + BB + "] " + WW + h + GG + " -> " + WW + cands[0] + "\n" + W)
        else:
            print(BB + "[" + YY + "?" + BB + "] " + WW + h + GG + " -> " + YY
                  + " / ".join(cands) + GG + "  (ambiguous)\n" + W)
        return

    # ---- JWT signing ----
    if args.jwt:
        if not args.key:
            print(RR + "[" + WW + "!" + RR + "] " + GG + "--jwt needs --key <secret>.\n" + W)
            sys.exit(1)
        if args.payload:
            try:
                payload = json.loads(args.payload)
            except json.JSONDecodeError as e:
                print(RR + "[" + WW + "!" + RR + "] " + GG + "Invalid --payload JSON: " + str(e) + "\n" + W)
                sys.exit(1)
        else:
            payload = {"sub": "1234567890", "name": "hashgen", "admin": False}
        try:
            token = _jwt.sign(payload, args.key, args.alg)
        except ValueError as e:
            print(RR + "[" + WW + "!" + RR + "] " + GG + str(e) + "\n" + W)
            sys.exit(1)
        print(token)
        return

    # ---- Checksum verification ----
    if args.check:
        forced = resolve_labels(args.algo)
        single = forced[0] if (args.algo and len(forced) == 1) else None
        sys.exit(check_files(args.check, single, args.quiet))

    # Validate option combinations
    if args.hmac and not args.key:
        print(RR + "[" + WW + "!" + RR + "] " + GG + "--hmac needs --key <secret>.\n" + W)
        sys.exit(1)

    opts = dict(hmac_key=(args.key if args.hmac else None),
                rounds=args.rounds, salt=args.salt,
                iterations=max(1, args.iterations), b64=args.base64)

    labels = resolve_labels(args.algo)

    # ---- File mode: stream files/directories through raw-digest algorithms ----
    if args.file:
        exit_code = _run_file_mode(args, labels, opts)
        sys.exit(exit_code)

    inputs = _read_inputs(args)

    # Interactive prompt when nothing was supplied
    if not inputs:
        if not structured:
            banner()
        try:
            s = input(CC + "[" + WW + "~" + CC + "] " + GG + "String" + CC + ": " + W)
        except (EOFError, KeyboardInterrupt):
            print(RR + "\n[" + WW + "!" + RR + "] " + GG + "Exiting...\n" + W)
            return
        inputs = [(s, s.encode("utf-8"))]
        interactive = True
    else:
        interactive = False

    # ---- Verify mode ----
    if args.verify is not None:
        if not structured:
            banner()
        exit_match = False
        for source, data in inputs:
            hits = verify(data, args.verify)
            if hits:
                exit_match = True
            if args.quiet:
                print(source + ":" + (",".join(hits) if hits else "NO_MATCH"))
            elif hits:
                print(GG + "[" + WW + "=" + GG + "] " + WW + repr(source) + GG + " matches "
                      + WW + args.verify + GG + " as " + CC + ", ".join(hits) + W)
            else:
                print(RR + "[" + WW + "!" + RR + "] " + WW + repr(source) + GG
                      + " does NOT match " + WW + args.verify + W)
        sys.exit(0 if exit_match else 1)

    # ---- Generation ----
    if not structured and not interactive:
        banner()

    all_blocks: list[str] = []
    json_payload: list[dict] = []
    for source, data in inputs:
        results = generate(data, labels, **opts)
        if args.upper and not args.base64:
            for r in results:
                if r["supported"] and r["algorithm"] in BUILTIN:
                    r["value"] = r["value"].upper()

        if args.json:
            json_payload.append({"input": source, "count": len(results), "results": results})
        elif args.csv:
            all_blocks.append(render_csv(source, results))
        elif args.quiet:
            all_blocks.append(render_quiet(results))
        else:
            header = (YY + "[" + WW + "!" + YY + "] " + GG + "Hashes for " + CC + repr(source) + W)
            all_blocks.append(header + "\n" + render_text(results, grouped=len(labels) > 1))

    if args.json:
        blob = json.dumps(json_payload if len(json_payload) > 1 else json_payload[0],
                          indent=2, ensure_ascii=False)
    elif args.csv:
        # single header, concatenated rows
        if all_blocks:
            first = all_blocks[0].splitlines()
            rest = ["\n".join(b.splitlines()[1:]) for b in all_blocks]
            blob = first[0] + "\n" + "\n".join(r for r in rest if r)
        else:
            blob = ""
    else:
        blob = "\n".join(all_blocks)

    print(blob)
    if not structured:
        print(YY + "\n[" + GG + "*" + YY + "] " + GG + "Done.\n" + W)

    # Saving
    if args.output:
        save_results(inputs[0][0] if inputs else "", blob, args.output)
    elif interactive and not structured:
        try:
            choice = input(CC + "[" + WW + "~" + CC + "] " + GG + "Save to file? (y/N)" + CC + ": " + W).strip().lower()
        except (EOFError, KeyboardInterrupt):
            choice = "n"
        if choice == "y":
            safe = "".join(c for c in inputs[0][0] if c.isalnum() or c in (" ", "_", "-")).strip() or "hashgen"
            save_results(inputs[0][0], blob, os.path.join(os.getcwd(), safe + ".txt"))


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(RR + "\n[" + WW + "!" + RR + "] " + GG + "Exiting...\n" + W)
        sys.exit(1)
