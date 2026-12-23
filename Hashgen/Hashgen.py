#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Hashgen v2.3.0 - Hash Generator (Python 3) - Fully Automated Edition
# Author: TheDarkRoot - https://github.com/TheDarkRoot

from __future__ import annotations

import argparse
import csv
import hashlib
import importlib
import io
import json
import os
import random
import subprocess
import sys
import zlib

__version__ = "2.3.0"
VERSION = "v" + __version__
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
RAW_SELF = "https://raw.githubusercontent.com/TheDarkRoot/Tdr-Tool/main/Hashgen/Hashgen.py"
RAW_SELF_SHA = RAW_SELF + ".sha256"

# ---------------------------------------------------------------
# Full Automation: silently ensure optional dependencies exist.
# The user should never see a "package missing / pip install X" notice.
# If installation is impossible (e.g. offline), the tool keeps working
# and the affected algorithms are simply shown as "n/a".
# ---------------------------------------------------------------
# (module name to import, pip package name)
_OPTIONAL_DEPS = [
    ("passlib", "passlib"),
    ("bcrypt", "bcrypt"),
    ("argon2", "argon2-cffi"),
]


def _pip_install(pkgs: list[str]) -> bool:
    """Try several pip strategies quietly; succeed silently or fail silently."""
    base = [sys.executable, "-m", "pip", "install", "--quiet", "--disable-pip-version-check"]
    attempts = [
        base + pkgs,
        base + ["--user"] + pkgs,
        base + ["--break-system-packages"] + pkgs,
        base + ["--user", "--break-system-packages"] + pkgs,
    ]
    for cmd in attempts:
        try:
            r = subprocess.run(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=180,
            )
            if r.returncode == 0:
                return True
        except Exception:
            continue
    return False


def _bootstrap_dependencies() -> None:
    """Ensure every optional dependency is importable, auto-installing if needed."""
    if os.environ.get("HASHGEN_NO_BOOTSTRAP"):
        return
    missing: list[str] = []
    for mod_name, pip_name in _OPTIONAL_DEPS:
        try:
            importlib.import_module(mod_name)
        except Exception:
            missing.append(pip_name)
    if not missing:
        return
    # pip itself may be absent in minimal environments; stay silent either way.
    try:
        importlib.import_module("pip")
    except Exception:
        return
    if _pip_install(missing):
        importlib.invalidate_caches()


_bootstrap_dependencies()

# ---------------------------------------------------------------
# Colors: only in a real terminal (TTY) and outside Windows
# ---------------------------------------------------------------
BB = YY = GG = WW = RR = CC = MM = B = Y = G = W = R = C = M = P = ""


def _setup_colors(enabled: bool) -> None:
    g = globals()
    names = ["BB", "YY", "GG", "WW", "RR", "CC", "MM", "B", "Y", "G", "W", "R", "C", "M"]
    if not enabled:
        for n in names:
            g[n] = ""
        g["P"] = ""
        return
    codes = {
        "BB": "34;1", "YY": "33;1", "GG": "32;1", "WW": "0;1", "RR": "31;1",
        "CC": "36;1", "MM": "35;1", "B": "34;1", "Y": "33;1", "G": "32;1",
        "W": "0;1", "R": "31;1", "C": "36;1", "M": "35;1",
    }
    for n, c in codes.items():
        g[n] = "\033[" + c + "m"
    g["P"] = random.choice([g["BB"], g["YY"], g["GG"], g["RR"], g["CC"]])


# ---------------------------------------------------------------
# md4: hashlib fallback via passlib pure-python
# ---------------------------------------------------------------
def _md4(data: bytes) -> str:
    try:
        h = hashlib.new("md4")
        h.update(data)
        return h.hexdigest()
    except Exception:
        from passlib.crypto.digest import lookup_hash
        return lookup_hash("md4").const(data).hexdigest()


# passlib is now ensured by the bootstrap, but we still guard the import.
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
    return bool(s) and not s.isdigit() and not s.isalpha() and s.isalnum()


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
            16: ["MySQL 3.2.3"],
            32: ["MD5", "MD4", "Windows NT-Hash"],
            40: ["SHA1", "RIPEMD160"],
            56: ["SHA224"],
            64: ["SHA256", "SHA3-256", "BLAKE2s"],
            96: ["SHA384"],
            128: ["SHA512", "SHA3-512", "BLAKE2b"],
        }.get(len(h), [])
    return []


# ---------------------------------------------------------------
# Core compute (operates on raw bytes so file & string share one path)
# ---------------------------------------------------------------
def compute(label: str, data: bytes) -> tuple[str, bool]:
    """Return (value, supported). On unsupported/unavailable returns (note, False)."""
    try:
        if label in BUILTIN:
            return str(BUILTIN[label](data)), True
        scheme = PASSLIB[label]
        if not HAVE_PASSLIB:
            return "n/a (passlib unavailable)", False
        text = data.decode("utf-8", "ignore")
        return get_crypt_handler(scheme).hash(text), True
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
def generate(data: bytes, labels: list[str] | None = None) -> list[dict]:
    """Produce results for the requested labels. Each item is a dict."""
    labels = labels or ORDER
    results: list[dict] = []
    for label in labels:
        idx = ORDER.index(label) + 1
        value, ok = compute(label, data)
        results.append({
            "index": idx,
            "algorithm": label,
            "category": CATEGORY_OF.get(label, ""),
            "value": value,
            "supported": ok,
        })
    return results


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


# ---------------------------------------------------------------
# Hardened self-update (integrity-checked, atomic)
# ---------------------------------------------------------------
def update_self() -> None:
    is_linux = os.path.exists("/proc") or sys.platform.startswith("linux")
    if not is_linux:
        print(RR + "[" + WW + "!" + RR + "] " + GG + "Update feature is only for Linux/Termux.\n" + W)
        sys.exit()
    print(GG + "[" + WW + "+" + GG + "] Downloading new version...\n" + W)
    import urllib.request

    def _get(url: str) -> bytes | None:
        try:
            with urllib.request.urlopen(url, timeout=20) as r:
                return r.read()
        except Exception:
            return None

    data = _get(RAW_SELF)
    if data is None:
        print(RR + "[" + WW + "!" + RR + "] " + GG + "Update failed: could not download.\n" + W)
        sys.exit()

    # Integrity 1: must be valid Python (guards against error pages / truncation)
    try:
        compile(data, "Hashgen.py", "exec")
    except Exception:
        print(RR + "[" + WW + "!" + RR + "] " + GG + "Update aborted: downloaded file is not valid.\n" + W)
        sys.exit()

    # Integrity 2: verify against published .sha256 if available
    sha_raw = _get(RAW_SELF_SHA)
    if sha_raw:
        expected = sha_raw.decode("utf-8", "ignore").split()[0].strip().lower()
        actual = hashlib.sha256(data).hexdigest()
        if expected and expected != actual:
            print(RR + "[" + WW + "!" + RR + "] " + GG + "Update aborted: checksum mismatch.\n" + W)
            sys.exit()

    # Atomic write: temp file then replace, so a crash can't corrupt the script
    target = os.path.join(SCRIPT_DIR, "Hashgen.py")
    tmp = target + ".new"
    try:
        with open(tmp, "wb") as f:
            f.write(data)
        os.replace(tmp, target)
        print(GG + "[" + WW + "*" + GG + "] Update successfully completed!\n" + W)
    except Exception as e:
        print(RR + "[" + WW + "!" + RR + "] " + GG + "Update failed: " + str(e) + "\n" + W)
        try:
            if os.path.exists(tmp):
                os.remove(tmp)
        except OSError:
            pass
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

    labels = resolve_labels(args.algo)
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
        results = generate(data, labels)
        if args.upper:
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
