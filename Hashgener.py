#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Hashgener v3.0.0 - Unified Orchestrator for Hashgen & Hasher (bridge-free)
# Author: TheDarkRoot - https://github.com/TheDarkRoot

from __future__ import annotations

import importlib
import importlib.util
import os
import random
import subprocess
import sys
import time
from types import ModuleType

__version__ = "3.0.0"
VERSION = "v" + __version__
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))

HASHGEN_DIR = os.path.join(SCRIPT_DIR, "Hashgen")
HASHER_DIR = os.path.join(SCRIPT_DIR, "Hasher")
HASHGEN_PATH = os.path.join(HASHGEN_DIR, "Hashgen.py")
HASHER_PATH = os.path.join(HASHER_DIR, "Hasher.py")


# ---------------------------------------------------------------
# Full Automation: ensure deps once at the umbrella level too.
# (Importing the sub-modules also bootstraps; this is idempotent.)
# ---------------------------------------------------------------
_OPTIONAL_DEPS = [("passlib", "passlib"), ("bcrypt", "bcrypt"), ("argon2", "argon2-cffi")]


def _pip_install(pkgs: list[str]) -> bool:
    base = [sys.executable, "-m", "pip", "install", "--quiet", "--disable-pip-version-check"]
    for cmd in (base + pkgs, base + ["--user"] + pkgs,
                base + ["--break-system-packages"] + pkgs,
                base + ["--user", "--break-system-packages"] + pkgs):
        try:
            if subprocess.run(cmd, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, timeout=180).returncode == 0:
                return True
        except Exception:
            continue
    return False


def _bootstrap_dependencies() -> None:
    if os.environ.get("HASHGENER_NO_BOOTSTRAP"):
        return
    missing = []
    for mod_name, pip_name in _OPTIONAL_DEPS:
        try:
            importlib.import_module(mod_name)
        except Exception:
            missing.append(pip_name)
    if not missing:
        return
    try:
        importlib.import_module("pip")
    except Exception:
        return
    if _pip_install(missing):
        importlib.invalidate_caches()


_bootstrap_dependencies()


# ---------------------------------------------------------------
# Colors (for Hashgener's own banner/menu/tables)
# ---------------------------------------------------------------
BB = YY = GG = WW = RR = CC = MM = B = Y = G = W = R = C = M = P = ""


def _setup_colors(enabled: bool = True) -> None:
    g = globals()
    active = enabled and sys.stdout.isatty() and sys.platform != "win32"
    codes = {
        "BB": "34;1", "YY": "33;1", "GG": "32;1", "WW": "0;1", "RR": "31;1",
        "CC": "36;1", "MM": "35;1", "B": "34;1", "Y": "33;1", "G": "32;1",
        "W": "0;1", "R": "31;1", "C": "36;1", "M": "35;1",
    }
    for n, c in codes.items():
        g[n] = ("\033[" + c + "m") if active else ""
    g["P"] = random.choice([g["BB"], g["YY"], g["GG"], g["RR"], g["CC"]]) if active else ""


# ---------------------------------------------------------------
# Dynamic module loading (cached). No monkey-patching: Hasher now
# cracks all 45 types natively, so no bridge is needed.
# ---------------------------------------------------------------
_MODS: dict[str, ModuleType] = {}


def _load_module(name: str, path: str) -> ModuleType:
    if name in _MODS:
        return _MODS[name]
    if not os.path.exists(path):
        print(RR + f"\n[!] File not found: {path}" + W)
        print(YY + "[i] Expected layout: Hashgener/Hashgen/Hashgen.py and Hashgener/Hasher/Hasher.py\n" + W)
        sys.exit(1)
    mod_dir = os.path.dirname(path)
    if mod_dir not in sys.path:
        sys.path.insert(0, mod_dir)
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        print(RR + f"\n[!] Could not load module: {path}\n" + W)
        sys.exit(1)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    _MODS[name] = mod
    return mod


def get_hashgen() -> ModuleType:
    return _load_module("Hashgen", HASHGEN_PATH)


def get_hasher() -> ModuleType:
    return _load_module("Hasher", HASHER_PATH)


def label_to_htype(hg: ModuleType, ha: ModuleType, label: str) -> str | None:
    """Map a Hashgen display label (e.g. 'MD5', 'bcrypt') to a Hasher htype."""
    if label in hg.BUILTIN:
        key = label.lower()
        return ha.TYPE_ALIASES.get(key, key)
    if label in hg.PASSLIB:
        scheme = hg.PASSLIB[label]
        return ha.TYPE_ALIASES.get(scheme.lower(), scheme)
    return None


def make_hash(ha: ModuleType, htype: str, text: str) -> str:
    """Produce a hash of the given htype using Hasher's own primitives."""
    if htype in ha.VERIFY_SCHEMES:
        return ha.get_crypt_handler(ha.VERIFY_SCHEMES[htype]).hash(text)
    return ha.digest_line(htype, text)


# ---------------------------------------------------------------
# Smart modes: --mode fast|standard|deep -> Hasher flags/params
# ---------------------------------------------------------------
MODE_PRESETS: dict[str, list[str]] = {
    "fast": ["--remote-wl", "seclists-shortlist"],
    "standard": ["--remote-wl", "all", "--rules", "light"],
    "deep": ["--remote-wl", "all", "--rules", "full", "--hybrid", "?d?d"],
}

MODE_PARAMS: dict[str, dict] = {
    "fast": {"remote": "seclists-shortlist", "rule_level": None, "hybrid": None},
    "standard": {"remote": "all", "rule_level": "light", "hybrid": None},
    "deep": {"remote": "all", "rule_level": "full", "hybrid": "?d?d"},
}


def expand_mode_args(args: list[str]) -> list[str]:
    """Turn '--mode fast|standard|deep' inside args into Hasher parameters."""
    out: list[str] = []
    mode_val: str | None = None
    i = 0
    while i < len(args):
        if args[i] == "--mode" and i + 1 < len(args):
            mode_val = args[i + 1].strip().lower()
            i += 2
            continue
        if args[i].startswith("--mode="):
            mode_val = args[i].split("=", 1)[1].strip().lower()
            i += 1
            continue
        out.append(args[i])
        i += 1
    if mode_val:
        preset = MODE_PRESETS.get(mode_val)
        if not preset:
            print(RR + f"\n[!] Invalid mode '{mode_val}'. Options: fast, standard, deep\n" + W)
            sys.exit(1)
        for idx in range(0, len(preset), 2):
            flag, val = preset[idx], preset[idx + 1]
            if flag not in out:
                out.extend([flag, val])
    return out


# ---------------------------------------------------------------
# Banner
# ---------------------------------------------------------------
def banner() -> None:
    print(CC + "\n                    Hashgener" + GG + " " + VERSION)
    print(P + "  #      #" + WW + " #######################################################")
    print(P + "  #      #   ##    ####  #    #  ####  ###### #    # ###### #####  ")
    print(P + "  #      #  #  #  #      #    # #    # #      ##   # #      #    # ")
    print(P + "  ######## #    #  ####  ###### #      #####  # #  # #####  #    # ")
    print(P + "  #      # ######      # #    # #  ### #      #  # # #      #####  ")
    print(P + "  #      # #    # #    # #    # #    # #      #   ## #      #   #  ")
    print(P + "  #      # #    #  ####  #    #  ####  ###### #    # ###### #    # ")
    print(WW + "  ########################[" + CC + " TheDarkRoot" + WW + " ]######################### ")
    print(P + "                    python3 " + os.path.basename(sys.argv[0]) + " --help\n" + W)


# ---------------------------------------------------------------
# Pass-through runners
# ---------------------------------------------------------------
def run_hashgen(extra_args: list[str]) -> None:
    hg = get_hashgen()
    old_argv = sys.argv[:]
    try:
        sys.argv = [HASHGEN_PATH] + extra_args
        hg.main()
    finally:
        sys.argv = old_argv


def run_hasher(extra_args: list[str]) -> None:
    ha = get_hasher()
    old_argv = sys.argv[:]
    try:
        sys.argv = [HASHER_PATH] + expand_mode_args(extra_args)
        ha.main()
    finally:
        sys.argv = old_argv


# ---------------------------------------------------------------
# Combined workflow: Round-trip (generate -> pick one -> crack)
# ---------------------------------------------------------------
def cmd_round_trip(text: str, mode: str = "standard") -> None:
    hg, ha = get_hashgen(), get_hasher()
    hg._setup_colors(sys.stdout.isatty() and sys.platform != "win32")
    hg.banner()
    print(YY + "[!] Generating " + WW + str(len(hg.ORDER)) + YY + " hashes for: " + WW + text + W)
    results = hg.generate(text.encode("utf-8"))
    print()
    print(hg.render_text(results, grouped=True))

    supported = [r for r in results if r["supported"]]
    if not supported:
        return
    print(CC + "[~] Pick one of the generated hashes to crack instantly with Hasher." + W)
    sel = input(YY + "[?] Enter number (01-%02d) or Enter to quit: " % len(hg.ORDER) + W).strip()
    if not sel.isdigit():
        return
    idx = int(sel)
    chosen = next((r for r in results if r["index"] == idx and r["supported"]), None)
    if not chosen:
        print(RR + "[!] Invalid or unsupported line selected.\n" + W)
        return
    htype = label_to_htype(hg, ha, chosen["algorithm"])
    if not htype:
        print(RR + "[!] No matching cracker type for: " + chosen["algorithm"] + "\n" + W)
        return
    print(GG + f"\n[+] Selected ({chosen['algorithm']} -> {htype}): {chosen['value']}\n" + W)
    run_hasher(["-H", chosen["value"], "-t", htype, "--mode", mode])


# ---------------------------------------------------------------
# Combined workflow: Password audit (generate + crack = strength)
# ---------------------------------------------------------------
def cmd_audit(passwords: list[str], htype: str, mode: str, workers: int, online: bool) -> None:
    hg, ha = get_hashgen(), get_hasher()
    params = MODE_PARAMS.get(mode, MODE_PARAMS["standard"])
    key = htype.strip().lower()
    if key not in ha.TYPE_ALIASES:
        print(RR + f"\n[!] Unknown type '{htype}'. See: python3 {os.path.basename(sys.argv[0])} crack --info\n" + W)
        sys.exit(1)
    ht = ha.TYPE_ALIASES[key]

    banner()
    print(YY + "[!] Password audit " + WW + f"(type={ht}, mode={mode}, {len(passwords)} password(s))" + W)
    print(P + "  " + "-" * 60 + W)
    print(WW + "  %-20s %-10s %-9s %s" % ("PASSWORD", "RESULT", "TIME", "FOUND VIA") + W)
    print(P + "  " + "-" * 60 + W)

    remote_targets = [] if not params["remote"] else ha.resolve_remote_targets(params["remote"])
    wl = [ha.DEFAULT_WORDLIST] if os.path.exists(ha.DEFAULT_WORDLIST) else None
    weak = 0
    for pw in passwords:
        h = make_hash(ha, ht, pw)
        sink: list = []
        t0 = time.time()
        try:
            ha.crack(h, ht, words=None, workers=workers, quiet=True, interactive=False,
                     use_online=online, remote_targets=remote_targets,
                     rule_level=params["rule_level"], hybrid_mask=params["hybrid"],
                     wordlist_paths=wl, use_pot=False, sink=sink, emit=False)
        except SystemExit:
            pass
        dt = time.time() - t0
        res = sink[0] if sink else {"password": None, "source": None}
        cracked = res.get("password") is not None
        if cracked:
            weak += 1
            verdict = RR + "WEAK" + W
            via = res.get("source") or "-"
        else:
            verdict = GG + "strong" + W
            via = "-"
        print("  %-20s %-19s %-9s %s" % (pw[:20], verdict, f"{dt:.2f}s", via))

    print(P + "  " + "-" * 60 + W)
    print(GG + "[i] " + WW + str(weak) + GG + " / " + WW + str(len(passwords))
          + GG + " password(s) cracked (weak). " + WW + str(len(passwords) - weak)
          + GG + " resisted this profile.\n" + W)


# ---------------------------------------------------------------
# Combined workflow: Smart auto (hash -> crack, else -> generate)
# ---------------------------------------------------------------
def _auto_type(ha: ModuleType, token: str) -> str | None:
    """Resolve the hash type for auto-mode: single match wins; ambiguous ones
    are chosen interactively on a TTY, otherwise by a common-type preference."""
    cands = ha.identify(token)
    if not cands:
        return None
    if len(cands) == 1:
        return cands[0]
    if sys.stdin.isatty() and sys.stdout.isatty():
        chosen = ha.detect_type(token, interactive=True)
        if chosen:
            return chosen
    for pref in ("md5", "sha1", "sha256", "sha512", "ntlm"):
        if pref in cands:
            return pref
    return cands[0]


def cmd_auto(token: str, mode: str = "standard") -> None:
    hg, ha = get_hashgen(), get_hasher()
    token = token.strip()
    looks_like_hash = bool(ha._detect_prefix(token)) or bool(ha.identify(token))
    if looks_like_hash:
        print(CC + "[~] Detected a hash -> cracking.\n" + W)
        ht = _auto_type(ha, token)
        args = ["-H", token, "--mode", mode]
        if ht:
            args += ["-t", ht]
        run_hasher(args)
    else:
        print(CC + "[~] Detected plain text -> generating hashes.\n" + W)
        run_hashgen(["-s", token])


# ---------------------------------------------------------------
# Combined workflow: Benchmark (hash/verify throughput)
# ---------------------------------------------------------------
def cmd_benchmark(htypes: list[str]) -> None:
    ha = get_hasher()
    banner()
    print(YY + "[!] Benchmark (candidates/sec per type)\n" + W)
    print(WW + "  %-16s %-14s %s" % ("TYPE", "SPEED", "SAMPLE"), W)
    print(P + "  " + "-" * 44 + W)
    for raw in htypes:
        key = raw.strip().lower()
        ht = ha.TYPE_ALIASES.get(key)
        if not ht:
            print("  %-16s %s" % (raw, RR + "unknown type" + W))
            continue
        is_verify = ht in ha.VERIFY_SCHEMES
        # Salted KDFs (bcrypt/argon2/...) are deliberately slow: a tiny sample
        # keeps the benchmark quick while still showing the speed gap.
        n = 40 if is_verify else 150000
        ref = make_hash(ha, ht, "benchmark-x") if is_verify else None
        handler = ha.get_crypt_handler(ha.VERIFY_SCHEMES[ht]) if is_verify else None
        start = time.time()
        try:
            for i in range(n):
                cand = "cand%d" % i
                if is_verify:
                    handler.verify(cand, ref)
                else:
                    ha.digest_line(ht, cand)
        except Exception as e:
            print("  %-16s %s" % (ht, RR + "error: " + str(e)[:24] + W))
            continue
        elapsed = max(1e-6, time.time() - start)
        rate = n / elapsed
        if rate >= 1_000_000:
            r = f"{rate/1_000_000:.2f} MH/s"
        elif rate >= 1_000:
            r = f"{rate/1_000:.1f} kH/s"
        else:
            r = f"{rate:.0f} H/s"
        print("  %-16s %-14s %s" % (ht, CC + r + W, GG + f"{n:,} in {elapsed:.2f}s" + W))
    print()


# ---------------------------------------------------------------
# Interactive menu
# ---------------------------------------------------------------
def interactive_menu() -> None:
    banner()
    print(YY + "  [01] " + CC + "Generate   " + WW + "- Hash generator (Hashgen)")
    print(YY + "  [02] " + CC + "Crack      " + WW + "- Hash cracker, all 45 types (Hasher)")
    print(YY + "  [03] " + CC + "Round-trip " + WW + "- Generate then crack one instantly")
    print(YY + "  [04] " + CC + "Audit      " + WW + "- Password strength audit (generate + crack)")
    print(YY + "  [05] " + CC + "Auto       " + WW + "- Smart: detect hash->crack / text->generate")
    print(YY + "  [06] " + CC + "Benchmark  " + WW + "- Attack speed per hash type")
    print(YY + "  [00] " + RR + "Exit\n" + W)
    choice = input(BB + "[" + WW + "?" + BB + "] " + GG + "Choice " + YY + ">>> " + W).strip()
    if choice in ("1", "01"):
        run_hashgen([])
    elif choice in ("2", "02"):
        run_hasher([])
    elif choice in ("3", "03"):
        text = input(CC + "\n[~] Text to hash & crack: " + W)
        cmd_round_trip(text, mode="standard")
    elif choice in ("4", "04"):
        raw = input(CC + "\n[~] Passwords (comma-separated) or a file path: " + W).strip()
        pws = _collect_passwords([raw], None) if os.path.exists(raw) else [p.strip() for p in raw.split(",") if p.strip()]
        if os.path.exists(raw):
            pws = _collect_passwords([], raw)
        ht = input(CC + "[~] Hash type to simulate [md5]: " + W).strip() or "md5"
        cmd_audit(pws, ht, "fast", max(1, os.cpu_count() or 1), online=False)
    elif choice in ("5", "05"):
        token = input(CC + "\n[~] Hash or text: " + W)
        cmd_auto(token, mode="standard")
    elif choice in ("6", "06"):
        cmd_benchmark(["md5", "sha256", "sha512", "bcrypt", "argon2"])
    elif choice in ("0", "00"):
        print(RR + "\n[!] Exiting...\n" + W)
    else:
        print(RR + "\n[!] Invalid choice.\n" + W)


def _collect_passwords(inline: list[str], batch: str | None) -> list[str]:
    pws: list[str] = []
    if batch:
        try:
            with open(batch, encoding="utf-8", errors="ignore") as f:
                pws.extend(ln.rstrip("\r\n") for ln in f if ln.strip())
        except OSError:
            print(RR + f"\n[!] Can't read file: {batch}\n" + W)
            sys.exit(1)
    for item in inline:
        pws.extend(p.strip() for p in item.split(",") if p.strip())
    return pws


# ---------------------------------------------------------------
# Main
# ---------------------------------------------------------------
def _get_opt(args: list[str], name: str, default: str) -> tuple[str, list[str]]:
    """Pull '--name value' out of args; return (value, remaining_args)."""
    out, val, i = [], default, 0
    while i < len(args):
        if args[i] == name and i + 1 < len(args):
            val = args[i + 1]
            i += 2
            continue
        if args[i].startswith(name + "="):
            val = args[i].split("=", 1)[1]
            i += 1
            continue
        out.append(args[i])
        i += 1
    return val, out


def _help() -> None:
    banner()
    print(YY + "Usage:" + W)
    print("  python3 Hashgener.py                         -> Interactive menu")
    print("  python3 Hashgener.py gen [args]              -> Run Hashgen (generator)")
    print("  python3 Hashgener.py crack [args]            -> Run Hasher (cracker, 45 types)")
    print("  python3 Hashgener.py crack -H <HASH> --mode fast|standard|deep")
    print("  python3 Hashgener.py round-trip <text> [--mode ...]   -> Generate then crack one")
    print("  python3 Hashgener.py auto <hash|text> [--mode ...]    -> Smart dispatch")
    print("  python3 Hashgener.py audit [words] [--batch f] [--type md5] [--mode ...] [--online]")
    print("  python3 Hashgener.py benchmark [types...]             -> Attack speed per type\n")
    print(YY + "Smart modes (crack/round-trip/auto/audit):" + W)
    print("  --mode fast      : shortlist repo (quick)")
    print("  --mode standard  : all repos + light rules")
    print("  --mode deep      : all repos + full leetspeak rules + hybrid mask (?d?d)\n")
    print(YY + "Note:" + WW + " Hasher now cracks all 45 types natively, so no runtime bridge is used.\n" + W)


def main() -> None:
    _setup_colors(True)
    if len(sys.argv) == 1:
        interactive_menu()
        return

    raw = sys.argv[1]
    cmd = raw.lower()
    rest = sys.argv[2:]

    # Classify the command. Flags are matched case-sensitively so that Hasher's
    # -H (hash) is never confused with -h (help); word commands are case-folded.
    is_gen = cmd in ("gen", "hashgen") or raw == "-g"
    is_crack = cmd in ("crack", "hasher") or raw == "-c"
    is_round = cmd in ("round-trip", "roundtrip", "sync") or raw == "-r"
    is_auto = cmd == "auto"
    is_audit = cmd == "audit"
    is_bench = cmd in ("benchmark", "bench")
    is_help = raw in ("-h", "--help") or cmd == "help"
    is_version = raw == "--version"
    is_native = is_round or is_auto or is_audit or is_bench

    # --no-color controls Hashgener's own output for native commands and must not
    # be mistaken for a password/text. Pass-through (gen/crack) forwards it untouched.
    if is_native and "--no-color" in rest:
        rest = [a for a in rest if a != "--no-color"]
        _setup_colors(False)

    if is_gen:
        run_hashgen(rest)
    elif is_crack:
        run_hasher(rest)
    elif is_round:
        mode, rest = _get_opt(rest, "--mode", "standard")
        text = rest[0] if rest else input(CC + "[~] Text: " + W)
        cmd_round_trip(text, mode)
    elif is_auto:
        mode, rest = _get_opt(rest, "--mode", "standard")
        token = rest[0] if rest else input(CC + "[~] Hash or text: " + W)
        cmd_auto(token, mode)
    elif is_audit:
        mode, rest = _get_opt(rest, "--mode", "fast")
        htype, rest = _get_opt(rest, "--type", "md5")
        batch, rest = _get_opt(rest, "--batch", "")
        online = "--online" in rest
        rest = [a for a in rest if a != "--online"]
        pws = _collect_passwords(rest, batch or None)
        if not pws:
            raw = input(CC + "[~] Passwords (comma-separated) or Enter to quit: " + W).strip()
            pws = [p.strip() for p in raw.split(",") if p.strip()]
        if not pws:
            print(RR + "[!] No passwords given.\n" + W)
            return
        cmd_audit(pws, htype, mode, max(1, os.cpu_count() or 1), online)
    elif is_bench:
        types = rest if rest else ["md5", "sha256", "sha512", "bcrypt", "argon2"]
        cmd_benchmark(types)
    elif is_help:
        _help()
    elif is_version:
        print("Hashgener " + VERSION)
    else:
        # Unknown first token (e.g. a bare -H ...): treat it all as cracker args.
        run_hasher(sys.argv[1:])


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(RR + "\n[!] Stopped.\n" + W)
        sys.exit(1)
