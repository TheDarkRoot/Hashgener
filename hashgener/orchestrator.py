#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Hashgener v4.3.0 - Unified Orchestrator for Hashgen & Hasher (bridge-free)
# Author: TheDarkRoot - https://github.com/TheDarkRoot

from __future__ import annotations

import os
import sys
import time
from types import ModuleType

from . import cracker as _cracker
from . import generator as _generator
from .core import bootstrap as _bootstrap
from .core import colors as _colors
from .core import ui as _ui

__version__ = "4.3.0"
VERSION = "v" + __version__
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))

# Full automation (idempotent; the sub-modules also bootstrap on import).
_bootstrap.ensure(env_flag="HASHGENER_NO_BOOTSTRAP")

# Colors for Hashgener's own banner/menu/tables.
BB = YY = GG = WW = RR = CC = MM = B = Y = G = W = R = C = M = P = ""


def _setup_colors(enabled: bool = True) -> None:
    active = enabled and _colors.should_color()
    _colors.apply(globals(), active)
    _ui.configure(active)


# No monkey-patching, no dynamic file loading: the two components are now
# ordinary package modules. Hasher cracks all 45 types natively, so no bridge.
def get_hashgen() -> ModuleType:
    return _generator


def get_hasher() -> ModuleType:
    return _cracker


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
        sys.argv = ["Hashgen"] + extra_args
        hg.main()
    finally:
        sys.argv = old_argv


def run_hasher(extra_args: list[str]) -> None:
    ha = get_hasher()
    old_argv = sys.argv[:]
    try:
        sys.argv = ["Hasher"] + expand_mode_args(extra_args)
        ha.main()
    finally:
        sys.argv = old_argv


# ---------------------------------------------------------------
# Combined workflow: Round-trip (generate -> pick one -> crack)
# ---------------------------------------------------------------
def cmd_round_trip(text: str, mode: str = "standard") -> None:
    hg, ha = get_hashgen(), get_hasher()
    hg._setup_colors(_colors.should_color())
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
_SCORE_LABELS = ["very weak", "weak", "fair", "strong", "very strong"]
_COMMON_PATTERNS = ("123", "abc", "qwerty", "password", "admin", "111", "000", "letmein")


def strength_score(pw: str, cracked: bool, source: str | None) -> tuple[int, str, float]:
    """zxcvbn-style heuristic: pool entropy + pattern penalty, capped low if cracked.
    Returns (score 0-4, label, estimated entropy bits)."""
    import math
    pools = 0
    if any(c.islower() for c in pw):
        pools += 26
    if any(c.isupper() for c in pw):
        pools += 26
    if any(c.isdigit() for c in pw):
        pools += 10
    if any(not c.isalnum() for c in pw):
        pools += 33
    entropy = len(pw) * math.log2(pools) if pools else 0.0
    low = pw.lower()
    if any(p in low for p in _COMMON_PATTERNS):
        entropy *= 0.5  # obvious pattern penalty
    if cracked:
        # Found by the cracker => practically weak regardless of theoretical entropy.
        src = source or ""
        score = 0 if any(k in src for k in ("online", "potfile", "shortlist", "default")) else 1
    elif entropy < 28:
        score = 1
    elif entropy < 40:
        score = 2
    elif entropy < 60:
        score = 3
    else:
        score = 4
    return score, _SCORE_LABELS[score], round(entropy, 1)


def _write_audit_report(path: str, ht: str, mode: str, rows: list[dict]) -> None:
    """Write a self-contained HTML strength report (no external dependencies)."""
    import datetime
    import html as _html
    total = len(rows)
    weak = sum(1 for r in rows if r["cracked"])
    dist = [0, 0, 0, 0, 0]
    for r in rows:
        dist[r["score"]] += 1
    colors = ["#e5484d", "#e5844d", "#e5c04d", "#46a758", "#2e7d46"]
    bars = ""
    for i, label in enumerate(_SCORE_LABELS):
        pct = (dist[i] / total * 100) if total else 0
        bars += (f'<div class="row"><span class="lbl">{label}</span>'
                 f'<div class="track"><div class="bar" style="width:{pct:.1f}%;background:{colors[i]}"></div></div>'
                 f'<span class="num">{dist[i]}</span></div>')
    trs = ""
    for r in rows:
        badge = colors[r["score"]]
        verdict = "CRACKED" if r["cracked"] else "resisted"
        trs += (f'<tr><td class="mono">{_html.escape(r["pw"])}</td>'
                f'<td><span class="pill" style="background:{badge}">{_html.escape(r["label"])}</span></td>'
                f'<td>{r["entropy"]:.1f} bit</td>'
                f'<td>{verdict}</td><td>{r["time"]:.2f}s</td>'
                f'<td class="mono">{_html.escape(r["source"] or "-")}</td></tr>')
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
    doc = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Hashgener Password Audit Report</title>
<style>
:root{{color-scheme:light dark}}
body{{font:15px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;max-width:860px;margin:2rem auto;padding:0 1rem;color:#1a1a1a;background:#fafafa}}
@media(prefers-color-scheme:dark){{body{{color:#e8e8e8;background:#141414}}.card{{background:#1e1e1e!important;border-color:#333!important}}th{{color:#aaa!important}}td{{border-color:#2a2a2a!important}}}}
h1{{font-size:1.5rem;margin:0 0 .25rem}}
.sub{{color:#888;margin:0 0 1.5rem;font-size:.9rem}}
.card{{background:#fff;border:1px solid #e5e5e5;border-radius:12px;padding:1.25rem 1.5rem;margin-bottom:1.5rem}}
.kpi{{display:flex;gap:2rem;flex-wrap:wrap}}
.kpi div b{{display:block;font-size:1.8rem;line-height:1}}
.kpi div span{{color:#888;font-size:.8rem}}
.row{{display:flex;align-items:center;gap:.75rem;margin:.4rem 0}}
.lbl{{width:90px;font-size:.85rem;color:#888}}
.track{{flex:1;background:#e9e9e9;border-radius:6px;height:14px;overflow:hidden}}
@media(prefers-color-scheme:dark){{.track{{background:#2a2a2a}}}}
.bar{{height:100%;border-radius:6px;min-width:2px}}
.num{{width:28px;text-align:right;font-variant-numeric:tabular-nums;font-size:.85rem}}
table{{width:100%;border-collapse:collapse;font-size:.9rem}}
th{{text-align:left;color:#888;font-weight:600;font-size:.78rem;text-transform:uppercase;letter-spacing:.03em;padding:.5rem .6rem;border-bottom:2px solid #e5e5e5}}
td{{padding:.5rem .6rem;border-bottom:1px solid #eee}}
.mono{{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.85rem}}
.pill{{color:#fff;padding:.1rem .5rem;border-radius:999px;font-size:.78rem;white-space:nowrap}}
.foot{{color:#999;font-size:.8rem;margin-top:1rem}}
.warn{{background:#fff4e5;border:1px solid #f0c98a;color:#7a4b00;border-radius:8px;padding:.6rem .9rem;font-size:.85rem;margin-bottom:1.5rem}}
@media(prefers-color-scheme:dark){{.warn{{background:#2a2112;border-color:#5a4a1a;color:#e5c07a}}}}
</style></head><body>
<h1>Password Audit Report</h1>
<p class="sub">Hashgener {VERSION} &middot; type <b>{_html.escape(ht)}</b> &middot; mode <b>{_html.escape(mode)}</b> &middot; {now}</p>
<div class="warn">For authorized auditing of passwords you own or are permitted to test only.</div>
<div class="card kpi">
  <div><b>{total}</b><span>passwords tested</span></div>
  <div><b style="color:#e5484d">{weak}</b><span>cracked (weak)</span></div>
  <div><b style="color:#46a758">{total - weak}</b><span>resisted profile</span></div>
</div>
<div class="card"><h3 style="margin-top:0">Strength distribution</h3>{bars}</div>
<div class="card"><table><thead><tr><th>Password</th><th>Score</th><th>Entropy</th><th>Result</th><th>Time</th><th>Found via</th></tr></thead>
<tbody>{trs}</tbody></table></div>
<p class="foot">Generated by Hashgener {VERSION} &mdash; https://github.com/TheDarkRoot</p>
</body></html>"""
    with open(path, "w", encoding="utf-8") as f:
        f.write(doc)


def cmd_audit(passwords: list[str], htype: str, mode: str, workers: int,
              online: bool, report: str | None = None) -> None:
    ha = get_hasher()
    params = MODE_PARAMS.get(mode, MODE_PARAMS["standard"])
    key = htype.strip().lower()
    if key not in ha.TYPE_ALIASES:
        print(RR + f"\n[!] Unknown type '{htype}'. See: python3 {os.path.basename(sys.argv[0])} crack --info\n" + W)
        sys.exit(1)
    ht = ha.TYPE_ALIASES[key]

    banner()
    print(_ui.step("Password audit ") + WW + f"(type={ht}, mode={mode}, {len(passwords)} password(s))" + W)
    print(_ui.rule(72))
    print("  " + _ui.pad(WW + "PASSWORD" + W, 20) + "  " + _ui.pad(WW + "RESULT" + W, 8)
          + "  " + _ui.pad(WW + "STRENGTH" + W, 13) + "  " + _ui.pad(WW + "TIME" + W, 9)
          + "  " + WW + "FOUND VIA" + W)
    print(_ui.rule(72))

    remote_targets = [] if not params["remote"] else ha.resolve_remote_targets(params["remote"])
    wl = [ha.DEFAULT_WORDLIST] if os.path.exists(ha.DEFAULT_WORDLIST) else None
    weak = 0
    rows: list[dict] = []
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
        source = res.get("source")
        score, label, entropy = strength_score(pw, cracked, source)
        if cracked:
            weak += 1
            verdict = RR + "WEAK" + W
            via = source or "-"
        else:
            verdict = GG + "strong" + W
            via = "-"
        sc_color = [RR, RR, YY, GG, GG][score]
        print("  " + _ui.pad(pw[:20], 20) + "  " + _ui.pad(verdict, 8) + "  "
              + _ui.pad(sc_color + label + W, 13) + "  " + _ui.pad(f"{dt:.2f}s", 9) + "  " + via)
        rows.append({"pw": pw, "cracked": cracked, "source": source,
                     "score": score, "label": label, "entropy": entropy, "time": dt})

    print(_ui.rule(72))
    print(GG + "[i] " + WW + str(weak) + GG + " / " + WW + str(len(passwords))
          + GG + " password(s) cracked (weak). " + WW + str(len(passwords) - weak)
          + GG + " resisted this profile." + W)
    if report:
        try:
            _write_audit_report(report, ht, mode, rows)
            print(GG + "[+] HTML report written to " + WW + report + W)
        except OSError as e:
            print(RR + "[!] Report error: " + str(e) + W)
    print()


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
    ha = get_hasher()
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
    print(_ui.step("Benchmark (candidates/sec per type)") + "\n")
    print("  " + _ui.pad(WW + "TYPE" + W, 16) + "  " + _ui.pad(WW + "SPEED" + W, 14)
          + "  " + WW + "SAMPLE" + W)
    print(_ui.rule(44))
    for raw in htypes:
        key = raw.strip().lower()
        ht = ha.TYPE_ALIASES.get(key)
        if not ht:
            print("  " + _ui.pad(raw, 16) + "  " + RR + "unknown type" + W)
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
            print("  " + _ui.pad(ht, 16) + "  " + RR + "error: " + str(e)[:24] + W)
            continue
        elapsed = max(1e-6, time.time() - start)
        rate = n / elapsed
        r = _ui.fmt_rate(rate)
        print("  " + _ui.pad(ht, 16) + "  " + _ui.pad(CC + r + W, 14) + "  "
              + GG + f"{n:,} in {elapsed:.2f}s" + W)
    print()


# ---------------------------------------------------------------
# Interactive menu
# ---------------------------------------------------------------
def interactive_menu() -> None:
    banner()
    dot = _ui.glyph("dot")
    items = [
        f"{YY}01{W}  {CC}Generate  {W} {P}{dot}{W} Hash generator (Hashgen)",
        f"{YY}02{W}  {CC}Crack     {W} {P}{dot}{W} Hash cracker, all 45 types (Hasher)",
        f"{YY}03{W}  {CC}Round-trip{W} {P}{dot}{W} Generate then crack one instantly",
        f"{YY}04{W}  {CC}Audit     {W} {P}{dot}{W} Password strength audit (generate + crack)",
        f"{YY}05{W}  {CC}Auto      {W} {P}{dot}{W} Smart: detect hash->crack / text->generate",
        f"{YY}06{W}  {CC}Benchmark {W} {P}{dot}{W} Attack speed per hash type",
        f"{YY}00{W}  {RR}Exit{W}",
    ]
    print(_ui.panel("Hashgener — choose an action", items))
    print()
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
    print("  python3 Hashgener.py audit [words] [--batch f] [--type md5] [--mode ...] [--online] [--report out.html]")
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
    is_tui = cmd in ("dashboard", "tui")
    is_help = raw in ("-h", "--help") or cmd == "help"
    is_version = raw == "--version"
    is_native = is_round or is_auto or is_audit or is_bench or is_tui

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
        report, rest = _get_opt(rest, "--report", "")
        online = "--online" in rest
        rest = [a for a in rest if a != "--online"]
        pws = _collect_passwords(rest, batch or None)
        if not pws:
            raw = input(CC + "[~] Passwords (comma-separated) or Enter to quit: " + W).strip()
            pws = [p.strip() for p in raw.split(",") if p.strip()]
        if not pws:
            print(RR + "[!] No passwords given.\n" + W)
            return
        cmd_audit(pws, htype, mode, max(1, os.cpu_count() or 1), online, report or None)
    elif is_bench:
        types = rest if rest else ["md5", "sha256", "sha512", "bcrypt", "argon2"]
        cmd_benchmark(types)
    elif is_tui:
        from . import tui
        tui.dashboard(once="--once" in rest)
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
