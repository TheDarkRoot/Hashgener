"""Lightweight, dependency-free terminal dashboard.

Shows a live-refreshing status board: potfile stats, supported type counts, and a
one-off single-thread speed sample. No external libraries (portable), with an
ASCII fallback on terminals that can't render box-drawing characters.
"""
from __future__ import annotations

import importlib
import sys
import time

from . import cracker as ha
from .core import colors as _colors
from .core import ui as _ui

BB = YY = GG = WW = RR = CC = MM = B = Y = G = W = R = C = M = P = ""

_speed_cache: str | None = None


def _setup_colors(enabled: bool = True) -> None:
    active = enabled and _colors.should_color()
    _colors.apply(globals(), active)
    _ui.configure(active)


def _potfile_stats(pot_path: str) -> tuple[int, str]:
    rows = list(ha._iter_pot_entries(pot_path))
    last = rows[-1][2] if rows else "-"
    return len(rows), last


def _quick_speed(htype: str = "md5", n: int = 60000) -> str:
    """Single-thread MD5 sample. Computed once and cached (refreshing it every
    frame would just burn CPU)."""
    global _speed_cache
    if _speed_cache is not None:
        return _speed_cache
    t0 = time.time()
    for i in range(n):
        ha.digest_line(htype, "cand%d" % i)
    rate = n / max(1e-6, time.time() - t0)
    _speed_cache = _ui.fmt_rate(rate)
    return _speed_cache


def _frame(pot_path: str) -> str:
    count, last = _potfile_stats(pot_path)
    n_raw = len(ha.RAW_TYPES)
    n_salt = len(ha.VERIFY_SCHEMES)
    try:
        n_modern = len(importlib.import_module("hashgener.modern").MODERN_TYPES)
    except Exception:
        n_modern = 0
    speed = _quick_speed()

    def row(k: str, v: str, color: str) -> str:
        return f"{GG}{k:<20}{W}: {color}{v}{W}"

    lines = [
        row("Cracked (potfile)", str(count), YY),
        row("Last password", last[:30], YY),
        row("Hash types", f"{n_raw} raw / {n_salt} salted / {n_modern} modern", WW),
        row("MD5 speed (1 core)", speed, CC),
        row("Time", time.strftime("%H:%M:%S"), WW),
    ]
    return _ui.panel("Hashgener Dashboard", lines)


def dashboard(pot_path: str | None = None, once: bool = False, interval: float = 2.0) -> None:
    _setup_colors(True)
    pot_path = pot_path or ha.DEFAULT_POTFILE
    if once or not sys.stdout.isatty():
        print(_frame(pot_path))
        return
    try:
        while True:
            sys.stdout.write("\033[2J\033[H")  # clear + home
            print(GG + "  Hashgener live dashboard " + P + _ui.glyph("dot")
                  + GG + " Ctrl+C to exit\n" + W)
            print(_frame(pot_path))
            time.sleep(interval)
    except KeyboardInterrupt:
        print(RR + "\n[!] Exiting dashboard.\n" + W)
