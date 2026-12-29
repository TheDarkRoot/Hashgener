"""Shared terminal-UI widgets: ANSI-aware tables, progress bars, panels, glyphs.

Everything here degrades cleanly: with color off it emits plain text, and with a
non-UTF-8 terminal it falls back from box-drawing/block characters to ASCII.
Call :func:`configure` once (the CLIs do) to pick up the active colour decision.
"""
from __future__ import annotations

import re
import shutil
import sys

from . import colors as _colors

# Colour globals, populated by configure().
BB = YY = GG = WW = RR = CC = MM = B = Y = G = W = R = C = M = P = ""
_UNICODE = True

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")

# Box-drawing + block glyphs with ASCII fallbacks.
_GLYPHS_UNICODE = {
    "tl": "┌", "tr": "┐", "bl": "└", "br": "┘", "h": "─", "v": "│",
    "ml": "├", "mr": "┤", "full": "█", "empty": "░", "dot": "•", "arrow": "➜",
}
_GLYPHS_ASCII = {
    "tl": "+", "tr": "+", "bl": "+", "br": "+", "h": "-", "v": "|",
    "ml": "+", "mr": "+", "full": "#", "empty": "-", "dot": "*", "arrow": "->",
}


def supports_unicode(stream=None) -> bool:
    stream = stream or sys.stdout
    enc = (getattr(stream, "encoding", "") or "").lower()
    return "utf" in enc


def configure(active: bool | None = None) -> None:
    """Apply the active colour decision and detect Unicode support."""
    global _UNICODE
    if active is None:
        active = _colors.should_color()
    _colors.apply(globals(), active)
    _UNICODE = supports_unicode()


def _g(name: str) -> str:
    return (_GLYPHS_UNICODE if _UNICODE else _GLYPHS_ASCII)[name]


# ---------------------------------------------------------------
# Width helpers (ANSI-aware so coloured cells still align)
# ---------------------------------------------------------------
def strip_ansi(s: str) -> str:
    return _ANSI_RE.sub("", s)


def vlen(s: str) -> int:
    """Visible length, ignoring ANSI escape sequences."""
    return len(strip_ansi(s))


def pad(s: str, width: int, align: str = "left") -> str:
    gap = max(0, width - vlen(s))
    if align == "right":
        return " " * gap + s
    if align == "center":
        left = gap // 2
        return " " * left + s + " " * (gap - left)
    return s + " " * gap


def term_width(default: int = 80) -> int:
    try:
        return shutil.get_terminal_size((default, 24)).columns
    except Exception:
        return default


# ---------------------------------------------------------------
# Rules, glyphs, status prefixes
# ---------------------------------------------------------------
def rule(width: int | None = None, color: str = "") -> str:
    width = width or min(72, term_width())
    return (color or P) + _g("h") * width + W


def glyph(name: str) -> str:
    return _g(name)


def ok(msg: str) -> str:
    return f"{GG}[{WW}+{GG}] {W}{msg}"


def info(msg: str) -> str:
    return f"{BB}[{WW}i{BB}] {W}{msg}"


def warn(msg: str) -> str:
    return f"{YY}[{WW}!{YY}] {W}{msg}"


def err(msg: str) -> str:
    return f"{RR}[{WW}!{RR}] {W}{msg}"


def step(msg: str) -> str:
    return f"{BB}[{WW}*{BB}] {W}{msg}"


# ---------------------------------------------------------------
# Progress bar
# ---------------------------------------------------------------
def bar(fraction: float, width: int = 22) -> str:
    fraction = 0.0 if fraction < 0 else 1.0 if fraction > 1 else fraction
    filled = int(round(fraction * width))
    full, empty = _g("full"), _g("empty")
    return GG + full * filled + W + P + empty * (width - filled) + W


def fmt_count(n: int) -> str:
    return f"{n:,}"


def fmt_rate(rate: float) -> str:
    if rate >= 1_000_000:
        return f"{rate / 1_000_000:.2f} MH/s"
    if rate >= 1_000:
        return f"{rate / 1_000:.1f} kH/s"
    return f"{rate:.0f} H/s"


def fmt_eta(seconds: float) -> str:
    seconds = int(max(0, seconds))
    if seconds >= 3600:
        return f"{seconds // 3600:d}:{(seconds % 3600) // 60:02d}:{seconds % 60:02d}"
    return f"{seconds // 60:02d}:{seconds % 60:02d}"


def progress_line(tested: int, elapsed: float, total: int | None = None) -> str:
    """One carriage-return status line with a real bar, speed, %, ETA."""
    elapsed = max(1e-3, elapsed)
    rate = tested / elapsed
    parts = [f"{BB}[{WW}~{BB}]{W}"]
    if total and total > 0:
        frac = min(1.0, tested / total)
        eta = (total - tested) / rate if rate > 0 else 0
        parts.append(bar(frac))
        parts.append(f"{WW}{frac * 100:5.1f}%{W}")
        parts.append(f"{GG}{fmt_count(tested)}{W}")
        parts.append(f"{CC}{fmt_rate(rate)}{W}")
        parts.append(f"{GG}ETA {CC}{fmt_eta(eta)}{W}")
    else:
        parts.append(f"{GG}Tested {WW}{fmt_count(tested)}{W}")
        parts.append(f"{CC}{fmt_rate(rate)}{W}")
    parts.append(f"{GG}{elapsed:.1f}s{W}")
    return " ".join(parts)


# ---------------------------------------------------------------
# Tables & panels (ANSI-aware alignment)
# ---------------------------------------------------------------
def table(headers: list[str], rows: list[list[str]], aligns: list[str] | None = None,
          indent: str = "  ") -> str:
    """Render an aligned table. Cells may contain ANSI colour codes."""
    cols = len(headers)
    aligns = aligns or ["left"] * cols
    widths = [vlen(h) for h in headers]
    for row in rows:
        for i in range(cols):
            widths[i] = max(widths[i], vlen(row[i]) if i < len(row) else 0)
    out = []
    head = indent + "  ".join(pad(f"{WW}{h}{W}", widths[i]) for i, h in enumerate(headers))
    out.append(head)
    out.append(indent + rule(sum(widths) + 2 * (cols - 1)))
    for row in rows:
        cells = [pad(row[i] if i < len(row) else "", widths[i], aligns[i]) for i in range(cols)]
        out.append(indent + "  ".join(cells))
    return "\n".join(out)


def panel(title: str, lines: list[str], width: int | None = None) -> str:
    """A bordered panel with a title; Unicode box or ASCII fallback."""
    inner = width or max([vlen(title) + 4] + [vlen(ln) for ln in lines]) + 2
    tl, tr, bl, br, h, v = (_g(k) for k in ("tl", "tr", "bl", "br", "h", "v"))
    top = f"{CC}{tl}{h} {WW}{title} {CC}{h * max(0, inner - vlen(title) - 3)}{tr}{W}"
    body = [f"{CC}{v}{W} {pad(ln, inner - 2)} {CC}{v}{W}" for ln in lines]
    bot = f"{CC}{bl}{h * inner}{br}{W}"
    return "\n".join([top, *body, bot])
