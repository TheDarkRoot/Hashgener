"""Shared color / theme system for every Hashgener component.

Goals:
  * Clean, consistent palette with a *real* reset (the old code used ``0;1`` as a
    terminator, which left bold enabled).
  * Works on modern Windows terminals (PowerShell, Windows Terminal, VS Code) by
    enabling virtual-terminal processing instead of giving up on color.
  * Honours ``NO_COLOR`` / ``FORCE_COLOR`` and non-TTY output.

``apply(globals(), active)`` keeps the legacy short names (BB, GG, W, ...) working
so existing call sites need no change.
"""
from __future__ import annotations

import os
import sys

# Legacy short names -> SGR parameters. Double letters are bright/bold, single
# letters are the normal weight; ``W`` is a true reset and ``WW`` bright white.
CODES = {
    "BB": "1;94", "YY": "1;93", "GG": "1;92", "RR": "1;91", "CC": "1;96", "MM": "1;95",
    "B": "34", "Y": "33", "G": "32", "R": "31", "C": "36", "M": "35",
    "WW": "1;97", "W": "0",
}
_ACCENTS = ("BB", "YY", "GG", "RR", "CC", "MM")

_windows_ansi_ready: bool | None = None


def enable_windows_ansi() -> bool:
    """Turn on ANSI/VT processing on Windows consoles. No-op (True) elsewhere."""
    global _windows_ansi_ready
    if _windows_ansi_ready is not None:
        return _windows_ansi_ready
    if sys.platform != "win32":
        _windows_ansi_ready = True
        return True
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        ENABLE_VT = 0x0004
        ok = True
        for handle_id in (-11, -12):  # STDOUT, STDERR
            handle = kernel32.GetStdHandle(handle_id)
            mode = ctypes.c_uint32()
            if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                ok = False
                continue
            kernel32.SetConsoleMode(handle, mode.value | ENABLE_VT)
        _windows_ansi_ready = ok
    except Exception:
        _windows_ansi_ready = False
    return _windows_ansi_ready


def supports_color(stream=None) -> bool:
    """Best-effort detection of whether ``stream`` can render ANSI color."""
    stream = stream or sys.stdout
    if os.environ.get("NO_COLOR") is not None:
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    try:
        if not stream.isatty():
            return False
    except Exception:
        return False
    if os.environ.get("TERM") == "dumb":
        return False
    if sys.platform == "win32":
        return enable_windows_ansi()
    return True


def should_color(no_color: bool = False, structured: bool = False, stream=None) -> bool:
    """Combined decision used by the CLIs: colour unless disabled, piped, or in a
    machine-readable (``--json``/``--csv``/``--quiet``) mode."""
    if no_color or structured:
        return False
    return supports_color(stream)


def color_depth(stream=None) -> str:
    """Return 'truecolor', '256', '16' or 'none' for the given stream."""
    if not supports_color(stream):
        return "none"
    ct = os.environ.get("COLORTERM", "").lower()
    if "truecolor" in ct or "24bit" in ct:
        return "truecolor"
    term = os.environ.get("TERM", "")
    if "256" in term:
        return "256"
    if sys.platform == "win32":
        return "truecolor"  # modern Windows terminals support it
    return "16"


def apply(g: dict, active: bool) -> None:
    """Populate the caller module's globals with color codes (or empty strings).

    ``active`` is the final decision: callers do their own TTY/no-color checks
    (usually via :func:`should_color`).
    """
    import random

    for n, c in CODES.items():
        g[n] = ("\033[" + c + "m") if active else ""
    g["P"] = random.choice([g[n] for n in _ACCENTS]) if active else ""
