"""Shared ANSI color system for every Hashgener component."""
from __future__ import annotations

import random

NAMES = ["BB", "YY", "GG", "WW", "RR", "CC", "MM", "B", "Y", "G", "W", "R", "C", "M"]
CODES = {
    "BB": "34;1", "YY": "33;1", "GG": "32;1", "WW": "0;1", "RR": "31;1",
    "CC": "36;1", "MM": "35;1", "B": "34;1", "Y": "33;1", "G": "32;1",
    "W": "0;1", "R": "31;1", "C": "36;1", "M": "35;1",
}


def apply(g: dict, active: bool) -> None:
    """Populate the caller module's globals with color codes (or empty strings).

    `active` is the final decision: callers do their own TTY/no-color checks.
    """
    for n, c in CODES.items():
        g[n] = ("\033[" + c + "m") if active else ""
    g["P"] = random.choice([g["BB"], g["YY"], g["GG"], g["RR"], g["CC"]]) if active else ""
