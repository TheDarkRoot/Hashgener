"""Shared dependency auto-bootstrap.

Ensures optional packages are importable, installing them silently if missing.
If installation is impossible (e.g. offline) the caller keeps working and the
affected features degrade cleanly — the user never sees a 'pip install X' nag.

Set ``HASHGENER_DEBUG=1`` to print what the bootstrap is doing (and why an
install failed) to stderr.
"""
from __future__ import annotations

import importlib
import os
import subprocess
import sys

DEFAULT_DEPS = [("passlib", "passlib"), ("bcrypt", "bcrypt"),
                ("argon2", "argon2-cffi"), ("cryptography", "cryptography")]

_TIMEOUT = 120  # seconds per pip attempt


def _debug(msg: str) -> None:
    if os.environ.get("HASHGENER_DEBUG"):
        print("[bootstrap] " + msg, file=sys.stderr)


def _refresh_user_site() -> None:
    """Make a fresh ``pip install --user`` importable in the running process."""
    try:
        import site

        us = site.getusersitepackages()
        if us and os.path.isdir(us) and us not in sys.path:
            site.addsitedir(us)
    except Exception:
        pass


def _pip_install(pkgs: list[str]) -> bool:
    base = [sys.executable, "-m", "pip", "install", "--quiet", "--disable-pip-version-check"]
    for cmd in (base + pkgs, base + ["--user"] + pkgs,
                base + ["--break-system-packages"] + pkgs,
                base + ["--user", "--break-system-packages"] + pkgs):
        try:
            p = subprocess.run(cmd, stdout=subprocess.DEVNULL,
                               stderr=subprocess.PIPE, timeout=_TIMEOUT)
            if p.returncode == 0:
                _refresh_user_site()
                return True
            _debug("pip rc=%d: %s" % (p.returncode, (p.stderr or b"").decode("utf-8", "ignore").strip()[:200]))
        except Exception as e:  # noqa: BLE001 - best effort, keep trying fallbacks
            _debug("pip error: %s" % e)
            continue
    return False


def ensure(deps: list[tuple[str, str]] | None = None, env_flag: str | None = None) -> None:
    if env_flag and os.environ.get(env_flag):
        return
    deps = deps or DEFAULT_DEPS
    missing = []
    for mod_name, pip_name in deps:
        try:
            importlib.import_module(mod_name)
        except Exception:
            missing.append(pip_name)
    if not missing:
        return
    _debug("missing: " + ", ".join(missing))
    try:
        importlib.import_module("pip")
    except Exception:
        _debug("pip itself unavailable; skipping auto-install")
        return
    if _pip_install(missing):
        importlib.invalidate_caches()
        _debug("installed: " + ", ".join(missing))
