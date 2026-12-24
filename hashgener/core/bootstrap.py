"""Shared dependency auto-bootstrap.

Ensures optional packages are importable, installing them silently if missing.
If installation is impossible (e.g. offline) the caller keeps working and the
affected features degrade cleanly — the user never sees a 'pip install X' nag.
"""
from __future__ import annotations

import importlib
import os
import subprocess
import sys

DEFAULT_DEPS = [("passlib", "passlib"), ("bcrypt", "bcrypt"),
                ("argon2", "argon2-cffi"), ("cryptography", "cryptography")]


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
    try:
        importlib.import_module("pip")
    except Exception:
        return
    if _pip_install(missing):
        importlib.invalidate_caches()
